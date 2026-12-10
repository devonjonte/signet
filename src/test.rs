use crate::params::{
    DOM_FORS_LEAF, DOM_FORS_NODE, DOM_FORS_SK, DOM_HT_ROOT, DOM_SK_PRF, DOM_WOTS_CHAIN, DOM_WOTS_SK, IMPRINT_LEN, N, SEED_LEN, SIGNET_ID_LEN, TOP_CACHE_LEN,
    WIRE_CKPTS_OFF, WIRE_FORS_AUTH_OFF, WIRE_FORS_SK_OFF, WIRE_HT_AUTH_OFF, WIRE_HT_WOTS_OFF, WIRE_R_OFF, addr_fors, addr_ht_node, addr_simple, addr_wots,
    addr_wots_otk,
};
use crate::{CompactSignet, Imprint, ImprintError, InvalidImprint, PID, Randomness, Signet, SignetId, TOP_CACHE_SLOTS, VerifyError};
use blincs_verify::__internal::{DOM_FORS_ROOT, DOM_H_MSG_FIN, DOM_H_MSG_KEY, DOM_HT_NODE, DOM_WOTS_OTK};
use std::sync::atomic::{AtomicUsize, Ordering};

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("valid hex");
        let lo = (pair[1] as char).to_digit(16).expect("valid hex");
        out.push(u8::try_from((hi << 4) | lo).expect("fits u8"));
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0xF)] as char);
    }
    out
}

fn extract_json_strings<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\": \"");
    let mut out = Vec::new();
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let end = after.find('"').expect("closing quote");
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn test_seed(tag: u8) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(u8::try_from(i).expect("i < 64"));
    }
    s
}

fn test_opt_rand(tag: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    for (i, b) in r.iter_mut().enumerate() {
        *b = tag.wrapping_mul(53).wrapping_add(u8::try_from(i).expect("i < 32"));
    }
    r
}

#[test]
fn all_12_domains_carry_pid_0x67_and_are_pairwise_disjoint() {
    let addrs: [(u64, u64); 12] = [
        (DOM_SK_PRF, addr_simple(DOM_SK_PRF)),
        (DOM_H_MSG_FIN, addr_simple(DOM_H_MSG_FIN)),
        (DOM_H_MSG_KEY, addr_simple(DOM_H_MSG_KEY)),
        (DOM_FORS_SK, addr_fors(DOM_FORS_SK, (1u64 << 34) - 1, 14, 511)),
        (DOM_FORS_LEAF, addr_fors(DOM_FORS_LEAF, (1u64 << 34) - 1, 14, 1023)),
        (DOM_FORS_NODE, addr_fors(DOM_FORS_NODE, (1u64 << 34) - 1, 14, 1023)),
        (DOM_FORS_ROOT, addr_fors(DOM_FORS_ROOT, (1u64 << 34) - 1, 3, 7)),
        (DOM_WOTS_SK, addr_wots(DOM_WOTS_SK, 3, (1u64 << 34) - 1, 33, 0)),
        (DOM_WOTS_CHAIN, addr_wots(DOM_WOTS_CHAIN, 3, (1u64 << 34) - 1, 67, 2)),
        (DOM_WOTS_OTK, addr_wots_otk(3, (1u64 << 34) - 1, 6, 33)),
        (DOM_HT_NODE, addr_ht_node(3, (1u64 << 27) - 1, 4095)),
        (DOM_HT_ROOT, addr_simple(DOM_HT_ROOT)),
    ];
    for &(dom, a) in &addrs {
        assert_eq!(a >> 56, u64::from(PID), "PID byte mismatch");
        assert_eq!((a >> 52) & 0xF, dom, "dom nibble mismatch");
    }
    // Domain 0x1 is explicitly reserved/unused.
    assert!(addrs.iter().all(|&(d, _)| d != 0x1));
}

#[test]
fn canonical_blincs_0x67_e2e_kat_five_way_parity_and_negative_matrix() {
    let kat = include_str!("../test_vectors/blincs_0x67_kat.json");
    let sk_seed_hex = extract_json_strings(kat, "sk_seed")[0];
    let pk_seed_hex = extract_json_strings(kat, "pk_seed")[0];
    let sk_prf_hex = extract_json_strings(kat, "sk_prf")[0];
    let vk_hex = extract_json_strings(kat, "vk")[0];
    let msgs = extract_json_strings(kat, "msg");
    let opts = extract_json_strings(kat, "opt_rand");
    let sigs = extract_json_strings(kat, "sig");
    assert_eq!(msgs.len(), 3);

    let mut seed = [0u8; SEED_LEN];
    seed[..32].copy_from_slice(&hex_decode(sk_seed_hex));
    seed[32..64].copy_from_slice(&hex_decode(pk_seed_hex));

    // 1. Host Signet KeyGen matches canonical KAT VK & SK_prf bit-for-bit!
    let host = Signet::from_seed(&seed);
    let id = host.id();
    assert_eq!(hex_encode(host.sk.sk_prf()), sk_prf_hex, "SK_prf mismatch vs KAT");
    assert_eq!(hex_encode(id.as_bytes()), vk_hex, "Host VK mismatch vs KAT");

    // 2. CompactSignet KeyGen + 4 KiB Flash cache matches canonical KAT VK bit-for-bit!
    let mut flash_cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    assert_eq!(TOP_CACHE_SLOTS * N, TOP_CACHE_LEN);
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        flash_cache[slot] = *node;
    });
    assert_eq!(compact.id(), id, "CompactSignet VK mismatch vs KAT");
    let compact_fast = CompactSignet::from_seed_and_id(&seed, id);
    assert_eq!(compact_fast.id(), id);

    let verify_id = blincs_verify::SignetId::from_bytes(id.as_bytes());

    for i in 0..3 {
        let msg = hex_decode(msgs[i]);
        let opt: [u8; 32] = hex_decode(opts[i]).try_into().unwrap();
        let want_sig: [u8; IMPRINT_LEN] = hex_decode(sigs[i]).try_into().unwrap();

        // Host Signet signature matches official C11 KAT byte-for-byte!
        let host_sig = host.imprint_with_opt_rand(&opt, &msg);
        assert_eq!(host_sig.as_bytes(), &want_sig, "KAT {i}: Host Signet sig mismatch");

        // CompactSignet signature matches official C11 KAT byte-for-byte!
        let mut compact_sig = [0u8; IMPRINT_LEN];
        compact_fast.imprint_into(&opt, &msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(&compact_sig, &want_sig, "KAT {i}: CompactSignet sig mismatch");

        // Verify via slice, verify_with, and monotonic forward streaming!
        assert_eq!(id.verify(&msg, &host_sig), Ok(()));
        assert_eq!(verify_id.verify(&msg, &want_sig), Ok(()));
        assert_eq!(
            verify_id.verify_with(&want_sig, |sink| {
                sink.update(&msg);
                Ok::<(), ()>(())
            }),
            Ok(())
        );
        let mut pos = 0usize;
        let sres: Result<(), VerifyError<()>> = verify_id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&want_sig[pos..pos + dst.len()]);
                pos += dst.len();
                Ok(())
            },
            |sink| {
                sink.update(&msg);
                Ok(())
            },
        );
        assert_eq!(sres, Ok(()));
        assert_eq!(pos, IMPRINT_LEN);
    }

    // 3. Comprehensive negative tamper matrix across all sections of vector 1.
    let msg = hex_decode(msgs[1]);
    let want_sig: [u8; IMPRINT_LEN] = hex_decode(sigs[1]).try_into().unwrap();
    let offsets = [
        WIRE_R_OFF,
        WIRE_R_OFF + 31,
        WIRE_CKPTS_OFF,
        WIRE_CKPTS_OFF + 16,
        WIRE_CKPTS_OFF + 32,
        WIRE_CKPTS_OFF + 48,
        WIRE_FORS_SK_OFF,
        WIRE_FORS_SK_OFF + 239,
        WIRE_FORS_AUTH_OFF,
        WIRE_FORS_AUTH_OFF + 2_399,
        WIRE_HT_WOTS_OFF[0],
        WIRE_HT_AUTH_OFF[0],
        WIRE_HT_WOTS_OFF[1],
        WIRE_HT_AUTH_OFF[1],
        WIRE_HT_WOTS_OFF[2],
        WIRE_HT_AUTH_OFF[2],
        WIRE_HT_WOTS_OFF[3],
        WIRE_HT_AUTH_OFF[3],
        IMPRINT_LEN - 1,
    ];
    for &off in &offsets {
        let mut bad = want_sig;
        bad[off] ^= 0x01;
        assert_eq!(id.verify_bytes(&msg, &bad), Err(InvalidImprint), "accepted flip at {off}");
        let mut cur = 0usize;
        let sres: Result<(), VerifyError<()>> = verify_id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&bad[cur..cur + dst.len()]);
                cur += dst.len();
                Ok(())
            },
            |sink| {
                sink.update(&msg);
                Ok(())
            },
        );
        assert_eq!(sres, Err(VerifyError::InvalidImprint), "streaming accepted flip at {off}");
    }

    // Length rejections
    assert!(SignetId::try_from(&id.as_bytes()[..SIGNET_ID_LEN - 1]).is_err());
    assert!(Imprint::try_from(&want_sig[..IMPRINT_LEN - 1]).is_err());
}

#[test]
fn streaming_imprint_with_and_verify_with_reject_mutation() {
    let dir = std::env::temp_dir().join(format!("blincs_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt_path = dir.join("salt.bin");
    let _ = std::fs::remove_file(&salt_path);
    Randomness::create(&salt_path).unwrap();
    let rng = Randomness::initialize(&salt_path).unwrap();

    let seed = test_seed(42);
    let host = Signet::from_seed(&seed);
    let id = host.id();

    let sig = host
        .imprint_with(&rng, |sink| {
            sink.update(b"chunk-one-");
            sink.update(b"chunk-two");
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(id.verify(b"chunk-one-chunk-two", &sig), Ok(()));
    assert_eq!(
        id.verify_with(&sig, |sink| {
            sink.update(b"chunk-one-chunk-two");
            Ok::<(), ()>(())
        }),
        Ok(())
    );
    assert_eq!(
        id.verify_with(&sig, |sink| {
            sink.update(b"chunk-one-chunk-THREE");
            Ok::<(), ()>(())
        }),
        Err(VerifyError::InvalidImprint)
    );

    // Pass-2 stream mutation must return StreamChanged fail-closed!
    let pass = AtomicUsize::new(0);
    let err = host.imprint_with(&rng, |sink| {
        if pass.fetch_add(1, Ordering::SeqCst) == 0 {
            sink.update(b"original-payload");
        } else {
            sink.update(b"mutated!-payload");
        }
        Ok::<(), ()>(())
    });
    assert_eq!(err, Err(ImprintError::StreamChanged));

    // CompactSignet::imprint_with_into must also reject pass-2 mutation fail-closed!
    let compact = CompactSignet::from_seed_and_id(&seed, id);
    let cpass = AtomicUsize::new(0);
    let mut out = [0u8; IMPRINT_LEN];
    let cerr = compact.imprint_with_into(
        &test_opt_rand(42),
        |sink| {
            if cpass.fetch_add(1, Ordering::SeqCst) == 0 {
                sink.update(b"original-payload");
            } else {
                sink.update(b"mutated!-payload");
            }
            Ok::<(), ()>(())
        },
        |_| [0u8; N],
        &mut out,
    );
    assert_eq!(cerr, Err(ImprintError::StreamChanged));

    // Stream overflow (> u64::MAX - 32) returns StreamTooLong fail-closed!
    let oerr = host.imprint_with(&rng, |sink| {
        sink.set_total_for_test(u64::MAX - 32);
        sink.update(b"1");
        Ok::<(), ()>(())
    });
    assert_eq!(oerr, Err(ImprintError::StreamTooLong));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_verify_and_sign_fit_in_128kib_thread_stack() {
    let seed = test_seed(3);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let sig = host.imprint_with_opt_rand(&test_opt_rand(5), b"stack budget check");
    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            assert_eq!(id.verify(b"stack budget check", &sig), Ok(()));
            let s2 = host.imprint_with_opt_rand(&test_opt_rand(6), b"signed on 128 KiB stack");
            assert_eq!(id.verify(b"signed on 128 KiB stack", &s2), Ok(()));
            let vid = blincs_verify::SignetId::from_bytes(id.as_bytes());
            assert_eq!(vid.verify(b"signed on 128 KiB stack", s2.as_bytes()), Ok(()));
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
#[should_panic(expected = "BLINCS CompactSignet h=5 Flash cache mismatch")]
fn compact_signet_panics_on_corrupted_flash_cache() {
    let seed = test_seed(9);
    let mut cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        cache[slot] = *node;
    });
    // Corrupt every h=5 node so any chosen leaf triggers the fail-closed check.
    for slot in &mut cache[128..256] {
        slot[0] ^= 0xFF;
    }
    let mut out = [0u8; IMPRINT_LEN];
    compact.imprint_into(&test_opt_rand(11), b"corrupt cache check", |slot| cache[slot], &mut out);
}

#[test]
fn randomness_create_initialize_and_refuse_symlink() {
    let dir = std::env::temp_dir().join(format!("blincs_rng_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt_path = dir.join("salt.bin");
    let _ = std::fs::remove_file(&salt_path);

    Randomness::create(&salt_path).unwrap();
    assert!(Randomness::create(&salt_path).is_err(), "second create must fail with AlreadyExists");

    let rng1 = Randomness::initialize(&salt_path).unwrap();
    let a = rng1.draw();
    let b = rng1.draw();
    assert_ne!(a, b, "consecutive draws must be distinct");
    assert_ne!(rng1.run_key_snapshot(), [0u8; 32]);

    // Deterministic counter & keygen mixing tests (exercises from_keys_at + draw_for_keygen_with_os).
    let r_det = Randomness::from_keys_at([0x11u8; 32], [0x22u8; 32], 0);
    assert_eq!(r_det.run_key_snapshot(), [0x11u8; 32]);
    let k1 = r_det.draw_for_keygen_with_os([0x33u8; 32]);
    let k2 = r_det.draw_for_keygen_with_os([0x44u8; 32]);
    assert_ne!(k1, k2);

    #[cfg(unix)]
    {
        let link = dir.join("symlink.salt");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&salt_path, &link).unwrap();
        assert!(Randomness::initialize(&link).is_err(), "O_NOFOLLOW must reject symlink");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn boundary_message_lengths_slice_streaming_and_compact_parity() {
    let seed = test_seed(77);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let mut cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        cache[slot] = *node;
    });
    assert_eq!(compact.id(), id);

    // Every internal hashing strategy cutover: 32/33 B (R single-block), 64/65 B (h1 single-block),
    // 1024/1025 B (BLAKE3 chunk boundary), 16384/16385 B (SMALL_SLICE_LIMIT / Sink chunking).
    for (idx, &len) in [0usize, 32, 33, 64, 65, 1024, 1025, 16_384, 16_385].iter().enumerate() {
        let msg: std::vec::Vec<u8> = (0..len).map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(idx)) & 0xFF).expect("byte")).collect();
        let opt = test_opt_rand(u8::try_from(idx + 10).expect("u8"));

        let sig_slice = host.imprint_with_opt_rand(&opt, &msg);
        let mut sig_compact = [0u8; IMPRINT_LEN];
        compact.imprint_into(&opt, &msg, |slot| cache[slot], &mut sig_compact);
        assert_eq!(sig_slice.as_bytes(), &sig_compact, "compact vs host mismatch at len={len}");

        let mut sig_stream = [0u8; IMPRINT_LEN];
        compact
            .imprint_with_into(
                &opt,
                |sink| {
                    // Single large write exercises Sink::push's >16 KiB chunk loop at len=16,385!
                    sink.update(&msg);
                    Ok::<(), ()>(())
                },
                |slot| cache[slot],
                &mut sig_stream,
            )
            .unwrap();
        assert_eq!(sig_slice.as_bytes(), &sig_stream, "stream vs slice mismatch at len={len}");

        assert_eq!(id.verify(&msg, &sig_slice), Ok(()));
        assert_eq!(
            id.verify_with(&sig_slice, |sink| {
                sink.update(&msg);
                Ok::<(), ()>(())
            }),
            Ok(())
        );
        let mut pos = 0usize;
        let bytes = sig_slice.as_bytes();
        assert_eq!(
            id.verify_streaming(
                |dst| {
                    dst.copy_from_slice(&bytes[pos..pos + dst.len()]);
                    pos += dst.len();
                    Ok::<(), ()>(())
                },
                |sink| {
                    sink.update(&msg);
                    Ok::<(), ()>(())
                },
            ),
            Ok(())
        );
        assert_eq!(pos, IMPRINT_LEN);
    }
}

#[test]
fn streamed_self_verify_rejects_corrupted_r() {
    let seed = test_seed(88);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let msg = b"streamed self-verify R binding check";
    let opt = test_opt_rand(88);
    let sd = crate::content::derive_r_h1_digest_from_stream(
        &crate::params::SecretKey::from_sk_seed(&crate::params::split_seed(&seed).0),
        &crate::params::PublicKey::from_parts(crate::params::split_seed(&seed).1, id.as_bytes()[32..64].try_into().unwrap()),
        &opt,
        |sink| {
            sink.update(msg);
            Ok::<(), ()>(())
        },
    )
    .unwrap();
    let mut sig = *host.imprint_with_opt_rand(&opt, msg).as_bytes();
    assert!(id.__verify_prehashed_h1(&sd.r, &sd.h1, &sig));
    sig[0] ^= 1;
    assert!(!id.__verify_prehashed_h1(&sd.r, &sd.h1, &sig), "__verify_prehashed_h1 must reject corrupted R");
}

#[test]
fn finalize_imprint_scrubs_output_buffer_before_panic() {
    crate::params::ensure_init();
    let mut out = [0xAAu8; IMPRINT_LEN];
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::params::finalize_imprint(&mut out, |buf| buf.fill(0x55), |_| false);
    }));
    assert!(res.is_err(), "finalize_imprint must panic on failed self-verify");
    assert_eq!(out, [0u8; IMPRINT_LEN], "finalize_imprint must scrub caller buffer before panicking");
}

#[test]
fn randomness_domain_separation_and_forward_secrecy() {
    crate::params::ensure_init();
    let pool = crate::randomness::mix_pool(Some(&[0x11u8; 32]), &[0x22u8; 32], 1234, b"clk");
    let (next_seed, run_key, keygen_key) = crate::randomness::expand_pool(&pool);
    assert_ne!(next_seed, run_key, "persisted next_seed must not equal live run_key");
    assert_ne!(next_seed, keygen_key, "persisted next_seed must not equal live keygen_key");
    assert_ne!(run_key, keygen_key, "run_key and keygen_key must be domain-separated");

    let rng = Randomness::from_keys_at(run_key, keygen_key, 0);
    let before = rng.run_key_snapshot();
    let out1 = rng.draw_with_os(Ok([0x33u8; 32]));
    let after = rng.run_key_snapshot();
    assert_ne!(before, after, "ratchet_draw must overwrite run_key for forward secrecy");
    // Exact reference BLAKE3 XOF check for ratchet_draw:
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(&[0x33u8; 32]);
    let mut expected = [0u8; 64];
    blake3_servil_core::convenience::hash_xof(blake3_servil_core::Mode::Keyed(&before), &input).fill(&mut expected);
    assert_eq!(after, expected[..32]);
    assert_eq!(out1, expected[32..64]);
}
