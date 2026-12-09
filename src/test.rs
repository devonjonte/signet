use crate::coding::{decode_wots_digits, parse_subset, wots_digit_sum};
use crate::engine::{Dispatch, HashEngine};
use crate::params::{
    CTR_W_LIMIT, IMPRINT_LEN, N, PID, PK_SEED_LEN, SEED_LEN, SIGNET_ID_LEN, TOP_CACHE_LEN, WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF,
    WIRE_FORS_LEAVES_OFF, WIRE_MERKLE_OFF, WIRE_PK_SEED_OFF, WIRE_SALT_OFF, WIRE_WOTS_OFF, WOTS_SIGMA, expand_pub_key, t_fors_leaf, t_fors_node, t_fors_prf,
    t_h_commit, t_h_subset, t_h_wots, t_ht_node, t_k_1, t_k_v, t_kdf_salt, t_wots_chain, t_wots_otk, t_wots_prf,
};
use crate::{CompactSignet, Imprint, ImprintError, InvalidImprint, Randomness, Signet, SignetId, TOP_CACHE_SLOTS, VerifyError};
use blake3_servil_core::{Mode, convenience};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Fixed 32-byte seed (`0x2A..=0x49`) shared with the independent C11 KAT generator
/// (`test_vectors/blincs_0x63_kat.json`).
fn canonical_kat_seed() -> [u8; SEED_LEN] {
    core::array::from_fn(|i| 0x2Au8.wrapping_add(u8::try_from(i).expect("i < 32")))
}

fn test_seed(tag: u8) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(u8::try_from(i).expect("i < 32"));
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
fn swar_wots_digit_sum_matches_decode_across_samples() {
    for sample in 0u32..4096 {
        let mut h = [0u8; N];
        for (i, b) in h.iter_mut().enumerate() {
            let v = sample.wrapping_mul(2654435761).wrapping_add(u32::try_from(i).unwrap() * 97);
            *b = u8::try_from((v >> 16) & 0xFF).unwrap();
        }
        let (_, exact_sum) = decode_wots_digits(&h);
        assert_eq!(wots_digit_sum(&h), exact_sum, "SWAR mismatch at sample {sample}");
    }
    assert_eq!(wots_digit_sum(&[0u8; N]), 0);
    assert_eq!(wots_digit_sum(&[0xFFu8; N]), 192);
}

#[test]
fn all_13_domains_stay_below_2_to_58_and_are_pairwise_disjoint() {
    let domains: [u64; 13] = [
        t_k_v(),
        t_k_1(),
        t_h_subset(u32::MAX),
        t_fors_prf((1 << 31) - 1, 4_095),
        t_fors_leaf((1 << 31) - 1, 16_383),
        t_fors_node((1 << 31) - 1, 10, 8_191),
        t_h_commit((1 << 31) - 1, 1, 3),
        t_wots_prf(2, (1 << 31) - 1, 15),
        t_wots_chain(2, (1 << 31) - 1, 63, 2),
        t_wots_otk(2, (1 << 31) - 1, 2, 15),
        t_ht_node(2, (1 << 24) - 1, 16, 32_767),
        t_h_wots(2, (1 << 31) - 1, CTR_W_LIMIT - 1),
        t_kdf_salt(),
    ];
    for (i, &t) in domains.iter().enumerate() {
        assert!(t < (1u64 << 58), "domain {i} counter {t:#x} >= 2^58");
        assert_eq!((t >> 54) & 0xF, u64::try_from(i + 1).unwrap());
        assert_eq!(t >> 58, 0);
    }
    // Check pub_key layout: pk_seed(24) || b"BLINCS\0"(7) || PID(0x63)
    let pk = expand_pub_key(&[0x11u8; PK_SEED_LEN]);
    assert_eq!(&pk[..24], &[0x11u8; 24]);
    assert_eq!(&pk[24..31], b"BLINCS\0");
    assert_eq!(pk[31], PID);
}

#[test]
fn host_signet_compact_signet_and_blincs_verify_four_way_parity() {
    let seed = test_seed(1);
    let host = Signet::from_seed(&seed);
    let host_id = host.id();

    // CompactSignet keygen + 16 KiB Flash cache writer must match host SignetId bit-for-bit!
    let mut flash_cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    assert_eq!(TOP_CACHE_SLOTS * N, TOP_CACHE_LEN);
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        flash_cache[slot] = *node;
    });
    assert_eq!(compact.id(), host_id, "CompactSignet ID must match host Signet ID bit-for-bit");
    // Flash cache slot 1 is the top HT root; hashing it under pub_key at t_k_v() must equal vk!
    let pub_eng = HashEngine::new(host.pk.pub_key(), Dispatch::OnCore);
    assert_eq!(&pub_eng.compress_at(&flash_cache[1], t_k_v()), host_id.as_bytes());

    // Reconstruct CompactSignet from (seed, id) instantaneously.
    let compact_fast = CompactSignet::from_seed_and_id(&seed, host_id);
    assert_eq!(compact_fast.id(), host_id);

    let verify_id = blincs_verify::SignetId::from_bytes(host_id.as_bytes());
    let messages: [&[u8]; 5] = [b"", b"a", &[0x5Au8; 64], b"hello, BLINCS-128 0x63!", &[0xA5u8; 2048]];

    for (idx, msg) in messages.iter().enumerate() {
        let opt = test_opt_rand(u8::try_from(idx + 1).unwrap());
        let host_sig = host.imprint_with_opt_rand(&opt, msg);
        assert_eq!(host_sig.as_bytes().len(), IMPRINT_LEN);

        // CompactSignet must emit the EXACT SAME 6,520 bytes bit-for-bit!
        let mut compact_sig = [0u8; IMPRINT_LEN];
        compact_fast.imprint_into(&opt, msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(host_sig.as_bytes(), &compact_sig, "Host vs Compact signature mismatch on msg {idx}");

        // 1. blincs::SignetId::verify
        assert_eq!(host_id.verify(msg, &host_sig), Ok(()));
        // 2. blincs_verify::SignetId::verify (slice path)
        assert_eq!(verify_id.verify(msg, host_sig.as_bytes()), Ok(()));
        // 3. blincs_verify::SignetId::verify_streaming (monotonic 0 -> 6,520 forward stream)
        let mut cursor = 0usize;
        let stream_res: Result<(), blincs_verify::StreamVerifyError<()>> = verify_id.verify_streaming(
            |dst| {
                let end = cursor + dst.len();
                assert!(end <= IMPRINT_LEN);
                dst.copy_from_slice(&host_sig.as_bytes()[cursor..end]);
                cursor = end;
                Ok(())
            },
            |sink| {
                sink.update(msg);
                Ok(())
            },
        );
        assert_eq!(stream_res, Ok(()));
        assert_eq!(cursor, IMPRINT_LEN, "Streaming verifier must consume all 6,520 bytes exactly once");
    }
}

#[test]
fn exhaustive_negative_tamper_and_suf_cma_checks() {
    let seed = test_seed(7);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let verify_id = blincs_verify::SignetId::from_bytes(id.as_bytes());
    let msg = b"BLINCS-128 0x63 SUF-CMA tamper test payload";
    let opt = test_opt_rand(99);
    let sig = host.imprint_with_opt_rand(&opt, msg);

    // Every wire section boundary + interior byte flip (including pk_seed) must be rejected!
    let offsets = [
        WIRE_SALT_OFF,
        WIRE_SALT_OFF + 31,
        WIRE_PK_SEED_OFF,
        WIRE_PK_SEED_OFF + 23,
        WIRE_CTR_F_OFF,
        WIRE_CTR_F_OFF + 3,
        WIRE_CTR_W_OFF,
        WIRE_CTR_W_OFF + 4,
        WIRE_CTR_W_OFF + 8,
        WIRE_CKPTS_OFF,
        WIRE_CKPTS_OFF + 16,
        WIRE_CKPTS_OFF + 32,
        WIRE_CKPTS_OFF + 48,
        WIRE_FORS_LEAVES_OFF,
        WIRE_FORS_LEAVES_OFF + 255,
        WIRE_WOTS_OFF,
        WIRE_WOTS_OFF + 1024,
        WIRE_WOTS_OFF + 2048,
        WIRE_WOTS_OFF + 3071,
        WIRE_MERKLE_OFF,
        WIRE_MERKLE_OFF + 16 * N, // wave 0 L0 sibling (isolates cur_l0 == ckpt[1])
        WIRE_MERKLE_OFF + 17 * N, // wave 0 L1 sibling (isolates cur_l1 == ckpt[2])
        WIRE_MERKLE_OFF + 18 * N, // wave 0 L2_lo sibling (isolates cur_l2_lo == ckpt[3])
        WIRE_MERKLE_OFF + 19 * N, // wave 0 L2_hi sibling (isolates comp_vk == vk!)
        WIRE_MERKLE_OFF + 320,
        WIRE_MERKLE_OFF + 2240,          // wave 7 FORS[0] (offset 5704)
        WIRE_MERKLE_OFF + 2240 + 16 * N, // wave 7 L1[7] (offset 5960)
        WIRE_MERKLE_OFF + 2240 + 17 * N, // wave 7 L2_lo[7] (offset 5976)
        WIRE_MERKLE_OFF + 2240 + 18 * N, // wave 7 L2_hi[7] (offset 5992)
        WIRE_MERKLE_OFF + 2544,          // wave 8 FORS[0] boundary (offset 6008)
        WIRE_MERKLE_OFF + 2800,          // wave 9 FORS[0] (offset 6264)
        IMPRINT_LEN - 1,
    ];
    for &off in &offsets {
        let mut bad = *sig.as_bytes();
        bad[off] ^= 0x01;
        assert_eq!(id.verify_bytes(msg, &bad), Err(InvalidImprint), "blincs accepted flip at {off}");
        assert_eq!(verify_id.verify(msg, &bad), Err(blincs_verify::InvalidImprint), "blincs-verify accepted flip at {off}");
        let mut cur = 0usize;
        let sres: Result<(), blincs_verify::StreamVerifyError<()>> = verify_id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&bad[cur..cur + dst.len()]);
                cur += dst.len();
                Ok(())
            },
            |sink| {
                sink.update(msg);
                Ok(())
            },
        );
        assert_eq!(sres, Err(blincs_verify::StreamVerifyError::InvalidImprint), "streaming verify accepted flip at {off}");
    }

    // SUF-CMA canonicality: setting bit 21 in any ctr_w[l] (>= 2^21) MUST fail immediately!
    for l in 0..3 {
        let mut bad = *sig.as_bytes();
        let off = WIRE_CTR_W_OFF + l * 4;
        let orig = u32::from_le_bytes([bad[off], bad[off + 1], bad[off + 2], bad[off + 3]]);
        assert!(orig < CTR_W_LIMIT);
        let non_canon = orig | CTR_W_LIMIT;
        bad[off..off + 4].copy_from_slice(&non_canon.to_le_bytes());
        assert_eq!(id.verify_bytes(msg, &bad), Err(InvalidImprint), "accepted non-canonical ctr_w[{l}]");
        assert_eq!(verify_id.verify(msg, &bad), Err(blincs_verify::InvalidImprint));
    }

    // Wrong message & wrong key must fail.
    assert_eq!(id.verify(b"wrong message", &sig), Err(InvalidImprint));
    let mut wrong_vk = *id.as_bytes();
    wrong_vk[0] ^= 0x80;
    assert_eq!(SignetId::from_bytes(&wrong_vk).verify(msg, &sig), Err(InvalidImprint));
    let mut wrong_vk_end = *id.as_bytes();
    wrong_vk_end[SIGNET_ID_LEN - 1] ^= 0x01;
    assert_eq!(SignetId::from_bytes(&wrong_vk_end).verify(msg, &sig), Err(InvalidImprint));
}

#[test]
fn streaming_imprint_with_and_verify_with_reject_mutation() {
    let dir = std::env::temp_dir().join(format!("blincs_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt_path = dir.join("salt.bin");
    let _ = std::fs::remove_file(&salt_path);
    Randomness::create(&salt_path).unwrap();
    let rng = Randomness::initialize(&salt_path).unwrap();

    let host = Signet::from_seed(&test_seed(42));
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

    // Mutating stream between pass 1 and pass 2 must return StreamChanged fail-closed!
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
    let compact = CompactSignet::from_seed_and_id(&test_seed(42), id);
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
fn differential_verify_slice_with_and_streaming_agree_on_500_mutated_and_boundary_sigs() {
    let seed = canonical_kat_seed();
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let msg = b"BLINCS-128 (0x63) differential fuzz & boundary check";
    let sig = host.imprint_with_opt_rand(&test_opt_rand(42), msg);

    let check_all_agree = |vid: &SignetId, m: &[u8], raw: &[u8; IMPRINT_LEN], expect_ok: bool| {
        let r_slice = vid.verify(m, raw).is_ok();
        let r_with = vid
            .verify_with(raw, |sink| {
                sink.update(m);
                Ok::<(), ()>(())
            })
            .is_ok();
        let mut cur = 0usize;
        let r_stream = vid
            .verify_streaming(
                |dst| {
                    dst.copy_from_slice(&raw[cur..cur + dst.len()]);
                    cur += dst.len();
                    Ok::<(), ()>(())
                },
                |sink| {
                    sink.update(m);
                    Ok(())
                },
            )
            .is_ok();
        assert_eq!(r_slice, expect_ok);
        assert_eq!(r_with, expect_ok);
        assert_eq!(r_stream, expect_ok);
    };

    check_all_agree(&id, msg, sig.as_bytes(), true);

    // 500 deterministic pseudo-random single- and multi-byte mutations across all 6,520 wire bytes.
    let mut state = 0x63_D1FF_5EED_u64;
    for i in 0..500usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let off = usize::try_from(state % u64::try_from(IMPRINT_LEN).unwrap()).unwrap();
        let mask = u8::try_from(((state >> 24) & 0xFF) | 1).unwrap();
        let mut bad = *sig.as_bytes();
        bad[off] ^= mask;
        if i % 5 == 0 {
            let off2 = (off + 997) % IMPRINT_LEN;
            bad[off2] ^= 0x80;
        }
        check_all_agree(&id, msg, &bad, false);
    }

    // Explicit boundary counters: ctr_w = 2^21, ctr_w = u32::MAX, ctr_f = u32::MAX, vk & msg flips.
    for l in 0..3 {
        for bad_cw in [1u32 << 21, u32::MAX] {
            let mut bad = *sig.as_bytes();
            let off = WIRE_CTR_W_OFF + l * 4;
            bad[off..off + 4].copy_from_slice(&bad_cw.to_le_bytes());
            check_all_agree(&id, msg, &bad, false);
        }
    }
    {
        let mut bad = *sig.as_bytes();
        bad[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        check_all_agree(&id, msg, &bad, false);
    }
    let mut bad_vk = *id.as_bytes();
    bad_vk[31] ^= 0x01;
    check_all_agree(&SignetId::from_bytes(&bad_vk), msg, sig.as_bytes(), false);
    check_all_agree(&id, b"BLINCS-128 (0x63) differential fuzz & boundary checK", sig.as_bytes(), false);
}

#[test]
fn generate_and_verify_deterministic_kat_vectors() {
    let seed = canonical_kat_seed();
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let kv = HashEngine::new(*id.as_bytes(), Dispatch::OnCore);
    let pub_eng = HashEngine::new(host.pk.pub_key(), Dispatch::OnCore);

    for (i, msg) in [b"".as_slice(), b"BLINCS-128 0x63 KAT", &[0xEEu8; 1025]].iter().enumerate() {
        let opt = test_opt_rand(u8::try_from(i).unwrap());
        let sig = host.imprint_with_opt_rand(&opt, msg);
        assert_eq!(id.verify(msg, &sig), Ok(()));
        let b = sig.as_bytes();
        let ctr_f = u32::from_le_bytes([b[WIRE_CTR_F_OFF], b[WIRE_CTR_F_OFF + 1], b[WIRE_CTR_F_OFF + 2], b[WIRE_CTR_F_OFF + 3]]);
        let r: [u8; 32] = b[0..32].try_into().unwrap();
        let k_1 = kv.compress_at(&r, t_k_1());
        let mu = *convenience::hash_with(Mode::Keyed(&k_1), msg).as_bytes();
        for c in 0..ctr_f {
            assert!(parse_subset(&kv.compress_at(&mu, t_h_subset(c))).is_none());
        }
        let sub = parse_subset(&kv.compress_at(&mu, t_h_subset(ctr_f))).unwrap();
        let gi = [sub.j, sub.j >> 7, sub.j >> 15];
        for l in 0..3 {
            let off = WIRE_CTR_W_OFF + 4 * l;
            let ctr_w = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
            let ckpt: [u8; N] = b[WIRE_CKPTS_OFF + 16 * l..WIRE_CKPTS_OFF + 16 * (l + 1)].try_into().unwrap();
            let hw = pub_eng.compress_at_n(&ckpt, t_h_wots(u8::try_from(l).unwrap(), gi[l], ctr_w));
            assert_eq!(wots_digit_sum(&hw), WOTS_SIGMA);
        }
        let rt_sig = Imprint::try_from(sig.as_ref()).unwrap();
        assert_eq!(rt_sig, sig);
        let rt_id = SignetId::try_from(id.as_ref()).unwrap();
        assert_eq!(rt_id, id);
    }
}

#[test]
fn randomness_ratchet_and_sink_overflow_reject_fail_closed() {
    let rng = Randomness::from_keys_at([0x11u8; 32], [0x22u8; 32], 0);
    let snap0 = rng.run_key_snapshot();
    let d1 = rng.draw();
    let d2 = rng.draw();
    assert_ne!(d1, d2);
    let kg = rng.draw_for_keygen_with_os([0x33u8; 32]);
    assert_ne!(kg, snap0);

    let host = Signet::from_seed(&test_seed(9));
    let id = host.id();
    let dummy_sig = Imprint::from_bytes(&[0u8; IMPRINT_LEN]);
    let res = id.verify_with(&dummy_sig, |sink| {
        sink.__set_total_for_test(u64::MAX);
        sink.update(b"1");
        Ok::<(), ()>(())
    });
    assert_eq!(res, Err(VerifyError::StreamTooLong));

    let sig = host.imprint_with_opt_rand(&test_opt_rand(9), b"sink write test");
    assert!(id.verify_with(&sig, |sink| { std::io::Write::write_all(sink, b"sink write test") }).is_ok());
    assert!(id.verify_with(&sig, |sink| std::io::Write::write_all(sink, b"wrong bytes")).is_err());

    // Also test Sink::write (std::io::Write) & Sink overflow during imprint_with!
    let sig_w = host.imprint_with(&rng, |sink| std::io::Write::write_all(sink, b"imprint sink write")).unwrap();
    assert!(id.verify(b"imprint sink write", &sig_w).is_ok());
    assert!(id.verify(b"imprint sink wrong", &sig_w).is_err());
    let imp_ovf = host.imprint_with(&rng, |sink| {
        sink.set_total_for_test(u64::MAX);
        sink.update(b"1");
        Ok::<(), ()>(())
    });
    assert!(matches!(imp_ovf, Err(ImprintError::StreamTooLong)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("blincs_rng_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let st = dir.join("state.bin");
        Randomness::create(&st).unwrap();
        assert!(Randomness::create(&st).is_err(), "create must refuse overwrite");
        let sym = dir.join("sym.bin");
        symlink(&st, &sym).unwrap();
        assert!(Randomness::initialize(&sym).is_err(), "initialize must reject symlink");
        std::fs::set_permissions(&st, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Randomness::initialize(&st).is_err(), "initialize must reject 0o644");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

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

#[test]
fn blincs_spec_table5_15_domain_kats_and_table6_5_chunk_kats() {
    crate::params::ensure_init();
    let k_dom: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let k_msg: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x80 + i).unwrap());
    let b16: [u8; 16] = core::array::from_fn(|i| u8::try_from(0x10 + i).unwrap());
    let b32: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x20 + i).unwrap());
    let b64: [u8; 64] = core::array::from_fn(|i| u8::try_from(0x40 + i).unwrap());
    let m3: [u8; 3] = [0x00, 0x80, 0xFF];

    struct DomKat<'a> {
        name: &'a str,
        t_got: u64,
        t_want: u64,
        input: &'a [u8],
        out_len: usize,
        want_hex: &'a str,
    }

    let eng = HashEngine::new(k_dom, Dispatch::OnCore);
    // Independently computed by pure-Python `reference/blake3.py` (standard BLAKE3 XOF at `64 * t`).
    let dom_cases = [
        DomKat {
            name: "0x1 K_V",
            t_got: t_k_v(),
            t_want: 0x0058_c000_0000_0000,
            input: &b16,
            out_len: 32,
            want_hex: "d39688bc2ab99d5967508d8e5fb1a99a4bca2f7100a119a436678c04133787c6",
        },
        DomKat {
            name: "0x2 K_1",
            t_got: t_k_1(),
            t_want: 0x0098_c000_0000_0000,
            input: &b32,
            out_len: 32,
            want_hex: "6f10fc3dd393940a2a2e9bc4b484ddca173b0fc7168a5e3a877b9c7d27e39b28",
        },
        DomKat {
            name: "0x3 H_SUBSET",
            t_got: t_h_subset(0x12345),
            t_want: 0x00d8_c000_0001_2345,
            input: &b32,
            out_len: 32,
            want_hex: "b5c6b7b4ae46d05608cd03999e8f09e1259617a07d8a75bc821dc61be3404673",
        },
        DomKat {
            name: "0x4 FORS_PRF",
            t_got: t_fors_prf(0x0234_5678, 0x05a3),
            t_want: 0x0118_c023_4567_85a3,
            input: &[],
            out_len: 64,
            want_hex: "2385a82f719d1bbe3af8d6cf14d0b56da05c7431033f03adb9f893e7cf3aebbd1768c6f9626dbf33a012535f95819220ab657ba6bab7c4281b09a18b0e8e38b1",
        },
        DomKat {
            name: "0x5 FORS_LEAF",
            t_got: t_fors_leaf(0x0234_5678, 0x2abc),
            t_want: 0x0140_008d_159e_2abc,
            input: &b16,
            out_len: 16,
            want_hex: "0ad9a63f1fc85d38db83a7ac360ddf70",
        },
        DomKat {
            name: "0x6 FORS_NODE",
            t_got: t_fors_node(0x0234_5678, 5, 0x1234),
            t_want: 0x0180_0468_acf0_b234,
            input: &b32,
            out_len: 16,
            want_hex: "fdb8999968ef3c72dd0a8e40e7abe853",
        },
        DomKat {
            name: "0x7 H_COMMIT",
            t_got: t_h_commit(0x0234_5678, 1, 0),
            t_want: 0x01c0_0000_2345_6784,
            input: &b64,
            out_len: 16,
            want_hex: "2d781c021a4bbf3ed63a19787b26e410",
        },
        DomKat {
            name: "0x8 WOTS_PRF",
            t_got: t_wots_prf(2, 0xabcd, 0x0b),
            t_want: 0x0218_c010_000a_bcdb,
            input: &[],
            out_len: 64,
            want_hex: "a2785f8036f324e531c1fdd08fb50848b118047eec87dbafae0f3f685dcccf9a72ae2f7e4d818c1c6e6f141f5108c697e04cbb2ffbd0587a90fe2e859b6dea20",
        },
        DomKat {
            name: "0x9 WOTS_CHAIN",
            t_got: t_wots_chain(1, 0x12345, 0x2a, 2),
            t_want: 0x0240_0080_0123_45aa,
            input: &b16,
            out_len: 16,
            want_hex: "061eb4b6af31d8447afbde470fd368a9",
        },
        DomKat {
            name: "0xA WOTS_OTK",
            t_got: t_wots_otk(0, 0x0234_5678, 2, 0),
            t_want: 0x0280_0000_8d15_9e20,
            input: &b64,
            out_len: 16,
            want_hex: "24e437adff6e2e00246ec2d7784f7b22",
        },
        DomKat {
            name: "0xB HT_NODE",
            t_got: t_ht_node(2, 0, 16, 0),
            t_want: 0x02c0_2000_0008_0000,
            input: &b32,
            out_len: 16,
            want_hex: "63ab24fb55570b568c9ccbc39fc3ce77",
        },
        DomKat {
            name: "0xC H_WOTS",
            t_got: t_h_wots(1, 0x12345, 0x123456),
            t_want: 0x0310_0024_68b2_3456,
            input: &b16,
            out_len: 16,
            want_hex: "54ed20b84c2db343d1d784cc18271d7d",
        },
        DomKat {
            name: "0xD KDF_SALT",
            t_got: t_kdf_salt(),
            t_want: 0x0358_c000_0000_0000,
            input: &b64,
            out_len: 32,
            want_hex: "7b22e7dc0a33cdb181751867b2f95cd2773b29026e05f394d2ffb553e614704f",
        },
    ];
    for c in dom_cases {
        assert_eq!(c.t_got, c.t_want, "{} counter mismatch", c.name);
        if c.out_len == 64 {
            assert!(c.input.is_empty());
            let mut xof_out = [0u8; 64];
            let mut rdr = convenience::Hasher::new(Mode::Keyed(&k_dom), Some(0)).finalize_xof();
            rdr.set_position(c.t_got << 6);
            rdr.fill(&mut xof_out);
            assert_eq!(hex_encode(&xof_out), c.want_hex, "{} 64B XOF KAT mismatch", c.name);
        } else {
            let full = eng.compress_at(c.input, c.t_got);
            assert_eq!(hex_encode(&full[..c.out_len]), c.want_hex, "{} KAT mismatch", c.name);
        }
    }
    assert_eq!(hex_encode(convenience::hash_with(Mode::Keyed(&k_dom), &m3).as_bytes()), "48c200b12b14e46f77a8782ba8e544dced3be3451dc9156c03e2a2771b68590f");
    assert_eq!(hex_encode(convenience::hash_with(Mode::Keyed(&k_msg), &m3).as_bytes()), "19202c8b034aceebce1725c1838708c69c5159d341fd22c74b9a8170bf059536");

    let chunk_cases: [(usize, &str); 5] = [
        (0, "73492b19995d71cdb1e9d74decc09809eb732f1b00bc95c27cb15f9dd4d6478f"),
        (64, "cfaf838ff320e0d87301dcba02b1a4bb397d65119f57403df2817a51d4025f9b"),
        (65, "d8a45528bfa93a0d9b7bf4c840b68f64af0b9ad3d0bbd6c1421c2a4cf1cdf3b4"),
        (1_024, "f45a9249a627fdf1fcf13c0e6376f6a9a9b2056d6e1b5693a4b119a3453665f9"),
        (1_025, "82223147a9b804a0c3f9a921b8d8aee250d1a51bb76be72152e6d5e8f27349b3"),
    ];
    for (len, want_hex) in chunk_cases {
        let msg: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let got = crate::content::hash_message_slice(&k_dom, &msg);
        assert_eq!(hex_encode(&got), want_hex, "Table 6 chunk KAT mismatch at len={len}");
    }
}

#[test]
fn blincs_spec_tables7_8_e2e_kats_and_93_negative_conformance_cases() {
    let kat = include_str!("../test_vectors/blincs_0x63_kat.json");
    let seeds = extract_json_strings(kat, "seed");
    let opts = extract_json_strings(kat, "opt_rand");
    let msgs = extract_json_strings(kat, "message");
    let vks = extract_json_strings(kat, "vk");
    let sigs = extract_json_strings(kat, "sig");
    assert_eq!(seeds.len(), 3);

    let seed: [u8; SEED_LEN] = hex_decode(seeds[0]).try_into().unwrap();
    let host = Signet::from_seed(&seed);
    let id = host.id();
    assert_eq!(hex_encode(id.as_bytes()), vks[0]);
    assert_eq!(hex_encode(id.as_bytes()), "988f44c9f6cc806749de54a64deee520c53683fad1e63c40164992c917bb0635");
    for b_idx in 0..SIGNET_ID_LEN {
        let mut other = *id.as_bytes();
        other[b_idx] ^= 0x01;
        assert_ne!(SignetId::from_bytes(&other), id);
    }

    let mut flash_cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        flash_cache[slot] = *node;
    });
    assert_eq!(compact.id(), id);

    let kv_eng = HashEngine::new(*id.as_bytes(), Dispatch::OnCore);
    let pub_eng = HashEngine::new(host.pk.pub_key(), Dispatch::OnCore);
    let want_sig_b3 = [
        "489b9675949aea3aaa731d006c6d96c32374eb7f5298fe13be4c0659ead89f4f",
        "66478a1b4850d6a7a06ce074997c6f7ccb8efa44608e529ffbd4948d4882946b",
        "3e1a6a902b967fa0396f5aee91a40d984088ceecf3136c640b252d5000832d7b",
    ];
    let spec_neg_offsets = [0usize, 15, 31, 32, 44, 55, 56, 60, 64, 68, 72, 88, 104, 120, 136, 391, 392, 1416, 2440, 3464, 5000, IMPRINT_LEN - 1];
    let mut neg_checked = 0usize;

    let verify_both = |vid: &SignetId, m: &[u8], s: &[u8; IMPRINT_LEN]| {
        let r_slice = vid.verify_bytes(m, s);
        let imp = Imprint::from_bytes(s);
        let r_stream: Result<(), VerifyError<()>> = vid.verify_with(&imp, |sink| {
            sink.update(m);
            Ok(())
        });
        (r_slice, r_stream)
    };

    for i in 0..3 {
        assert_eq!(seeds[i], seeds[0], "vector {i} seed differs from shared seed");
        assert_eq!(vks[i], vks[0], "vector {i} vk differs from shared vk");
        let opt: [u8; 32] = hex_decode(opts[i]).try_into().unwrap();
        let msg = hex_decode(msgs[i]);
        let want_sig: [u8; IMPRINT_LEN] = hex_decode(sigs[i]).try_into().unwrap();

        let host_sig = host.imprint_with_opt_rand(&opt, &msg);
        assert_eq!(host_sig.as_bytes(), &want_sig, "KAT vector {i} Signet mismatch");
        assert_eq!(hex_encode(convenience::hash_with(Mode::Plain, &want_sig).as_bytes()), want_sig_b3[i]);

        let mut compact_sig = [0u8; IMPRINT_LEN];
        compact.imprint_into(&opt, &msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(&compact_sig, &want_sig, "KAT vector {i} CompactSignet mismatch");
        assert_eq!(verify_both(&id, &msg, &want_sig), (Ok(()), Ok(())));

        // All 31 normative §6.3 negative conformance cases per vector (93 total) + v[31] = 32/vector.
        assert!(SignetId::try_from(&id.as_bytes()[..31]).is_err());
        neg_checked += 1;
        let mut v33 = [0u8; 33];
        v33[..32].copy_from_slice(id.as_bytes());
        assert!(SignetId::try_from(v33.as_slice()).is_err());
        neg_checked += 1;
        assert!(Imprint::try_from(&want_sig[..IMPRINT_LEN - 1]).is_err());
        neg_checked += 1;
        let mut s_over = std::vec![0u8; IMPRINT_LEN + 1];
        s_over[..IMPRINT_LEN].copy_from_slice(&want_sig);
        assert!(Imprint::try_from(s_over.as_slice()).is_err());
        neg_checked += 1;

        let mut bad = want_sig;
        bad[WIRE_CTR_W_OFF..WIRE_CTR_W_OFF + 4].copy_from_slice(&CTR_W_LIMIT.to_le_bytes());
        assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;

        let r: [u8; 32] = want_sig[0..32].try_into().unwrap();
        let k_1 = kv_eng.compress_at(&r, t_k_1());
        let mu = crate::content::hash_message_slice(&k_1, &msg);
        let ctr_f = u32::from_le_bytes(want_sig[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].try_into().unwrap());
        let sub = parse_subset(&kv_eng.compress_at(&mu, t_h_subset(ctr_f))).unwrap();
        let ckpt0: [u8; N] = want_sig[WIRE_CKPTS_OFF..WIRE_CKPTS_OFF + N].try_into().unwrap();
        let bad_cw = (0..CTR_W_LIMIT).find(|&c| wots_digit_sum(&pub_eng.compress_at_n(&ckpt0, t_h_wots(0, sub.j, c))) != WOTS_SIGMA).unwrap();
        let mut bad = want_sig;
        bad[WIRE_CTR_W_OFF..WIRE_CTR_W_OFF + 4].copy_from_slice(&bad_cw.to_le_bytes());
        assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;

        let bad_cf = (0..1024u32).find(|&c| parse_subset(&kv_eng.compress_at(&mu, t_h_subset(c))).is_none()).unwrap();
        let mut bad = want_sig;
        bad[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].copy_from_slice(&bad_cf.to_le_bytes());
        assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;

        for &off in &spec_neg_offsets {
            let mut bad = want_sig;
            bad[off] ^= 0x01;
            assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)), "vector {i} accepted flip at {off}");
            neg_checked += 1;
        }

        let mut v_bad = *id.as_bytes();
        v_bad[0] ^= 0x01;
        assert_eq!(verify_both(&SignetId::from_bytes(&v_bad), &msg, &want_sig), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;
        let mut v_bad = *id.as_bytes();
        v_bad[31] ^= 0x01;
        assert_eq!(verify_both(&SignetId::from_bytes(&v_bad), &msg, &want_sig), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;
        let mut m_bad = msg.clone();
        if m_bad.is_empty() {
            m_bad.push(0x00);
        } else {
            m_bad[0] ^= 0x01;
        }
        assert_eq!(verify_both(&id, &m_bad, &want_sig), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;
    }
    assert_eq!(neg_checked, 96);
}

#[test]
#[ignore = "run with --ignored to regenerate test_vectors/blincs_0x63_kat.json"]
fn emit_canonical_0x63_kat_json() {
    let seed = canonical_kat_seed();
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let msgs: [&[u8]; 3] = [b"", b"BLINCS-128 (0x63) canonical", &[0xEEu8; 1025]];
    let mut json =
        String::from("{\n  \"suite\": \"BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16\",\n  \"pid\": \"0x63\",\n  \"imprint_len\": 6520,\n  \"vectors\": [\n");
    for (i, msg) in msgs.iter().enumerate() {
        let opt = test_opt_rand(u8::try_from(i + 1).unwrap());
        let sig = host.imprint_with_opt_rand(&opt, msg);
        assert_eq!(id.verify(msg, &sig), Ok(()));
        let comma = if i + 1 < msgs.len() { "," } else { "" };
        json.push_str(&format!(
            "    {{\n      \"seed\": \"{}\",\n      \"opt_rand\": \"{}\",\n      \"message\": \"{}\",\n      \"vk\": \"{}\",\n      \"sig\": \"{}\"\n    }}{comma}\n",
            hex_encode(&seed),
            hex_encode(&opt),
            hex_encode(msg),
            hex_encode(id.as_bytes()),
            hex_encode(sig.as_bytes()),
        ));
    }
    json.push_str("  ]\n}\n");
    std::fs::write("test_vectors/blincs_0x63_kat.json", json).unwrap();
}
