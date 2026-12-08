use crate::coding::{decode_wots_digits, parse_subset, wots_digit_sum};
use crate::engine::{Dispatch, HashEngine};
use crate::params::{
    CTR_W_LIMIT, IMPRINT_LEN, N, PID, SEED_LEN, SIGNET_ID_LEN, TOP_CACHE_LEN, WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF, WIRE_FORS_LEAVES_OFF,
    WIRE_MERKLE_OFF, WIRE_SALT_OFF, WIRE_WOTS_OFF, WOTS_SIGMA, expand_pub_key, t_fors_leaf, t_fors_node, t_fors_prf, t_h_commit, t_h_subset, t_h_wots,
    t_ht_node, t_k_1, t_k_v, t_kdf_salt, t_wots_chain, t_wots_otk, t_wots_prf,
};
use crate::{CompactSignet, Imprint, ImprintError, InvalidImprint, Randomness, Signet, SignetId, TOP_CACHE_SLOTS, VerifyError};
use blake3_servil_core::{Mode, convenience};
use std::sync::atomic::{AtomicUsize, Ordering};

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
        t_fors_prf((1 << 31) - 1, 4095),
        t_fors_leaf((1 << 31) - 1, 8191),
        t_fors_node((1 << 31) - 1, 9, 4095),
        t_h_commit((1 << 31) - 1, 1, 3),
        t_wots_prf(2, (1 << 31) - 1, 31),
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
    // Check pub_key layout: pk_seed(16) || b"BLINCS-128-PUB\0"(15) || PID(0x60)
    let pk = expand_pub_key(&[0x11u8; N]);
    assert_eq!(&pk[..16], &[0x11u8; 16]);
    assert_eq!(&pk[16..31], b"BLINCS-128-PUB\0");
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
    assert_eq!(flash_cache[1], host_id.as_bytes()[16..32], "Flash cache root slot 1 must equal vk.root");

    // Reconstruct CompactSignet from (seed, id) instantaneously.
    let compact_fast = CompactSignet::from_seed_and_id(&seed, host_id);
    assert_eq!(compact_fast.id(), host_id);

    let verify_id = blincs_verify::SignetId::from_bytes(host_id.as_bytes());
    let messages: [&[u8]; 5] = [b"", b"a", &[0x5Au8; 64], b"hello, BLINCS-128 0x60!", &[0xA5u8; 2048]];

    for (idx, msg) in messages.iter().enumerate() {
        let opt = test_opt_rand(u8::try_from(idx + 1).unwrap());
        let host_sig = host.imprint_with_opt_rand(&opt, msg);
        assert_eq!(host_sig.as_bytes().len(), IMPRINT_LEN);

        // CompactSignet must emit the EXACT SAME 6,240 bytes bit-for-bit!
        let mut compact_sig = [0u8; IMPRINT_LEN];
        compact_fast.imprint_into(&opt, msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(host_sig.as_bytes(), &compact_sig, "Host vs Compact signature mismatch on msg {idx}");

        // 1. blincs::SignetId::verify
        assert_eq!(host_id.verify(msg, &host_sig), Ok(()));
        // 2. blincs_verify::SignetId::verify (slice path)
        assert_eq!(verify_id.verify(msg, host_sig.as_bytes()), Ok(()));
        // 3. blincs_verify::SignetId::verify_streaming (monotonic 0 -> 6,240 forward stream)
        let mut cursor = 0usize;
        let stream_res: Result<(), blincs_verify::StreamVerifyError<()>> = verify_id.verify_streaming(
            |dst| {
                let end = cursor + dst.len();
                assert!(end <= IMPRINT_LEN);
                dst.copy_from_slice(&host_sig.as_bytes()[cursor..end]);
                cursor = end;
                Ok(())
            },
            |k_1| Ok(*convenience::hash_with(Mode::Keyed(k_1), msg).as_bytes()),
        );
        assert_eq!(stream_res, Ok(()));
        assert_eq!(cursor, IMPRINT_LEN, "Streaming verifier must consume all 6,240 bytes exactly once");
    }
}

#[test]
fn exhaustive_negative_tamper_and_suf_cma_checks() {
    let seed = test_seed(7);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let verify_id = blincs_verify::SignetId::from_bytes(id.as_bytes());
    let msg = b"BLINCS-128 0x60 SUF-CMA tamper test payload";
    let opt = test_opt_rand(99);
    let sig = host.imprint_with_opt_rand(&opt, msg);

    // Every wire section boundary + interior byte flip must be rejected by BOTH verifiers (and streaming)!
    let offsets = [
        WIRE_SALT_OFF,
        WIRE_SALT_OFF + 31,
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
        WIRE_MERKLE_OFF + 320,
        WIRE_MERKLE_OFF + 2240, // wave 7 (19 lanes)
        WIRE_MERKLE_OFF + 2544, // wave 8 (16 lanes)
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
            |k_1| Ok(*convenience::hash_with(Mode::Keyed(k_1), msg).as_bytes()),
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
    let mut wrong_root = *id.as_bytes();
    wrong_root[SIGNET_ID_LEN - 1] ^= 0x01;
    assert_eq!(SignetId::from_bytes(&wrong_root).verify(msg, &sig), Err(InvalidImprint));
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
fn generate_and_verify_deterministic_kat_vectors() {
    // Verify deterministic Signet KATs match standard-BLAKE3 parse_subset / H_WOTS invariants.
    let seed = test_seed(0x60);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let kv = HashEngine::new(id.pk().k_v(), Dispatch::OnCore);
    let pub_eng = HashEngine::new(id.pk().pub_key(), Dispatch::OnCore);

    for (i, msg) in [b"".as_slice(), b"BLINCS-128 0x60 KAT", &[0xEEu8; 1025]].iter().enumerate() {
        let opt = test_opt_rand(u8::try_from(i).unwrap());
        let sig = host.imprint_with_opt_rand(&opt, msg);
        assert_eq!(id.verify(msg, &sig), Ok(()));
        let b = sig.as_bytes();
        let ctr_f = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
        let r: [u8; 32] = b[0..32].try_into().unwrap();
        let k_1 = id.pk().derive_k1(&r);
        let mu = *convenience::hash_with(Mode::Keyed(&k_1), msg).as_bytes();
        // Verify ctr_f is truly the smallest valid counter!
        for c in 0..ctr_f {
            assert!(parse_subset(&kv.compress_at(&mu, t_h_subset(c))).is_none());
        }
        let sub = parse_subset(&kv.compress_at(&mu, t_h_subset(ctr_f))).unwrap();
        let gi = [sub.j, sub.j >> 7, sub.j >> 15];
        for l in 0..3 {
            let ctr_w = u32::from_le_bytes([b[36 + 4 * l], b[37 + 4 * l], b[38 + 4 * l], b[39 + 4 * l]]);
            let ckpt: [u8; N] = b[48 + 16 * l..64 + 16 * l].try_into().unwrap();
            let hw = pub_eng.compress_at_n(&ckpt, t_h_wots(u8::try_from(l).unwrap(), gi[l], ctr_w));
            assert_eq!(wots_digit_sum(&hw), WOTS_SIGMA);
        }
        // Check TryFrom<&[u8]> round-trip on Imprint & SignetId.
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

    // Sink overflow past u64::MAX must return VerifyError::StreamTooLong fail-closed.
    let host = Signet::from_seed(&test_seed(9));
    let id = host.id();
    let dummy_sig = Imprint::from_bytes(&[0u8; IMPRINT_LEN]);
    let res = id.verify_with(&dummy_sig, |sink| {
        sink.set_total_for_test(u64::MAX);
        sink.update(b"1");
        Ok::<(), ()>(())
    });
    assert_eq!(res, Err(VerifyError::StreamTooLong));

    // std::io::Write on Sink must feed message bytes identically to slice verify.
    let sig = host.imprint_with_opt_rand(&test_opt_rand(9), b"sink write test");
    assert!(id.verify_with(&sig, |sink| { std::io::Write::write_all(sink, b"sink write test") }).is_ok());
    assert!(id.verify_with(&sig, |sink| std::io::Write::write_all(sink, b"wrong bytes")).is_err());

    // Hostile Randomness state paths (symlink, group-readable mode, existing file on create).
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
    let dom_cases = [
        DomKat {
            name: "0x1 K_V",
            t_got: t_k_v(),
            t_want: 0x0058_0000_0000_0000,
            input: &b16,
            out_len: 32,
            want_hex: "e3c81fc636e84829ded8b14b9987c66abb3f9ac33d703ca80c8336bf4e6f23ed",
        },
        DomKat {
            name: "0x2 K_1",
            t_got: t_k_1(),
            t_want: 0x0098_0000_0000_0000,
            input: &b32,
            out_len: 32,
            want_hex: "eec852912e1f654a15e02e5e7651eebb451f7065f50c98c6864a5d9655bfff85",
        },
        DomKat {
            name: "0x3 H_SUBSET",
            t_got: t_h_subset(0x12345),
            t_want: 0x00d8_0000_0001_2345,
            input: &b32,
            out_len: 32,
            want_hex: "d46ccb5c54797a0c8463b8901c66659e7c39702b75d726820cf01c5635ce2c7f",
        },
        DomKat {
            name: "0x4 FORS_PRF",
            t_got: t_fors_prf(0x1234_5678, 0x5a3),
            t_want: 0x0118_0123_4567_85a3,
            input: &[],
            out_len: 32,
            want_hex: "b7de542d02949a2147e60fe550a0bbbe6f250e63de76ef2ccd52822063826bf8",
        },
        DomKat {
            name: "0x5 FORS_LEAF",
            t_got: t_fors_leaf(0x1234_5678, 0x1abc),
            t_want: 0x0140_0246_8acf_1abc,
            input: &b16,
            out_len: 16,
            want_hex: "b165725c2320a49cecfce96238dc6693",
        },
        DomKat {
            name: "0x6 FORS_NODE",
            t_got: t_fors_node(0x1234_5678, 5, 0x123),
            t_want: 0x0180_1234_5678_5123,
            input: &b32,
            out_len: 16,
            want_hex: "f119d965d280a54d45385b2187be74b3",
        },
        DomKat {
            name: "0x7 H_COMMIT",
            t_got: t_h_commit(0x1234_5678, 1, 0),
            t_want: 0x01c0_0001_2345_6784,
            input: &b64,
            out_len: 16,
            want_hex: "241416852529f884aff6cf1a6bf110de",
        },
        DomKat {
            name: "0x8 WOTS_PRF",
            t_got: t_wots_prf(2, 0xabcd, 0x11),
            t_want: 0x0218_0020_0015_79b1,
            input: &[],
            out_len: 32,
            want_hex: "4a284a07fdfc7b575764743b761d84980a4fa28402948f5e23828ea8684fec12",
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
            t_got: t_wots_otk(0, 0x1234_5678, 2, 0),
            t_want: 0x0280_0004_8d15_9e20,
            input: &b64,
            out_len: 16,
            want_hex: "1da540481cfb0f57e219a7b67eb80dd1",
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
            t_want: 0x0358_0000_0000_0000,
            input: &b64,
            out_len: 32,
            want_hex: "68b9ce7bcdbd16401993f8b5a3ce6f80a290f0fb4708468242eddfe3499ca74b",
        },
    ];
    for c in dom_cases {
        assert_eq!(c.t_got, c.t_want, "{} counter mismatch", c.name);
        let full = eng.compress_at(c.input, c.t_got);
        assert_eq!(hex_encode(&full[..c.out_len]), c.want_hex, "{} KAT mismatch", c.name);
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
fn blincs_spec_tables7_8_e2e_kats_and_72_negative_conformance_cases() {
    let kat = include_str!("../test_vectors/blincs_0x60_kat.json");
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
    for b_idx in 0..SIGNET_ID_LEN {
        let mut other = *id.as_bytes();
        other[b_idx] ^= 0x01;
        assert_ne!(SignetId::from_bytes(&other), id);
    }
    assert_eq!(hex_encode(&id.pk().k_v()), "fce91402a7c16e46a30aa903151bc7a1fa8fcc797c058c5b622f17d7dd22fb5a");

    let mut flash_cache = std::vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
        flash_cache[slot] = *node;
    });
    assert_eq!(compact.id(), id);

    let kv_eng = HashEngine::new(id.pk().k_v(), Dispatch::OnCore);
    let pub_eng = HashEngine::new(id.pk().pub_key(), Dispatch::OnCore);
    let want_sig_b3 = [
        "08983e0a966abb2a8cf4c1eb710849ab810eaa8aee96f2559806c26e181fd147",
        "67d66d6b5ba5702239511a8a0aaabc90d7f33ae15a5bb4a08231fe1d81402f78",
        "66d27c61b69d86af6bfa5e8fb10afcfd8b59595e0fcacde0f8f1311f6f69be82",
    ];
    let spec_neg_offsets = [0usize, 31, 32, 36, 48, 64, 80, 96, 112, 368, 1392, 2416, 3440, 6239];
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
        assert_eq!(host_sig.as_bytes(), &want_sig, "Table 7/8 vector {i} Signet mismatch");
        assert_eq!(hex_encode(convenience::hash_with(Mode::Plain, &want_sig).as_bytes()), want_sig_b3[i]);

        let mut compact_sig = [0u8; IMPRINT_LEN];
        compact.imprint_into(&opt, &msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(&compact_sig, &want_sig, "Table 7/8 vector {i} CompactSignet mismatch");
        assert_eq!(verify_both(&id, &msg, &want_sig), (Ok(()), Ok(())));

        // BLINCS_SPEC.tex §6.3: all 24 negative conformance cases per vector (72 total) on both verify_bytes & verify_with.
        // 1. Truncated/oversized v ({31, 33}) and sig ({6239, 6241}).
        assert!(SignetId::try_from(&id.as_bytes()[..31]).is_err());
        neg_checked += 1;
        let mut v33 = [0u8; 33];
        v33[..32].copy_from_slice(id.as_bytes());
        assert!(SignetId::try_from(v33.as_slice()).is_err());
        neg_checked += 1;
        assert!(Imprint::try_from(&want_sig[..IMPRINT_LEN - 1]).is_err());
        neg_checked += 1;
        let mut s6241 = std::vec![0u8; IMPRINT_LEN + 1];
        s6241[..IMPRINT_LEN].copy_from_slice(&want_sig);
        assert!(Imprint::try_from(s6241.as_slice()).is_err());
        neg_checked += 1;

        // 2. ctr_w0 = 2^21; wrong-sum ctr_w0 < 2^21; bad ctr_f (gf != 0).
        let mut bad = want_sig;
        bad[WIRE_CTR_W_OFF..WIRE_CTR_W_OFF + 4].copy_from_slice(&CTR_W_LIMIT.to_le_bytes());
        assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)));
        neg_checked += 1;

        let r: [u8; 32] = want_sig[0..32].try_into().unwrap();
        let k_1 = id.pk().derive_k1(&r);
        let mu = crate::content::hash_message_slice(&k_1, &msg);
        let ctr_f = u32::from_le_bytes(want_sig[32..36].try_into().unwrap());
        let sub = parse_subset(&kv_eng.compress_at(&mu, t_h_subset(ctr_f))).unwrap();
        let ckpt0: [u8; N] = want_sig[48..64].try_into().unwrap();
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

        // 3. Single-bit flips at all 14 normative wire offsets.
        for &off in &spec_neg_offsets {
            let mut bad = want_sig;
            bad[off] ^= 0x01;
            assert_eq!(verify_both(&id, &msg, &bad), (Err(InvalidImprint), Err(VerifyError::InvalidImprint)), "vector {i} accepted flip at {off}");
            neg_checked += 1;
        }

        // 4. Single-bit flips in v[0], v[31], and M.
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
    assert_eq!(neg_checked, 72);
}

#[test]
#[ignore = "run with --ignored to regenerate test_vectors/blincs_0x60_kat.json"]
fn emit_canonical_0x60_kat_json() {
    let seed = test_seed(0x60);
    let host = Signet::from_seed(&seed);
    let id = host.id();
    let msgs: [&[u8]; 3] = [b"", b"BLINCS-128 (0x60) canonical", &[0xEEu8; 1025]];
    let mut json =
        String::from("{\n  \"pid\": \"0x60\",\n  \"suite\": \"BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16\",\n  \"imprint_len\": 6240,\n  \"vectors\": [\n");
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
    std::fs::write("test_vectors/blincs_0x60_kat.json", json).unwrap();
}
