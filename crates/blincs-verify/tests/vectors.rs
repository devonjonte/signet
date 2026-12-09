use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use blincs_verify::{IMPRINT_LEN, InvalidImprint, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, StreamVerifyError, VerifyError};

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
fn constants_match_blincs_0x63_spec() {
    assert_eq!(PID, 0x63);
    assert_eq!(IMPRINT_LEN, 6_520);
    assert_eq!(SIGNET_ID_LEN, 32);
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16");
}

#[test]
fn rejects_all_zero_and_corrupted_inputs() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let zero_sig = [0u8; IMPRINT_LEN];
    assert_eq!(id.verify(b"", &zero_sig), Err(InvalidImprint));

    let mut pos = 0usize;
    let res: Result<(), StreamVerifyError<()>> = id.verify_streaming(
        |dst| {
            dst.copy_from_slice(&zero_sig[pos..pos + dst.len()]);
            pos += dst.len();
            Ok(())
        },
        |sink| {
            sink.update(b"");
            Ok(())
        },
    );
    assert_eq!(res, Err(StreamVerifyError::InvalidImprint));
}

#[test]
fn canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming() {
    let kat = include_str!("../../../test_vectors/blincs_0x63_kat.json");
    let msgs = extract_json_strings(kat, "message");
    let vks = extract_json_strings(kat, "vk");
    let sigs = extract_json_strings(kat, "sig");
    assert_eq!(msgs.len(), 3);
    assert_eq!(vks.len(), 3);
    assert_eq!(sigs.len(), 3);

    for i in 0..msgs.len() {
        let msg = hex_decode(msgs[i]);
        let vk_vec = hex_decode(vks[i]);
        let sig_vec = hex_decode(sigs[i]);
        let vk: [u8; SIGNET_ID_LEN] = vk_vec.try_into().expect("32 B vk");
        let sig: [u8; IMPRINT_LEN] = sig_vec.try_into().expect("6,520 B sig");
        let id = SignetId::from_bytes(&vk);

        // Slice verify
        assert_eq!(id.verify(&msg, &sig), Ok(()), "KAT {i} slice verify failed");

        // Monotonic forward-streaming verify (0 -> 6,520)
        let mut cursor = 0usize;
        let res: Result<(), StreamVerifyError<()>> = id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&sig[cursor..cursor + dst.len()]);
                cursor += dst.len();
                Ok(())
            },
            |sink| {
                sink.update(&msg);
                Ok(())
            },
        );
        assert_eq!(res, Ok(()), "KAT {i} streaming verify failed");
        assert_eq!(cursor, IMPRINT_LEN);

        assert_eq!(SignetId::from_bytes(&vk), id);
        for b_idx in 0..SIGNET_ID_LEN {
            let mut other = vk;
            other[b_idx] ^= 0x01;
            assert_ne!(SignetId::from_bytes(&other), id);
        }

        // All 26 negative conformance cases per vector (78 total) on BOTH slice & streaming.
        let verify_stream = |vid: &SignetId, m: &[u8], s: &[u8]| -> Result<usize, (StreamVerifyError<&'static str>, usize)> {
            let mut cur = 0usize;
            let res: Result<(), StreamVerifyError<&'static str>> = vid.verify_streaming(
                |dst| {
                    let Some(end) = cur.checked_add(dst.len()) else {
                        return Err("overflow");
                    };
                    if end > s.len() {
                        return Err("eof");
                    }
                    dst.copy_from_slice(&s[cur..end]);
                    cur = end;
                    Ok(())
                },
                |sink| {
                    sink.update(m);
                    Ok(())
                },
            );
            match res {
                Ok(()) => Ok(cur),
                Err(e) => Err((e, cur)),
            }
        };

        let mut neg_cases = 0usize;
        // 1. Truncated/oversized v ({31, 33}) and sig ({6519, 6521}).
        assert!(SignetId::try_from(&vk[..31]).is_err());
        neg_cases += 1;
        let mut vk33 = [0u8; 33];
        vk33[..32].copy_from_slice(&vk);
        assert!(SignetId::try_from(vk33.as_slice()).is_err());
        neg_cases += 1;
        assert!(<&[u8; IMPRINT_LEN]>::try_from(&sig[..IMPRINT_LEN - 1]).is_err());
        assert_eq!(verify_stream(&id, &msg, &sig[..IMPRINT_LEN - 1]).unwrap_err().0, StreamVerifyError::Reader("eof"));
        neg_cases += 1;
        let mut sig_over = vec![0u8; IMPRINT_LEN + 1];
        sig_over[..IMPRINT_LEN].copy_from_slice(&sig);
        assert!(<&[u8; IMPRINT_LEN]>::try_from(sig_over.as_slice()).is_err());
        assert_eq!(verify_stream(&id, &msg, &sig_over), Ok(IMPRINT_LEN));
        assert!(sig_over.len() > IMPRINT_LEN);
        neg_cases += 1;

        // 2. Out-of-range ctr_w0 = 2^21; wrong-sum ctr_w0 < 2^21; bad ctr_f (gf != 0).
        let mut pub_key = [0u8; 32];
        pub_key[..24].copy_from_slice(&sig[32..56]);
        pub_key[24..31].copy_from_slice(b"BLINCS\0");
        pub_key[31] = PID;
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();
        let kv_th = TreeHasher::new(Mode::Keyed(&vk)).on_this_core();
        let k_1 = *kv_th.compress_at(&sig[0..32], (0x2u64 << 54) | ((PID as u64) << 46)).as_bytes();
        let mu = *convenience::hash_with(Mode::Keyed(&k_1), &msg).as_bytes();
        let orig_cf = u32::from_le_bytes(sig[56..60].try_into().unwrap());
        let x0_ok = *kv_th.compress_at(&mu, (0x3u64 << 54) | ((PID as u64) << 46) | u64::from(orig_cf)).as_bytes();
        let j = u32::from_le_bytes(x0_ok[0..4].try_into().unwrap()) & ((1u32 << 31) - 1);

        let mut bad_ctr_w_lim = sig;
        bad_ctr_w_lim[60..64].copy_from_slice(&(1u32 << 21).to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_ctr_w_lim), Err(InvalidImprint));
        // Must reject ctr_w >= 2^21 before hashing M (never invokes message producer).
        let mut fed = false;
        assert_eq!(
            id.verify_with(&bad_ctr_w_lim, |_sink| -> Result<(), ()> {
                fed = true;
                Ok(())
            }),
            Err(VerifyError::InvalidImprint)
        );
        assert!(!fed, "verify_with must reject ctr_w >= 2^21 before invoking feed");
        let mut cur_lim = 0usize;
        let res_lim: Result<(), StreamVerifyError<&'static str>> = id.verify_streaming(
            |buf| {
                buf.copy_from_slice(&bad_ctr_w_lim[cur_lim..cur_lim + buf.len()]);
                cur_lim += buf.len();
                Ok(())
            },
            |_sink| {
                fed = true;
                Ok(())
            },
        );
        assert_eq!(res_lim, Err(StreamVerifyError::InvalidImprint));
        assert_eq!(cur_lim, 136);
        assert!(!fed, "verify_streaming must reject ctr_w >= 2^21 before invoking feed_message");
        neg_cases += 1;

        let bad_cw = (0..(1u32 << 21))
            .find(|&c| {
                let h = *pub_th.compress_at(&sig[72..88], (0xCu64 << 54) | (u64::from(j) << 21) | u64::from(c)).as_bytes();
                let sum: u32 = h[..16].iter().map(|&b| u32::from((b & 3) + ((b >> 2) & 3) + ((b >> 4) & 3) + ((b >> 6) & 3))).sum();
                sum != 72
            })
            .unwrap();
        let mut bad_wots_sum = sig;
        bad_wots_sum[60..64].copy_from_slice(&bad_cw.to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_wots_sum), Err(InvalidImprint));
        let (err, read) = verify_stream(&id, &msg, &bad_wots_sum).unwrap_err();
        assert_eq!(err, StreamVerifyError::InvalidImprint);
        assert!(read <= 392);
        neg_cases += 1;

        let bad_cf = (0..1024u32)
            .find(|&c| {
                let x = *kv_th.compress_at(&mu, (0x3u64 << 54) | ((PID as u64) << 46) | u64::from(c)).as_bytes();
                x[4] != 0
            })
            .unwrap();
        let mut bad_ctr_f = sig;
        bad_ctr_f[56..60].copy_from_slice(&bad_cf.to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_ctr_f), Err(InvalidImprint));
        let (err, read) = verify_stream(&id, &msg, &bad_ctr_f).unwrap_err();
        assert_eq!(err, StreamVerifyError::InvalidImprint);
        assert!(read <= 136);
        neg_cases += 1;

        // 3. Single-bit flips at all 22 normative §6.3 wire offsets (including pk_seed at 32, 44, 55).
        for off in [0usize, 15, 31, 32, 44, 55, 56, 60, 64, 68, 72, 88, 104, 120, 136, 391, 392, 1416, 2440, 3464, 5000, IMPRINT_LEN - 1] {
            let mut bad = sig;
            bad[off] ^= 0x01;
            assert_eq!(id.verify(&msg, &bad), Err(InvalidImprint), "KAT {i} slice accepted flip at {off}");
            let (err, _) = verify_stream(&id, &msg, &bad).unwrap_err();
            assert_eq!(err, StreamVerifyError::InvalidImprint, "KAT {i} streaming accepted flip at {off}");
            neg_cases += 1;
        }

        // 4. Single-bit flips in v[0], v[31], and M (both slice & streaming).
        let mut vk_bad0 = vk;
        vk_bad0[0] ^= 0x01;
        let id_bad0 = SignetId::from_bytes(&vk_bad0);
        assert_eq!(id_bad0.verify(&msg, &sig), Err(InvalidImprint));
        assert_eq!(verify_stream(&id_bad0, &msg, &sig).unwrap_err().0, StreamVerifyError::InvalidImprint);
        neg_cases += 1;

        let mut vk_bad31 = vk;
        vk_bad31[31] ^= 0x01;
        let id_bad31 = SignetId::from_bytes(&vk_bad31);
        assert_eq!(id_bad31.verify(&msg, &sig), Err(InvalidImprint));
        assert_eq!(verify_stream(&id_bad31, &msg, &sig).unwrap_err().0, StreamVerifyError::InvalidImprint);
        neg_cases += 1;

        let mut msg_bad = msg.clone();
        if msg_bad.is_empty() {
            msg_bad.push(0x00);
        } else {
            msg_bad[0] ^= 0x01;
        }
        assert_eq!(id.verify(&msg_bad, &sig), Err(InvalidImprint));
        assert_eq!(verify_stream(&id, &msg_bad, &sig).unwrap_err().0, StreamVerifyError::InvalidImprint);
        neg_cases += 1;

        // 31 normative BLINCS_SPEC §6.3 cases per vector (93 total) + extra v[31] flip = 32/vector.
        assert_eq!(neg_cases, 32);

        // Additional interior wave-0 HT lanes (L0, L1, L2_lo, L2_hi -> isolates comp_vk == vk!),
        // wave-7 special 19-lane HT slots (5960 = L1[7], 5976 = L2_lo[7], 5992 = L2_hi[7]), and wave-8/9 boundaries.
        for off in [3464 + 16 * 16, 3464 + 17 * 16, 3464 + 18 * 16, 3464 + 19 * 16, 5704usize, 5960, 5976, 5992, 6008, 6264] {
            let mut bad = sig;
            bad[off] ^= 0x01;
            assert_eq!(id.verify(&msg, &bad), Err(InvalidImprint));
            assert_eq!(verify_stream(&id, &msg, &bad).unwrap_err().0, StreamVerifyError::InvalidImprint);
        }
    }
}
