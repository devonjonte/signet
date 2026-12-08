use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use blincs_verify::{IMPRINT_LEN, InvalidImprint, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, StreamVerifyError};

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
fn constants_match_blincs_0x60_spec() {
    assert_eq!(PID, 0x60);
    assert_eq!(IMPRINT_LEN, 6_240);
    assert_eq!(SIGNET_ID_LEN, 32);
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16");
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
        |_k1| Ok([0u8; 32]),
    );
    assert_eq!(res, Err(StreamVerifyError::InvalidImprint));
}

#[test]
fn canonical_blincs_0x60_kat_vectors_verify_slice_and_streaming() {
    let kat = include_str!("../../../test_vectors/blincs_0x60_kat.json");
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
        let sig: [u8; IMPRINT_LEN] = sig_vec.try_into().expect("6,240 B sig");
        let id = SignetId::from_bytes(&vk);

        // Slice verify
        assert_eq!(id.verify(&msg, &sig), Ok(()), "KAT {i} slice verify failed");

        // Monotonic forward-streaming verify (0 -> 6,240)
        let mut cursor = 0usize;
        let res: Result<(), StreamVerifyError<()>> = id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&sig[cursor..cursor + dst.len()]);
                cursor += dst.len();
                Ok(())
            },
            |k_1| Ok(*convenience::hash_with(Mode::Keyed(k_1), &msg).as_bytes()),
        );
        assert_eq!(res, Ok(()), "KAT {i} streaming verify failed");
        assert_eq!(cursor, IMPRINT_LEN);

        assert_eq!(SignetId::from_bytes(&vk), id);
        for b_idx in 0..SIGNET_ID_LEN {
            let mut other = vk;
            other[b_idx] ^= 0x01;
            assert_ne!(SignetId::from_bytes(&other), id);
        }

        // BLINCS_SPEC.tex §6.3: all 24 negative conformance cases per vector (72 total) on BOTH slice & streaming.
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
                |k_1| Ok(*convenience::hash_with(Mode::Keyed(k_1), m).as_bytes()),
            );
            match res {
                Ok(()) => Ok(cur),
                Err(e) => Err((e, cur)),
            }
        };

        let mut neg_cases = 0usize;
        // 1. Truncated/oversized v ({31, 33}) and sig ({6239, 6241}), including streaming EOF at 6239 B & trailing byte detection at 6241 B.
        assert!(SignetId::try_from(&vk[..31]).is_err());
        neg_cases += 1;
        let mut vk33 = [0u8; 33];
        vk33[..32].copy_from_slice(&vk);
        assert!(SignetId::try_from(vk33.as_slice()).is_err());
        neg_cases += 1;
        assert!(<&[u8; IMPRINT_LEN]>::try_from(&sig[..IMPRINT_LEN - 1]).is_err());
        assert_eq!(verify_stream(&id, &msg, &sig[..IMPRINT_LEN - 1]).unwrap_err().0, StreamVerifyError::Reader("eof"));
        neg_cases += 1;
        let mut sig6241 = vec![0u8; IMPRINT_LEN + 1];
        sig6241[..IMPRINT_LEN].copy_from_slice(&sig);
        assert!(<&[u8; IMPRINT_LEN]>::try_from(sig6241.as_slice()).is_err());
        // Streaming consumes exactly 6,240 bytes; caller detects 1 unconsumed trailing byte.
        assert_eq!(verify_stream(&id, &msg, &sig6241), Ok(IMPRINT_LEN));
        assert!(sig6241.len() > IMPRINT_LEN);
        neg_cases += 1;

        // 2. Out-of-range ctr_w0 = 2^21; wrong-sum ctr_w0 < 2^21; bad ctr_f (gf != 0).
        let mut pub_key = [0u8; 32];
        pub_key[..16].copy_from_slice(&vk[..16]);
        pub_key[16..31].copy_from_slice(b"BLINCS-128-PUB\0");
        pub_key[31] = PID;
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();
        let kv = *pub_th.compress_at(&vk[16..32], (0x1u64 << 54) | ((PID as u64) << 46)).as_bytes();
        let kv_th = TreeHasher::new(Mode::Keyed(&kv)).on_this_core();
        let k_1 = *kv_th.compress_at(&sig[0..32], (0x2u64 << 54) | ((PID as u64) << 46)).as_bytes();
        let mu = *convenience::hash_with(Mode::Keyed(&k_1), &msg).as_bytes();
        let orig_cf = u32::from_le_bytes(sig[32..36].try_into().unwrap());
        let x0_ok = *kv_th.compress_at(&mu, (0x3u64 << 54) | ((PID as u64) << 46) | u64::from(orig_cf)).as_bytes();
        let j = u32::from_le_bytes(x0_ok[0..4].try_into().unwrap()) & ((1u32 << 31) - 1);

        let mut bad_ctr_w_lim = sig;
        bad_ctr_w_lim[36..40].copy_from_slice(&(1u32 << 21).to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_ctr_w_lim), Err(InvalidImprint));
        let (err, read) = verify_stream(&id, &msg, &bad_ctr_w_lim).unwrap_err();
        assert_eq!(err, StreamVerifyError::InvalidImprint);
        assert!(read <= 112);
        neg_cases += 1;

        let bad_cw = (0..(1u32 << 21))
            .find(|&c| {
                let h = *pub_th.compress_at(&sig[48..64], (0xCu64 << 54) | (u64::from(j) << 21) | u64::from(c)).as_bytes();
                let sum: u32 = h[..16].iter().map(|&b| u32::from((b & 3) + ((b >> 2) & 3) + ((b >> 4) & 3) + ((b >> 6) & 3))).sum();
                sum != 68
            })
            .unwrap();
        let mut bad_wots_sum = sig;
        bad_wots_sum[36..40].copy_from_slice(&bad_cw.to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_wots_sum), Err(InvalidImprint));
        let (err, read) = verify_stream(&id, &msg, &bad_wots_sum).unwrap_err();
        assert_eq!(err, StreamVerifyError::InvalidImprint);
        assert!(read <= 368);
        neg_cases += 1;

        let bad_cf = (0..1024u32)
            .find(|&c| {
                let x = *kv_th.compress_at(&mu, (0x3u64 << 54) | ((PID as u64) << 46) | u64::from(c)).as_bytes();
                (u16::from_le_bytes([x[4], x[5]]) & ((1u16 << 14) - 1)) != 0
            })
            .unwrap();
        let mut bad_ctr_f = sig;
        bad_ctr_f[32..36].copy_from_slice(&bad_cf.to_le_bytes());
        assert_eq!(id.verify(&msg, &bad_ctr_f), Err(InvalidImprint));
        let (err, read) = verify_stream(&id, &msg, &bad_ctr_f).unwrap_err();
        assert_eq!(err, StreamVerifyError::InvalidImprint);
        assert!(read <= 112);
        neg_cases += 1;

        // 3. Single-bit flips at all 14 normative wire offsets (both slice & streaming).
        for off in [0usize, 31, 32, 36, 48, 64, 80, 96, 112, 368, 1392, 2416, 3440, 6239] {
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

        assert_eq!(neg_cases, 24);

        // Additional interior wave-7/wave-8 boundary flips.
        for off in [5680usize, 5984] {
            let mut bad = sig;
            bad[off] ^= 0x01;
            assert_eq!(id.verify(&msg, &bad), Err(InvalidImprint));
            assert_eq!(verify_stream(&id, &msg, &bad).unwrap_err().0, StreamVerifyError::InvalidImprint);
        }
    }
}
