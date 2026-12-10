use blincs_verify::__internal::{WIRE_CKPTS_OFF, WIRE_FORS_AUTH_OFF, WIRE_FORS_SK_OFF, WIRE_HT_AUTH_OFF, WIRE_HT_WOTS_OFF, WIRE_R_OFF};
use blincs_verify::{IMPRINT_LEN, InvalidImprint, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, VerifyError};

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
fn constants_match_blincs_0x67_spec() {
    assert_eq!(PID, 0x67);
    assert_eq!(IMPRINT_LEN, 7_632);
    assert_eq!(SIGNET_ID_LEN, 64);
    assert_eq!(SUITE_NAME, "BLINCS");
}

#[test]
fn rejects_all_zero_and_corrupted_inputs() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let zero_sig = [0u8; IMPRINT_LEN];
    assert_eq!(id.verify(b"", &zero_sig), Err(InvalidImprint));
    assert_eq!(id.verify_bytes(b"", &zero_sig[..IMPRINT_LEN - 1]), Err(InvalidImprint));

    let mut pos = 0usize;
    let res: Result<(), VerifyError<()>> = id.verify_streaming(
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
    assert_eq!(res, Err(VerifyError::InvalidImprint));
    // Streaming verifier must early-reject right after FORS (byte 2,736) without reading HT!
    assert_eq!(pos, WIRE_HT_WOTS_OFF[0]);
}

#[test]
fn canonical_blincs_0x67_kat_vectors_verify_slice_streaming_and_tamper() {
    let kat = include_str!("../../../test_vectors/blincs_0x67_kat.json");
    let vks = extract_json_strings(kat, "vk");
    let msgs = extract_json_strings(kat, "msg");
    let sigs = extract_json_strings(kat, "sig");
    assert_eq!(vks.len(), 1);
    assert_eq!(msgs.len(), 3);
    assert_eq!(sigs.len(), 3);

    let vk: [u8; SIGNET_ID_LEN] = hex_decode(vks[0]).try_into().expect("64 B vk");
    let id = SignetId::from_bytes(&vk);

    for i in 0..msgs.len() {
        let msg = hex_decode(msgs[i]);
        let sig: [u8; IMPRINT_LEN] = hex_decode(sigs[i]).try_into().expect("7,632 B sig");

        // 1. Wide-SIMD slice verify
        assert_eq!(id.verify(&msg, &sig), Ok(()), "KAT {i} slice verify failed");
        assert_eq!(id.verify_bytes(&msg, &sig), Ok(()), "KAT {i} verify_bytes failed");

        // 2. Single-pass message streaming verify
        let res_with: Result<(), VerifyError<()>> = id.verify_with(&sig, |sink| {
            for chunk in msg.chunks(17) {
                sink.update(chunk);
            }
            Ok(())
        });
        assert_eq!(res_with, Ok(()), "KAT {i} verify_with failed");

        // 3. Monotonic forward-streaming signature + message verify (0 -> 7,632)
        let mut pos = 0usize;
        let res_stream: Result<(), VerifyError<()>> = id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&sig[pos..pos + dst.len()]);
                pos += dst.len();
                Ok(())
            },
            |sink| {
                for chunk in msg.chunks(23) {
                    sink.update(chunk);
                }
                Ok(())
            },
        );
        assert_eq!(res_stream, Ok(()), "KAT {i} verify_streaming failed");
        assert_eq!(pos, IMPRINT_LEN, "KAT {i} verify_streaming did not consume exact 7,632 B");
    }

    // 4. Comprehensive negative tamper matrix on vector 1 (64 B msg) across every wire section + VK + message.
    let msg = hex_decode(msgs[1]);
    let sig: [u8; IMPRINT_LEN] = hex_decode(sigs[1]).try_into().expect("7,632 B sig");

    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 1;
    assert_eq!(id.verify(&bad_msg, &sig), Err(InvalidImprint));

    // Flip PK seed byte and root32 byte
    for vk_off in [0usize, 31, 32, 63] {
        let mut bad_vk = vk;
        bad_vk[vk_off] ^= 0x80;
        let bad_id = SignetId::from_bytes(&bad_vk);
        assert_eq!(bad_id.verify(&msg, &sig), Err(InvalidImprint), "vk[{vk_off}] flip accepted");
    }

    // Flip every single wire section (R, ckpts[0..3], fors_sk, fors_auth, wots[0..3], ht_auth[0..3])
    let wire_offsets = [
        WIRE_R_OFF,
        WIRE_CKPTS_OFF,
        WIRE_CKPTS_OFF + 16,
        WIRE_CKPTS_OFF + 32,
        WIRE_CKPTS_OFF + 48,
        WIRE_FORS_SK_OFF,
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
    for off in wire_offsets {
        let mut bad = sig;
        bad[off] ^= 1;
        assert_eq!(id.verify(&msg, &bad), Err(InvalidImprint), "sig[{off}] flip accepted by slice verify");
        let mut pos = 0usize;
        let r: Result<(), VerifyError<()>> = id.verify_streaming(
            |dst| {
                dst.copy_from_slice(&bad[pos..pos + dst.len()]);
                pos += dst.len();
                Ok(())
            },
            |sink| {
                sink.update(&msg);
                Ok(())
            },
        );
        assert_eq!(r, Err(VerifyError::InvalidImprint), "sig[{off}] flip accepted by streaming verify");
    }

    // Verify streaming early-rejection on layer-0 WOTS tamper stops at byte 3,936 (end of L0)!
    let mut bad_l0 = sig;
    bad_l0[WIRE_HT_WOTS_OFF[0]] ^= 1;
    let mut pos = 0usize;
    let r: Result<(), VerifyError<()>> = id.verify_streaming(
        |dst| {
            dst.copy_from_slice(&bad_l0[pos..pos + dst.len()]);
            pos += dst.len();
            Ok(())
        },
        |sink| {
            sink.update(&msg);
            Ok(())
        },
    );
    assert_eq!(r, Err(VerifyError::InvalidImprint));
    assert_eq!(pos, WIRE_HT_WOTS_OFF[1], "layer-0 tamper should early-reject right after L0");
}
