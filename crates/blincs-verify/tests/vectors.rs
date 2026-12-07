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

        // Negative tamper checks on every wire section (slice + streaming)
        for off in [0usize, 32, 36, 48, 64, 80, 96, 112, 368, 1392, 2416, 3440, 5680, 5984, 6239] {
            let mut bad = sig;
            bad[off] ^= 0x01;
            assert_eq!(id.verify(&msg, &bad), Err(InvalidImprint), "KAT {i} accepted flip at {off}");
        }
        for (case_idx, (mutate, max_read)) in [
            ((|b: &mut [u8; IMPRINT_LEN]| b[32] ^= 1) as fn(&mut [u8; IMPRINT_LEN]), 112usize),
            (|b| b[36..40].copy_from_slice(&(1u32 << 21).to_le_bytes()), 112usize),
            (|b| b[36] ^= 1, 368usize),
            (|b| b[6239] ^= 1, IMPRINT_LEN),
        ]
        .into_iter()
        .enumerate()
        {
            let mut bad = sig;
            mutate(&mut bad);
            let mut cur = 0usize;
            let res: Result<(), StreamVerifyError<()>> = id.verify_streaming(
                |dst| {
                    dst.copy_from_slice(&bad[cur..cur + dst.len()]);
                    cur += dst.len();
                    Ok(())
                },
                |k_1| Ok(*convenience::hash_with(Mode::Keyed(k_1), &msg).as_bytes()),
            );
            assert_eq!(res, Err(StreamVerifyError::InvalidImprint), "KAT {i} case {case_idx} streaming accepted tampered sig");
            assert!(cur <= max_read, "KAT {i} case {case_idx} streaming read {cur} B > fail-fast limit {max_read} B");
        }
    }
}
