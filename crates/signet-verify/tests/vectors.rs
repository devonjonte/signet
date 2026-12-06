include!("../../../tools/require_nextest.rs");

use signet_verify::{
    CTX32_LEN, Context, ContextTooLong, IMPRINT_LEN, ImprintRef, InvalidImprint, MAX_CONTEXT_LEN, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, StreamVerifyError,
};

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn json_str_field<'a>(block: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\": \"");
    let start = block.find(&needle).unwrap() + needle.len();
    let end = block[start..].find('"').unwrap() + start;
    &block[start..end]
}

fn json_u64_field(block: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = block.find(&needle).unwrap() + needle.len();
    let rest = &block[start..];
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

#[test]
fn q10a_constants_and_rejection_contracts() {
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14");
    assert_eq!(PID, 0x5F);
    assert_eq!(SIGNET_ID_LEN, 32);
    assert_eq!(CTX32_LEN, 32);
    assert_eq!(IMPRINT_LEN, 6_480);
    assert_eq!(MAX_CONTEXT_LEN, 255);
    assert_eq!(Context::try_new(&[0u8; 256]), Err(ContextTooLong { len: 256 }));
    assert_eq!(Context::EMPTY.to_ctx32(), [0u8; 32]);
    let imp = [0u8; IMPRINT_LEN];
    assert!(ImprintRef::try_from(&imp[..IMPRINT_LEN - 1]).is_err());
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let ctx = Context::new(b"BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 reference vector v1");
    assert_eq!(id.verify(ctx, b"hello, BLINCS", ImprintRef::from_bytes(&imp)), Err(InvalidImprint));
    let _ = (json_str_field, json_u64_field);
}

#[test]
fn verify_alone_initializes_blake3_in_fresh_process() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let imp = [0u8; IMPRINT_LEN];
    assert_eq!(id.verify(Context::EMPTY, b"hello", ImprintRef::from_bytes(&imp)), Err(InvalidImprint));
}

#[test]
fn verifier_alone_initializes_blake3_in_fresh_process() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let imp = [0u8; IMPRINT_LEN];
    let mut v = id.verifier(Context::EMPTY, ImprintRef::from_bytes(&imp));
    v.update(b"hello").unwrap();
    assert_eq!(v.finalize(), Err(StreamVerifyError::InvalidImprint));
}

#[test]
fn context_to_ctx32_alone_initializes_blake3_in_fresh_process() {
    let ctx32 = Context::new(b"example-context").to_ctx32();
    let want: [u8; CTX32_LEN] = hex_decode("0f5347afd4de58315f8fbd1046730c70b6cfd8fbf1a68ba4a53affe91c962bc6").try_into().unwrap();
    assert_eq!(ctx32, want);
}

#[test]
fn verifier_auto_traits_and_128kib_stack_budget() {
    fn assert_ssu<T: Send + Sync + Unpin>() {}
    assert_ssu::<SignetId>();
    assert_ssu::<Context<'_>>();
    assert_ssu::<ImprintRef<'_>>();
    assert_ssu::<signet_verify::Verifier<'_>>();
    assert!(core::mem::size_of::<signet_verify::Verifier<'_>>() <= 32 * 1024);

    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
            let imp = [0u8; IMPRINT_LEN];
            assert_eq!(id.verify(Context::EMPTY, b"stack-check", ImprintRef::from_bytes(&imp)), Err(InvalidImprint));
            let mut v = id.verifier(Context::new(b"example-context"), ImprintRef::from_bytes(&imp));
            v.update(b"stack-check").unwrap();
            assert_eq!(v.finalize(), Err(StreamVerifyError::InvalidImprint));
        })
        .unwrap();
    handle.join().unwrap();
}
