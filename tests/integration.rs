use blincs::{IMPRINT_LEN, InvalidImprint, PID, Randomness, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME, Signet};

#[test]
fn public_api_roundtrip_and_cross_crate_verify() {
    assert_eq!(PID, 0x67);
    assert_eq!(IMPRINT_LEN, 7_632);
    assert_eq!(SIGNET_ID_LEN, 64);
    assert_eq!(SEED_LEN, 64);
    assert_eq!(SUITE_NAME, "BLINCS");

    let dir = std::env::temp_dir().join(format!("blincs_int_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt = dir.join("rng.salt");
    let _ = std::fs::remove_file(&salt);
    Randomness::create(&salt).unwrap();
    let rng = Randomness::initialize(&salt).unwrap();

    let sk = Signet::generate(&rng).unwrap();
    let id = sk.id();
    let reloaded = Signet::from_seed(sk.seed());
    assert_eq!(reloaded.id(), id);

    let msg = b"integration test message for BLINCS (SLINCS-128[BLAKE3], PID = 0x67)";
    let sig = reloaded.imprint(&rng, msg);
    assert_eq!(id.verify(msg, &sig), Ok(()));
    assert_eq!(id.verify(b"different", &sig), Err(InvalidImprint));

    let standalone = blincs_verify::SignetId::from_bytes(id.as_bytes());
    assert_eq!(standalone.verify(msg, sig.as_bytes()), Ok(()));

    let _ = std::fs::remove_dir_all(&dir);
}
