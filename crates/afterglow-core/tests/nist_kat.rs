//! NIST ACVP known-answer tests for ML-DSA-44.
//!
//! Fixtures in `tests/fixtures/nist/` are single test cases copied verbatim
//! (hex) from usnistgov/ACVP-Server, `gen-val/json-files/`:
//!
//! - keyGen: `ML-DSA-keyGen-FIPS204/internalProjection.json`, tgId 1
//!   (ML-DSA-44), tcId 1: `seed` -> `pk`.
//! - sigGen: `ML-DSA-sigGen-FIPS204/internalProjection.json`, tgId 1
//!   (ML-DSA-44, deterministic, signatureInterface external, preHash pure),
//!   tcId 6: `sk`, `pk`, `message` (1 byte), `context` (237 bytes) ->
//!   `signature`. ACVP sigGen cases carry the expanded `sk`, not a seed.

use afterglow_core::crypto::AttestationSigner;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair,
    MlDsa44, Seed, Signature, SigningKey, VerifyingKey,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/nist/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    hex::decode(std::fs::read_to_string(&path).unwrap().trim()).unwrap()
}

#[test]
fn keygen_ml_dsa_44_tc1() {
    let seed: [u8; 32] = fixture("keygen-44-tc1-seed").try_into().unwrap();
    let pk = fixture("keygen-44-tc1-pk");
    assert_eq!(pk.len(), 1312);

    let sk = SigningKey::<MlDsa44>::from_seed(&Seed::from(seed));
    assert_eq!(sk.verifying_key().encode().to_vec(), pk);

    assert_eq!(AttestationSigner::from_seed(seed).public_key(), pk);
}

#[test]
fn siggen_ml_dsa_44_external_pure_deterministic_tc6() {
    let sk_bytes = fixture("siggen-44-tc6-sk");
    let pk = fixture("siggen-44-tc6-pk");
    let msg = fixture("siggen-44-tc6-message");
    let ctx = fixture("siggen-44-tc6-context");
    let expected = fixture("siggen-44-tc6-signature");
    assert!(!ctx.is_empty());
    assert_eq!(expected.len(), 2420);

    let sk_enc = ExpandedSigningKeyBytes::<MlDsa44>::try_from(sk_bytes.as_slice()).unwrap();
    // The only way to load an ACVP sigGen key: ACVP gives the expanded form.
    #[allow(deprecated)]
    let sk = ExpandedSigningKey::<MlDsa44>::from_expanded(&sk_enc);
    assert_eq!(sk.verifying_key().encode().to_vec(), pk);

    let sig = sk.sign_deterministic(&msg, &ctx).unwrap();
    assert_eq!(sig.encode().to_vec(), expected);

    let vk = VerifyingKey::<MlDsa44>::decode(
        &EncodedVerifyingKey::<MlDsa44>::try_from(pk.as_slice()).unwrap(),
    );
    let sig = Signature::<MlDsa44>::decode(
        &EncodedSignature::<MlDsa44>::try_from(expected.as_slice()).unwrap(),
    )
    .unwrap();
    assert!(vk.verify_with_context(&msg, &ctx, &sig));
}
