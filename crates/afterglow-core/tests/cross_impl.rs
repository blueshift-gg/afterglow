use afterglow_core::{
    crypto::{AttestationSigner, verify_attestation},
    message::{ATTESTATION_DOMAIN, Attestation},
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

#[test]
fn fips204_agrees() {
    let seed = [7u8; 32];
    let genesis = [9u8; 32];
    let a = Attestation {
        slot: 123,
        block_id: [1; 32],
        bank_hash: [2; 32],
    };
    let msg = a.message_bytes(&genesis);

    let ours = AttestationSigner::from_seed(seed);
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
    assert_eq!(pk.clone().into_bytes().to_vec(), ours.public_key());

    let our_sig = ours.sign(&a, &genesis);
    let sig_arr: [u8; ml_dsa_44::SIG_LEN] = our_sig.clone().try_into().unwrap();
    assert!(pk.verify(&msg, &sig_arr, ATTESTATION_DOMAIN));

    let theirs = sk.try_sign(&msg, ATTESTATION_DOMAIN).unwrap();
    assert!(verify_attestation(
        &ours.public_key(),
        &a,
        &genesis,
        &theirs
    ));
}
