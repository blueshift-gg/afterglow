//! End-to-end offline verification of bundles with real ML-DSA and Ed25519 keys.

use afterglow_core::bundle::{Bundle, BundleError, verify_bundle};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::message::Attestation;
use afterglow_core::registration::Registration;
use afterglow_core::registry::{RegistryEntry, registry_hash};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::collections::HashMap;

const GENESIS: [u8; 32] = [7; 32];
const EPOCH: u64 = 3;

fn att() -> Attestation {
    Attestation {
        slot: 1234,
        block_id: [1; 32],
        bank_hash: [2; 32],
    }
}

fn entry(index: u32, kp: &Keypair, seed: u8) -> RegistryEntry {
    let signer = AttestationSigner::from_seed([seed; 32]);
    let identity = kp.pubkey().to_bytes();
    let reg = Registration {
        genesis_hash: GENESIS,
        identity,
        mldsa44_public_key: signer.public_key(),
        api_token_sha256: [0; 32],
        timestamp: 1_766_400_000,
    };
    let msg = reg.to_message();
    let om = solana_offchain_message::OffchainMessage::new(0, msg.as_bytes()).unwrap();
    let sig: [u8; 64] = om.sign(kp).unwrap().into();
    RegistryEntry {
        index,
        identity,
        stake: 0,
        mldsa44_public_key: reg.mldsa44_public_key,
        registration_message: msg,
        identity_signature: sig,
    }
}

struct Fixture {
    kps: Vec<Keypair>,
    registry: Vec<RegistryEntry>,
    /// ML-DSA seed byte per registry index.
    seeds: Vec<u8>,
    stakes: HashMap<[u8; 32], u64>,
}

/// Four validators (stakes 40/30/20/10), registry index i belongs to validator i.
fn fixture() -> Fixture {
    let kps: Vec<Keypair> = (0..4).map(|_| Keypair::new()).collect();
    let registry = kps
        .iter()
        .enumerate()
        .map(|(i, kp)| entry(i as u32, kp, i as u8))
        .collect();
    let stakes = kps
        .iter()
        .zip([40u64, 30, 20, 10])
        .map(|(kp, s)| (kp.pubkey().to_bytes(), s))
        .collect();
    Fixture {
        kps,
        registry,
        seeds: vec![0, 1, 2, 3],
        stakes,
    }
}

fn bundle(f: &Fixture, signer_indices: &[u32], threshold_bps: u16) -> Bundle {
    let a = att();
    let signers = signer_indices
        .iter()
        .map(|&i| {
            let s = AttestationSigner::from_seed([f.seeds[i as usize]; 32]);
            (i, s.sign(&a, &GENESIS))
        })
        .collect();
    Bundle {
        genesis_hash: GENESIS,
        epoch: EPOCH,
        attestation: a,
        threshold_bps,
        total_stake: 100,
        signed_stake: 100,
        registry_len: f.registry.len() as u32,
        registry_hash: registry_hash(&GENESIS, EPOCH, &f.registry),
        signers,
    }
}

#[test]
fn valid_bundle_verifies() {
    let f = fixture();
    let b = bundle(&f, &[0, 1], 6000);
    let b = Bundle::decode(&b.encode()).unwrap();
    assert_eq!(verify_bundle(&b, &f.registry, &f.stakes, 100, 6000), Ok(70));
}

#[test]
fn below_threshold() {
    let f = fixture();
    let b = bundle(&f, &[0], 6000);
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BelowThreshold {
            signed: 40,
            required: 60
        })
    );
}

#[test]
fn min_threshold_overrides_bundle() {
    let f = fixture();
    let b = bundle(&f, &[0], 3000);
    assert_eq!(verify_bundle(&b, &f.registry, &f.stakes, 100, 3000), Ok(40));
    assert!(matches!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BelowThreshold { .. })
    ));
}

#[test]
fn zero_trusted_total_is_below_threshold() {
    let f = fixture();
    let b = bundle(&f, &[0, 1, 2, 3], 6000);
    assert!(matches!(
        verify_bundle(&b, &f.registry, &f.stakes, 0, 6000),
        Err(BundleError::BelowThreshold { .. })
    ));
}

#[test]
fn duplicate_identity_counted_once() {
    let mut f = fixture();
    // Validator 0 rotated its ML-DSA key: registry index 4 shares identity 0.
    f.registry.push(entry(4, &f.kps[0], 4));
    f.seeds.push(4);
    let b = bundle(&f, &[0, 4], 6000);
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BelowThreshold {
            signed: 40,
            required: 60
        })
    );
}

#[test]
fn tampered_signature() {
    let f = fixture();
    let mut b = bundle(&f, &[0, 1], 6000);
    b.signers[1].1[100] ^= 1;
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BadSignature(1))
    );
}

#[test]
fn registry_hash_mismatch() {
    let f = fixture();
    let mut b = bundle(&f, &[0, 1], 6000);
    b.registry_hash[0] ^= 1;
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::RegistryHashMismatch)
    );
}

#[test]
fn registry_too_short() {
    let f = fixture();
    let b = bundle(&f, &[0, 1], 6000);
    assert_eq!(
        verify_bundle(&b, &f.registry[..3], &f.stakes, 100, 6000),
        Err(BundleError::RegistryTooShort)
    );
}

#[test]
fn signer_index_out_of_range() {
    let f = fixture();
    let mut b = bundle(&f, &[0, 1], 6000);
    b.signers[1].0 = 4;
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::IndexOutOfRange(4))
    );
}

#[test]
fn forged_registry_entry() {
    let mut f = fixture();
    f.registry[2].identity_signature[0] ^= 1;
    // The hash covers the forged entry, so only entry verification can catch it.
    let b = bundle(&f, &[0, 1], 6000);
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BadRegistryEntry(2))
    );
}

#[test]
fn untrusted_bundle_stake_ignored() {
    let f = fixture();
    let mut b = bundle(&f, &[3], 6000);
    b.signed_stake = b.total_stake;
    assert!(matches!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BelowThreshold { signed: 10, .. })
    ));
}

#[test]
fn oversized_registry_key_is_error_not_panic() {
    let mut f = fixture();
    let b = bundle(&f, &[0], 6000);
    f.registry[1].mldsa44_public_key = vec![0; 70_000];
    assert_eq!(
        verify_bundle(&b, &f.registry, &f.stakes, 100, 6000),
        Err(BundleError::BadRegistryEntry(1))
    );
}
