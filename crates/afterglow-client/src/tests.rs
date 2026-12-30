use crate::{
    ix,
    quorum::{plan_batches, signature_valid},
    registration::*,
    tx,
};
use afterglow::stakes::StakeSet;
use solana_bls_signatures::{SignatureCompressed, VerifiableSignature};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;

fn unique_hash() -> Hash {
    Hash::new_from_array(Pubkey::new_unique().to_bytes())
}

fn falcon_pk() -> Vec<u8> {
    use pqcrypto_traits::sign::PublicKey as _;
    pqcrypto_falcon::falcon512::keypair().0.as_bytes().to_vec()
}

/// A stake account in the epoch-stakes layout (`stakes` sorted desc).
fn table_bytes(stakes: &[(Pubkey, u64)]) -> Vec<u8> {
    let total: u64 = stakes.iter().map(|s| s.1).sum();
    let mut d = vec![0u8; 24];
    d[..8].copy_from_slice(&3u64.to_le_bytes());
    d[8..16].copy_from_slice(&total.to_le_bytes());
    d[16..18].copy_from_slice(&(stakes.len() as u16).to_le_bytes());
    for (_, s) in stakes {
        d.extend_from_slice(&s.to_le_bytes());
    }
    for (v, _) in stakes {
        d.extend_from_slice(v.as_ref());
    }
    d.resize(d.len() + 64, 0);
    d
}

/// The pinned `current` / `previous` addresses are the epoch-stakes PDAs.
#[test]
fn stakes_addresses_are_pdas() {
    use afterglow::stakes::*;
    let program = Pubkey::new_from_array(STAKES_PROGRAM_ID);
    for (seed, want) in [
        (STAKES_SEED_CURRENT, STAKES_CURRENT),
        (STAKES_SEED_PREVIOUS, STAKES_PREVIOUS),
    ] {
        let (pda, _) = Pubkey::find_program_address(&[STAKES_SEED_PREFIX, seed], &program);
        assert_eq!(pda.to_bytes(), want);
    }
}

/// The precomputed event authority is the `["event_authority"]` PDA.
#[test]
fn event_authority_is_pda() {
    let (pda, bump) =
        Pubkey::find_program_address(&[afterglow::EVENT_AUTHORITY_SEED], &ix::PROGRAM_ID);
    assert_eq!((pda.to_bytes(), bump), afterglow::event_authority());
    assert_eq!(ix::event_authority_address(), pda);
}

#[test]
fn register_payload_verifies() {
    let voter = Keypair::new();
    let vote = Pubkey::new_unique();
    let pk = falcon_pk();
    let r = sign_register(&voter, vote, &pk);
    assert_eq!(r.vote, vote);
    assert_eq!(r.falcon_pubkey, pk);

    use sha2::Digest;
    let hash: [u8; 32] = sha2::Sha256::digest(&pk).into();
    let msg = afterglow::register_message(&afterglow::ID, &vote.to_bytes(), &hash, 0);
    let bls = solana_bls_signatures::Keypair::derive_from_signer(&voter, b"alpenglow").unwrap();
    let sig = SignatureCompressed(r.bls_signature);
    sig.verify(&bls.public, &msg).unwrap();
    assert_eq!(
        r.hints,
        solana_bls::compute::compute_hints(&msg, afterglow::BLS_DST).to_bytes()
    );
}

#[test]
fn signed_registration_json_roundtrip() {
    let voter = Keypair::new();
    let r = sign_reregister(&voter, Pubkey::new_unique(), &falcon_pk(), 3);
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains(&hex::encode(r.bls_signature)));
    let back: SignedRegistration = serde_json::from_str(&json).unwrap();
    assert_eq!(back, r);
}

fn build(ixs: &[Instruction], cu: u32) -> Vec<u8> {
    let payer = Keypair::new();
    tx::build_v1(&payer, ixs, unique_hash(), cu, 128 * 1024, 0).unwrap()
}

#[test]
fn register_tx_fits() {
    let voter = Keypair::new();
    let vote = Pubkey::new_unique();
    let r = sign_register(&voter, vote, &falcon_pk());
    let payer = Keypair::new();
    let i = ix::register(&payer.pubkey(), &r);
    let bytes = tx::build_v1(&payer, &[i], unique_hash(), tx::REGISTER_CU, 128 * 1024, 0).unwrap();
    println!("register tx: {} bytes", bytes.len());
    assert!(bytes.len() <= tx::MAX_TX_LEN);
}

#[test]
fn verify_tx_with_five_signatures_fits() {
    let items: Vec<(u16, Pubkey, [u8; 666])> = (0..5)
        .map(|i| (i as u16, Pubkey::new_unique(), [7u8; 666]))
        .collect();
    let i = ix::verify(
        &ix::quorum_address(9, &[0u8; afterglow::MESSAGE_LEN]),
        &Pubkey::new_unique(),
        &items,
    );
    let bytes = build(&[i], tx::verify_cu(5));
    println!("verify tx: {} bytes", bytes.len());
    assert!(bytes.len() <= tx::MAX_TX_LEN);
}

#[test]
fn build_v1_roundtrips_with_config() {
    use solana_message::v1;
    let i = ix::close(&Pubkey::new_unique(), &Pubkey::new_unique());
    let payer = Keypair::new();
    let bytes = tx::build_v1(&payer, &[i], unique_hash(), 123_456, 65_536, 777).unwrap();
    // message ‖ one 64-byte signature
    let msg_bytes = &bytes[1..bytes.len() - 64];
    let m = v1::deserialize(msg_bytes).unwrap();
    assert_eq!(bytes[0], v1::V1_PREFIX);
    assert_eq!(m.config.compute_unit_limit, Some(123_456));
    assert_eq!(m.config.loaded_accounts_data_size_limit, Some(65_536));
    assert_eq!(m.config.priority_fee, Some(777));
    assert_eq!(m.fee_payer(), Some(&payer.pubkey()));
    let sig = solana_signer::Signer::sign_message(&payer, &bytes[..bytes.len() - 64]);
    assert_eq!(sig.as_ref(), &bytes[bytes.len() - 64..]);
}

#[test]
fn plan_batches_orders_by_rank_and_stops_at_threshold() {
    // 10 validators, stake 100,90,...,10 (total 550); 60% = 330.
    let votes: Vec<Pubkey> = (0..10).map(|_| Pubkey::new_unique()).collect();
    let stakes: Vec<(Pubkey, u64)> = votes
        .iter()
        .enumerate()
        .map(|(i, v)| (*v, 100 - 10 * i as u64))
        .collect();
    let data = table_bytes(&stakes);
    let table = StakeSet::parse_data(&data).unwrap();
    // Submit in reverse order, all registered.
    let sigs: Vec<_> = votes.iter().rev().map(|v| (*v, [1u8; 666])).collect();
    let batches = plan_batches(&table, &|_, _| true, &sigs);
    let flat: Vec<_> = batches.iter().flatten().collect();
    // 100+90+80+70 = 340 >= 330 after 4 signers.
    assert_eq!(flat.len(), 4);
    assert_eq!(batches.len(), 1);
    for (i, (rank, vote, _)) in flat.iter().enumerate() {
        assert_eq!(*rank as usize, i);
        assert_eq!(*vote, votes[i]);
    }
}

#[test]
fn plan_batches_chunks_of_five() {
    let votes: Vec<Pubkey> = (0..20).map(|_| Pubkey::new_unique()).collect();
    let stakes: Vec<_> = votes.iter().map(|v| (*v, 10u64)).collect();
    let data = table_bytes(&stakes);
    let table = StakeSet::parse_data(&data).unwrap();
    let sigs: Vec<_> = votes.iter().map(|v| (*v, [1u8; 666])).collect();
    let batches = plan_batches(&table, &|_, _| true, &sigs);
    // 12 of 20 needed.
    assert_eq!(
        batches.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![5, 5, 2]
    );
}

#[test]
fn plan_batches_drops_unregistered_and_duplicates() {
    let votes: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
    let stakes: Vec<_> = votes.iter().map(|v| (*v, 10u64)).collect();
    let data = table_bytes(&stakes);
    let table = StakeSet::parse_data(&data).unwrap();
    let stranger = Pubkey::new_unique();
    let sigs = vec![
        (votes[0], [1u8; 666]),
        (votes[0], [2u8; 666]),
        (stranger, [3u8; 666]),
        (votes[1], [4u8; 666]),
        (votes[2], [5u8; 666]),
    ];
    let unreg = votes[1];
    let batches = plan_batches(&table, &|v, _| *v != unreg, &sigs);
    let flat: Vec<_> = batches.into_iter().flatten().collect();
    assert_eq!(flat.len(), 2);
    assert_eq!(flat[0].1, votes[0]);
    assert_eq!(flat[0].2, [1u8; 666]); // first occurrence wins
    assert_eq!(flat[1].1, votes[2]);
}

#[test]
fn build_v1_rejects_oversize_transaction() {
    let payer = Keypair::new();
    let items: Vec<(u16, Pubkey, [u8; 666])> = (0..7)
        .map(|i| (i as u16, Pubkey::new_unique(), [7u8; 666]))
        .collect();
    let i = ix::verify(
        &ix::quorum_address(9, &[0u8; afterglow::MESSAGE_LEN]),
        &Pubkey::new_unique(),
        &items,
    );
    let r = tx::build_v1(&payer, &[i], unique_hash(), tx::verify_cu(6), 128 * 1024, 0);
    assert!(matches!(r, Err(tx::TxError::TooLarge { .. })), "{r:?}");
}

fn prepared_of(pk: &pqcrypto_falcon::falcon512::PublicKey) -> [u8; 1024] {
    use pqcrypto_traits::sign::PublicKey as _;
    let p = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(pk.as_bytes())
        .unwrap()
        .try_prepare_pubkey()
        .unwrap();
    let mut out = [0u8; 1024];
    out.copy_from_slice(p.as_bytes());
    out
}

#[test]
fn signature_valid_accepts_real_and_rejects_tampered() {
    let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
    let prepared = prepared_of(&pk);
    let msg = [3u8; afterglow::MESSAGE_LEN];
    let sig = falcon_sign(&sk, &msg);
    assert!(signature_valid(&prepared, &msg, &sig));
    let mut bad = sig;
    bad[100] ^= 1;
    assert!(!signature_valid(&prepared, &msg, &bad));
    let mut other = msg;
    other[0] ^= 1;
    assert!(!signature_valid(&prepared, &other, &sig));
}

#[test]
fn signature_valid_accepts_keys_at_any_alignment() {
    // `[u8; 1024]` has alignment 1: a key copied out of a Vec or a struct
    // may sit at an odd address.
    let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
    let prepared = prepared_of(&pk);
    let msg = [3u8; afterglow::MESSAGE_LEN];
    let sig = falcon_sign(&sk, &msg);
    let mut buf = vec![0u8; 1024 + 1];
    for off in 0..2 {
        buf[off..off + 1024].copy_from_slice(&prepared);
        let key: &[u8; 1024] = buf[off..off + 1024].try_into().unwrap();
        assert!(signature_valid(key, &msg, &sig), "offset {off}");
    }
}

#[test]
fn plan_batches_drops_invalid_signature_and_still_reaches_quorum() {
    let votes: Vec<Pubkey> = (0..10).map(|_| Pubkey::new_unique()).collect();
    let stakes: Vec<_> = votes.iter().map(|v| (*v, 10u64)).collect();
    let data = table_bytes(&stakes);
    let table = StakeSet::parse_data(&data).unwrap();
    let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
    let prepared = prepared_of(&pk);
    let msg = [5u8; afterglow::MESSAGE_LEN];
    let mut sigs: Vec<_> = votes.iter().map(|v| (*v, falcon_sign(&sk, &msg))).collect();
    sigs[1].1[50] ^= 0xff; // rank 1 signs garbage
    let batches = plan_batches(&table, &|_, s| signature_valid(&prepared, &msg, s), &sigs);
    let flat: Vec<_> = batches.into_iter().flatten().collect();
    // 6 of 10 equal stakes needed; rank 1 dropped, so ranks 0,2..=6.
    let ranks: Vec<u16> = flat.iter().map(|x| x.0).collect();
    assert_eq!(ranks, vec![0, 2, 3, 4, 5, 6]);
}

#[test]
fn instruction_layouts_match_program() {
    let payer = Pubkey::new_unique();
    let vote = Pubkey::new_unique();
    let voter = Keypair::new();
    let pk = falcon_pk();
    let r = sign_register(&voter, vote, &pk);

    let i = ix::register(&payer, &r);
    assert_eq!(i.data.len(), 1 + 897 + 96 + 576);
    assert_eq!(i.data[0], afterglow::REGISTER);
    assert_eq!(i.program_id, Pubkey::new_from_array(afterglow::ID));
    let keys: Vec<_> = i
        .accounts
        .iter()
        .map(|a| (a.pubkey, a.is_signer, a.is_writable))
        .collect();
    assert_eq!(
        keys,
        vec![
            (payer, true, true),
            (vote, false, false),
            (ix::falcon_key_address(&vote), false, true),
            (Pubkey::default(), false, false),
        ]
    );

    let i = ix::rotate(&vote, &pk, &[0u8; 666]);
    assert_eq!(
        (i.data.len(), i.data[0]),
        (1 + 897 + 666, afterglow::ROTATE)
    );
    assert_eq!(i.accounts.len(), 1);
    assert!(i.accounts[0].is_writable && !i.accounts[0].is_signer);

    let i = ix::request_reregister(&r);
    assert_eq!(
        (i.data.len(), i.data[0]),
        (1 + 32 + 96 + 576, afterglow::REQUEST_REREGISTER)
    );
    assert_eq!(i.accounts.len(), 2);
    assert_eq!(i.accounts[1].pubkey, vote);
    assert!(i.accounts[0].is_writable && !i.accounts[1].is_writable);

    let i = ix::cancel_reregister(&vote, &[0u8; 666]);
    assert_eq!(
        (i.data.len(), i.data[0]),
        (1 + 666, afterglow::CANCEL_REREGISTER)
    );
    let i = ix::finish_reregister(&vote, &pk);
    assert_eq!(
        (i.data.len(), i.data[0]),
        (1 + 897, afterglow::FINISH_REREGISTER)
    );
    let i = ix::set_bls_recovery(&vote, true, &[0u8; 666]);
    assert_eq!(
        (i.data.len(), i.data[0]),
        (1 + 1 + 666, afterglow::SET_BLS_RECOVERY)
    );
    assert_eq!(i.data[1], 1);

    let table = Pubkey::new_unique();
    let mut msg = [0u8; afterglow::MESSAGE_LEN];
    msg[afterglow::MESSAGE_SLOT..][..8].copy_from_slice(&77u64.to_le_bytes());
    let i = ix::open(&payer, &table, &msg);
    assert_eq!((i.data.len(), i.data[0]), (1 + msg.len(), afterglow::OPEN));
    assert_eq!(i.accounts[1].pubkey, ix::quorum_address(77, &msg));
    assert_eq!(i.accounts.len(), 5);
    assert_eq!(i.accounts[3].pubkey, ix::latest_address());
    assert!(!i.accounts[3].is_writable && !i.accounts[3].is_signer);
    assert_eq!(i.accounts[4].pubkey, ix::SYSTEM_PROGRAM);

    let q = ix::quorum_address(77, &msg);
    let items = vec![(3u16, vote, [9u8; 666]), (4u16, payer, [8u8; 666])];
    let i = ix::verify(&q, &table, &items);
    assert_eq!((i.data.len(), i.data[0]), (1 + 2 * 668, afterglow::VERIFY));
    assert_eq!(&i.data[1..3], &3u16.to_le_bytes());
    assert_eq!(i.accounts.len(), 5 + 2);
    assert_eq!(i.accounts[2].pubkey, ix::latest_address());
    assert!(i.accounts[0].is_writable && i.accounts[2].is_writable && !i.accounts[1].is_writable);
    assert_eq!(i.accounts[3].pubkey, ix::event_authority_address());
    assert_eq!(i.accounts[4].pubkey, ix::PROGRAM_ID);
    assert!(i.accounts[3..5]
        .iter()
        .all(|a| !a.is_writable && !a.is_signer));
    assert_eq!(i.accounts[5].pubkey, ix::falcon_key_address(&vote));
    assert!(!i.accounts[5].is_writable);

    let i = ix::close(&q, &payer);
    assert_eq!((i.data.len(), i.data[0]), (1, afterglow::CLOSE));
    assert_eq!(i.accounts.len(), 3);
    let i = ix::init_latest(&payer);
    assert_eq!((i.data.len(), i.data[0]), (1, afterglow::INIT_LATEST));
    assert_eq!(i.accounts.len(), 3);
}

#[test]
fn falcon_payloads_are_padded_666() {
    use pqcrypto_traits::sign::PublicKey as _;
    let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
    let vote = Pubkey::new_unique();
    let new_pk = falcon_pk();
    let s = sign_rotate(&sk, &vote, &new_pk, 2);
    assert_eq!(s[0], 0x39);
    // Verifies with PQClean over the rotate message (strip trailing zero pad).
    use pqcrypto_traits::sign::DetachedSignature as _;
    use sha2::Digest;
    let h: [u8; 32] = sha2::Sha256::digest(&new_pk).into();
    let msg = afterglow::rotate_message(&afterglow::ID, &vote.to_bytes(), &h, 2);
    let end = s.iter().rposition(|b| *b != 0).unwrap() + 1;
    let sig = pqcrypto_falcon::falcon512::DetachedSignature::from_bytes(&s[..end]).unwrap();
    assert!(pqcrypto_falcon::falcon512::verify_detached_signature(&sig, &msg, &pk).is_ok());
    let _ = pk.as_bytes();
    assert_eq!(sign_cancel(&sk, &vote, &[5u8; 32], 1)[0], 0x39);
    assert_eq!(sign_recovery(&sk, &vote, true, 1)[0], 0x39);
}
