use super::*;
use sha2::{Digest, Sha256};
use std::vec;

fn disc(name: &str) -> [u8; 8] {
    let h = Sha256::digest(std::format!("account:{name}").as_bytes());
    h[..8].try_into().unwrap()
}

#[test]
fn discriminators_are_anchor_style() {
    assert_eq!(FALCON_KEY_DISC, disc("FalconKey"));
    assert_eq!(QUORUM_DISC, disc("Quorum"));
    assert_eq!(LATEST_DISC, disc("Latest"));
}

#[test]
fn message_lengths_and_prefixes() {
    let (p, v, h) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let c = 0x0102030405060708u64;
    let cb = c.to_le_bytes();

    let m = register_message(&p, &v, &h, c);
    assert_eq!(m.len(), 125);
    assert!(m.starts_with(b"pq-quorum-register-v1"));
    assert_eq!(&m[21..53], &p);
    assert_eq!(&m[53..85], &v);
    assert_eq!(&m[85..117], &h);
    assert_eq!(&m[117..], &cb);

    let m = reregister_message(&p, &v, &h, c);
    assert_eq!(m.len(), 127);
    assert!(m.starts_with(b"pq-quorum-reregister-v1"));
    assert_eq!(&m[119..], &cb);

    let m = rotate_message(&p, &v, &h, c);
    assert_eq!(m.len(), 123);
    assert!(m.starts_with(b"pq-quorum-rotate-v1"));
    assert_eq!(&m[115..], &cb);

    let m = cancel_message(&p, &v, &h, c);
    assert_eq!(m.len(), 123);
    assert!(m.starts_with(b"pq-quorum-cancel-v1"));
    assert_eq!(&m[115..], &cb);

    let m = recovery_message(&p, &v, true, c);
    assert_eq!(m.len(), 94);
    assert!(m.starts_with(b"pq-quorum-recovery-v1"));
    assert_eq!(m[85], 1);
    assert_eq!(&m[86..], &cb);
    assert_eq!(recovery_message(&p, &v, false, c)[85], 0);
}

fn falcon_buf() -> std::vec::Vec<u8> {
    let mut d = vec![0u8; FALCON_KEY_LEN];
    d[..8].copy_from_slice(&FALCON_KEY_DISC);
    d[FK_VOTE..FK_VOTE + 32].copy_from_slice(&[7u8; 32]);
    d[FK_COUNTER..FK_COUNTER + 8].copy_from_slice(&5u64.to_le_bytes());
    d[FK_REGISTERED_SLOT..FK_REGISTERED_SLOT + 8].copy_from_slice(&99u64.to_le_bytes());
    d[FK_PENDING_EPOCH..FK_PENDING_EPOCH + 8].copy_from_slice(&12u64.to_le_bytes());
    d[FK_BLS_RECOVERY] = 1;
    d[FK_PREPARED] = 0xab;
    d
}

#[test]
fn falcon_key_roundtrip() {
    let mut d = falcon_buf();
    let k = FalconKey::parse(&ID, &d).unwrap();
    assert_eq!(k.vote(), &[7u8; 32]);
    assert_eq!(k.counter(), 5);
    assert_eq!(k.registered_slot(), 99);
    assert_eq!(k.pending_key_hash(), None);
    assert_eq!(k.pending_epoch(), 12);
    assert!(k.bls_recovery());
    assert_eq!(k.prepared_key().len(), 1024);
    assert_eq!(k.prepared_key()[0], 0xab);
    d[FK_PENDING_HASH + 3] = 9;
    let k = FalconKey::parse(&ID, &d).unwrap();
    assert_eq!(k.pending_key_hash().unwrap()[3], 9);
}

#[test]
fn quorum_roundtrip() {
    let n = 20usize;
    let mut d = vec![0u8; quorum_len(n)];
    assert_eq!(d.len(), 208 + 3);
    d[..8].copy_from_slice(&QUORUM_DISC);
    d[Q_SLOT..Q_SLOT + 8].copy_from_slice(&1u64.to_le_bytes());
    d[Q_EPOCH..Q_EPOCH + 8].copy_from_slice(&2u64.to_le_bytes());
    d[Q_TABLE..Q_TABLE + 32].copy_from_slice(&[4u8; 32]);
    d[Q_TOTAL..Q_TOTAL + 8].copy_from_slice(&1000u64.to_le_bytes());
    d[Q_SIGNED..Q_SIGNED + 8].copy_from_slice(&700u64.to_le_bytes());
    d[Q_SIGNERS..Q_SIGNERS + 4].copy_from_slice(&3u32.to_le_bytes());
    d[Q_STATUS] = 1;
    d[Q_OPENER..Q_OPENER + 32].copy_from_slice(&[5u8; 32]);
    d[Q_MESSAGE] = 0x42;
    d[Q_BITMAP_LEN..Q_BITMAP_LEN + 4].copy_from_slice(&(n as u32).to_le_bytes());
    d[Q_BITMAP] = 0b0000_0101;
    d[Q_BITMAP + 2] = 0b0000_1000; // rank 19
    let q = Quorum::parse(&ID, &d).unwrap();
    assert_eq!(q.slot(), 1);
    assert_eq!(q.epoch(), 2);
    assert_eq!(q.table(), &[4u8; 32]);
    assert_eq!(q.total_stake(), 1000);
    assert_eq!(q.signed_stake(), 700);
    assert_eq!(q.signers(), 3);
    assert!(q.is_final());
    assert_eq!(q.opener(), &[5u8; 32]);
    assert_eq!(q.message()[0], 0x42);
    assert_eq!(q.bitmap_len(), n);
    assert!(q.has_signed(0) && !q.has_signed(1) && q.has_signed(2) && q.has_signed(19));
    assert!(!q.has_signed(20));
    assert!(!q.has_signed(9999));
}

#[test]
fn latest_roundtrip() {
    let mut d = vec![0u8; LATEST_LEN];
    assert_eq!(d.len(), 175);
    d[..8].copy_from_slice(&LATEST_DISC);
    d[L_SLOT..L_SLOT + 8].copy_from_slice(&77u64.to_le_bytes());
    d[L_QUORUM..L_QUORUM + 32].copy_from_slice(&[1u8; 32]);
    d[L_MESSAGE_HASH..L_MESSAGE_HASH + 32].copy_from_slice(&[2u8; 32]);
    let l = Latest::parse(&ID, &d).unwrap();
    assert_eq!(l.slot(), 77);
    assert_eq!(l.quorum(), &[1u8; 32]);
    assert_eq!(l.message_hash(), &[2u8; 32]);
    assert_eq!(Latest::parse(&[0; 32], &d).err(), Some(Error::WrongOwner));
}

#[test]
fn parse_rejects() {
    let d = falcon_buf();
    assert_eq!(
        FalconKey::parse(&[0; 32], &d).err(),
        Some(Error::WrongOwner)
    );
    let mut bad = d.clone();
    bad[0] ^= 1;
    assert_eq!(
        FalconKey::parse(&ID, &bad).err(),
        Some(Error::BadDiscriminator)
    );
    assert_eq!(
        FalconKey::parse(&ID, &d[..100]).err(),
        Some(Error::BadLength)
    );

    let mut q = vec![0u8; quorum_len(16)];
    q[..8].copy_from_slice(&QUORUM_DISC);
    q[Q_BITMAP_LEN..Q_BITMAP_LEN + 4].copy_from_slice(&16u32.to_le_bytes());
    assert!(Quorum::parse(&ID, &q).is_ok());
    q[Q_BITMAP_LEN..Q_BITMAP_LEN + 4].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(Quorum::parse(&ID, &q).err(), Some(Error::BadLength));
    assert_eq!(Quorum::parse(&ID, &q[..50]).err(), Some(Error::BadLength));
    assert_eq!(Quorum::parse(&[0; 32], &q).err(), Some(Error::WrongOwner));
}

mod stakes_reader {
    use crate::stakes::*;
    use std::vec::Vec;

    /// A stake account in the epoch-stakes layout, with `pad` zero bytes
    /// after the used region.
    fn stakes_data(epoch: u64, entries: &[([u8; 32], u64)], pad: usize) -> Vec<u8> {
        let total: u64 = entries.iter().map(|e| e.1).sum();
        let mut d = Vec::new();
        d.extend_from_slice(&epoch.to_le_bytes());
        d.extend_from_slice(&total.to_le_bytes());
        d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&2u16.to_le_bytes());
        d.extend_from_slice(&3u16.to_le_bytes());
        for e in entries {
            d.extend_from_slice(&e.1.to_le_bytes());
        }
        for e in entries {
            d.extend_from_slice(&e.0);
        }
        d.resize(d.len() + pad, 0);
        d
    }

    fn entries() -> Vec<([u8; 32], u64)> {
        std::vec![([9u8; 32], 500), ([4u8; 32], 300), ([5u8; 32], 200)]
    }

    #[test]
    fn ids_match_base58() {
        let b58 = |s: &str| -> [u8; 32] { bs58::decode(s).into_vec().unwrap().try_into().unwrap() };
        assert_eq!(
            STAKES_PROGRAM_ID,
            b58("Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH")
        );
        assert_eq!(
            STAKES_CURRENT,
            b58("9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa")
        );
        assert_eq!(
            STAKES_PREVIOUS,
            b58("526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y")
        );
    }

    #[test]
    fn header_offsets() {
        assert_eq!(
            (
                SE_EPOCH,
                SE_TOTAL_STAKE,
                SE_COUNT,
                SE_SUPERMAJORITY_INDEX,
                SE_AG_SLOW_INDEX,
                SE_AG_FAST_INDEX
            ),
            (0, 8, 16, 18, 20, 22)
        );
        assert_eq!((STAKES_HEADER_LEN, STAKES_ENTRY_LEN), (24, 40));
    }

    #[test]
    fn reads_fields_and_entries() {
        let d = stakes_data(7, &entries(), 100);
        for addr in [&STAKES_CURRENT, &STAKES_PREVIOUS] {
            let s = StakeSet::parse(addr, &STAKES_PROGRAM_ID, &d).unwrap();
            assert_eq!(s.epoch(), 7);
            assert_eq!(s.total_stake(), 1000);
            assert_eq!(s.len(), 3);
            assert!(!s.is_empty());
            assert_eq!(s.supermajority_index(), 1);
            assert_eq!(s.ag_slow_index(), 2);
            assert_eq!(s.ag_fast_index(), 3);
            assert_eq!(s.entry(0), Some((&[9u8; 32], 500)));
            assert_eq!(s.entry(2), Some((&[5u8; 32], 200)));
            assert_eq!(s.entry(3), None);
            assert_eq!(s.stake(1), Some(300));
            assert_eq!(s.address(1), Some(&[4u8; 32]));
            assert!(s.meets(600, 6000) && !s.meets(599, 6000));
        }
    }

    #[test]
    fn exact_length_and_empty_ok() {
        let d = stakes_data(7, &entries(), 0);
        assert_eq!(StakeSet::parse_data(&d).unwrap().len(), 3);
        // A zeroed `previous`.
        let z = std::vec![0u8; 4096];
        let s = StakeSet::parse(&STAKES_PREVIOUS, &STAKES_PROGRAM_ID, &z).unwrap();
        assert!(s.is_empty());
        assert_eq!(s.epoch(), 0);
        assert_eq!(s.entry(0), None);
    }

    #[test]
    fn rejects_wrong_address_owner_or_length() {
        let d = stakes_data(7, &entries(), 0);
        assert_eq!(
            StakeSet::parse(&[1u8; 32], &STAKES_PROGRAM_ID, &d).err(),
            Some(StakesError::WrongAddress)
        );
        assert_eq!(
            StakeSet::parse(&STAKES_CURRENT, &[1u8; 32], &d).err(),
            Some(StakesError::WrongOwner)
        );
        assert_eq!(
            StakeSet::parse_data(&d[..d.len() - 1]).err(),
            Some(StakesError::BadLength)
        );
        assert_eq!(
            StakeSet::parse_data(&d[..23]).err(),
            Some(StakesError::BadLength)
        );
    }
}

fn event_disc(name: &str) -> [u8; 8] {
    let h = Sha256::digest(std::format!("afterglow:{name}").as_bytes());
    h[..8].try_into().unwrap()
}

#[test]
fn event_discriminators() {
    assert_eq!(FINALIZED_EVENT_DISC, event_disc("finalized"));
    assert_eq!(SIGNED_EVENT_DISC, event_disc("signed"));
    assert_eq!(EMIT, 10);
    assert_eq!(EVENT_AUTHORITY_SEED, b"event_authority");
    assert_eq!(event_authority(), (EVENT_AUTHORITY, EVENT_AUTHORITY_BUMP));
}

#[test]
fn finalized_event_roundtrip() {
    let quorum = [7u8; 32];
    let mut message = [0u8; MESSAGE_LEN];
    for (i, b) in message.iter_mut().enumerate() {
        *b = i as u8;
    }
    // 11 ranks: 2 bitmap bytes; ranks 0, 3, 8 and 10 signed.
    let bitmap = [0b0000_1001u8, 0b0000_0101];
    let mut d = vec::Vec::new();
    d.extend_from_slice(&FINALIZED_EVENT_DISC);
    d.extend_from_slice(&quorum);
    d.extend_from_slice(&64u64.to_le_bytes());
    d.extend_from_slice(&3u64.to_le_bytes());
    d.extend_from_slice(&600u64.to_le_bytes());
    d.extend_from_slice(&1000u64.to_le_bytes());
    d.extend_from_slice(&message);
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&bitmap);
    assert_eq!(d.len(), finalized_event_len(11));

    let e = FinalizedEvent::parse(&d).unwrap();
    assert_eq!(e.quorum(), &quorum);
    assert_eq!(e.slot(), 64);
    assert_eq!(e.epoch(), 3);
    assert_eq!(e.signed_stake(), 600);
    assert_eq!(e.total_stake(), 1000);
    assert_eq!(e.message(), &message);
    assert_eq!(e.bitmap_len(), 11);
    assert_eq!(e.bitmap(), &bitmap);
    let signed: vec::Vec<usize> = (0..16).filter(|&r| e.has_signed(r)).collect();
    assert_eq!(signed, [0, 3, 8, 10]);

    // Wrong disc, truncated, trailing bytes.
    let mut bad = d.clone();
    bad[0] ^= 1;
    assert_eq!(
        FinalizedEvent::parse(&bad).err(),
        Some(Error::BadDiscriminator)
    );
    assert_eq!(
        FinalizedEvent::parse(&d[..d.len() - 1]).err(),
        Some(Error::BadLength)
    );
    let mut long = d.clone();
    long.push(0);
    assert_eq!(FinalizedEvent::parse(&long).err(), Some(Error::BadLength));
    assert_eq!(
        FinalizedEvent::parse(&d[..20]).err(),
        Some(Error::BadLength)
    );
}

#[test]
fn signed_event_roundtrip() {
    let quorum = [9u8; 32];
    let ranks = [3u16, 700, 65535];
    let mut d = vec::Vec::new();
    d.extend_from_slice(&SIGNED_EVENT_DISC);
    d.extend_from_slice(&quorum);
    d.extend_from_slice(&777u64.to_le_bytes());
    d.extend_from_slice(&42u32.to_le_bytes());
    d.extend_from_slice(&(ranks.len() as u16).to_le_bytes());
    for r in ranks {
        d.extend_from_slice(&r.to_le_bytes());
    }
    assert_eq!(d.len(), signed_event_len(3));

    let e = SignedEvent::parse(&d).unwrap();
    assert_eq!(e.quorum(), &quorum);
    assert_eq!(e.signed_stake(), 777);
    assert_eq!(e.signers(), 42);
    assert_eq!(e.ranks().collect::<vec::Vec<_>>(), ranks);

    let mut bad = d.clone();
    bad[7] ^= 1;
    assert_eq!(
        SignedEvent::parse(&bad).err(),
        Some(Error::BadDiscriminator)
    );
    assert_eq!(
        SignedEvent::parse(&d[..d.len() - 1]).err(),
        Some(Error::BadLength)
    );
    assert_eq!(SignedEvent::parse(&d[..10]).err(), Some(Error::BadLength));
}

#[test]
fn program_id_is_afterglow_vanity() {
    assert_eq!(
        bs58::encode(ID).into_string(),
        "Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ"
    );
}
