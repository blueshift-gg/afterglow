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
    assert_eq!(d.len(), 240 + 3);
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
