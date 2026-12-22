//! Binary archive of raw signatures kept past the hot window (version 1).
//!
//! Layout: `b"AGLWARCH"` ‖ version ‖ count u32 LE ‖ records. Each record is
//! `slot u64 LE ‖ block_id ‖ bank_hash ‖ identity ‖ mldsa44 public key ‖ signature`.

use crate::bundle::SIGNATURE_LEN;
use crate::registry::MLDSA44_PK_LEN;

pub const ARCHIVE_MAGIC: &[u8; 8] = b"AGLWARCH";
pub const ARCHIVE_VERSION: u8 = 1;
const RECORD_LEN: usize = 8 + 32 + 32 + 32 + MLDSA44_PK_LEN + SIGNATURE_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRecord {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
    pub identity: [u8; 32],
    /// 1312 bytes.
    pub mldsa44_public_key: Vec<u8>,
    /// 2420 bytes.
    pub signature: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveError {
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion(u8),
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "archive is truncated"),
            Self::TrailingBytes => write!(f, "archive has trailing bytes"),
            Self::BadMagic => write!(f, "bad archive magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported archive version {v}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

pub fn encode(records: &[ArchiveRecord]) -> Vec<u8> {
    debug_assert!(records.iter().all(
        |r| r.mldsa44_public_key.len() == MLDSA44_PK_LEN && r.signature.len() == SIGNATURE_LEN
    ));
    let mut v = Vec::with_capacity(13 + records.len() * RECORD_LEN);
    v.extend_from_slice(ARCHIVE_MAGIC);
    v.push(ARCHIVE_VERSION);
    v.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for r in records {
        v.extend_from_slice(&r.slot.to_le_bytes());
        v.extend_from_slice(&r.block_id);
        v.extend_from_slice(&r.bank_hash);
        v.extend_from_slice(&r.identity);
        v.extend_from_slice(&r.mldsa44_public_key);
        v.extend_from_slice(&r.signature);
    }
    v
}

pub fn decode(bytes: &[u8]) -> Result<Vec<ArchiveRecord>, ArchiveError> {
    let mut r = Reader(bytes);
    if r.take(8)? != ARCHIVE_MAGIC {
        return Err(ArchiveError::BadMagic);
    }
    let version = r.take(1)?[0];
    if version != ARCHIVE_VERSION {
        return Err(ArchiveError::UnsupportedVersion(version));
    }
    let count = u32::from_le_bytes(r.array()?) as usize;
    // Check the length before allocating anything sized by `count`.
    let expected = count
        .checked_mul(RECORD_LEN)
        .ok_or(ArchiveError::Truncated)?;
    if r.0.len() < expected {
        return Err(ArchiveError::Truncated);
    }
    if r.0.len() > expected {
        return Err(ArchiveError::TrailingBytes);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(ArchiveRecord {
            slot: r.u64()?,
            block_id: r.array()?,
            bank_hash: r.array()?,
            identity: r.array()?,
            mldsa44_public_key: r.take(MLDSA44_PK_LEN)?.to_vec(),
            signature: r.take(SIGNATURE_LEN)?.to_vec(),
        });
    }
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ArchiveError> {
        if self.0.len() < n {
            return Err(ArchiveError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ArchiveError> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }

    fn u64(&mut self) -> Result<u64, ArchiveError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(n: u8) -> ArchiveRecord {
        ArchiveRecord {
            slot: 1000 + u64::from(n),
            block_id: [n; 32],
            bank_hash: [n + 1; 32],
            identity: [n + 2; 32],
            mldsa44_public_key: vec![n; MLDSA44_PK_LEN],
            signature: vec![n + 3; SIGNATURE_LEN],
        }
    }

    #[test]
    fn archive_roundtrip() {
        for n in [0usize, 1, 3] {
            let recs: Vec<_> = (0..n as u8).map(rec).collect();
            let bytes = encode(&recs);
            assert_eq!(&bytes[..8], b"AGLWARCH");
            assert_eq!(bytes[8], 1);
            assert_eq!(decode(&bytes).unwrap(), recs);
        }
    }

    #[test]
    fn archive_rejects_truncated_and_trailing() {
        let bytes = encode(&[rec(1), rec(2)]);
        for cut in [0, 5, 8, 9, 12, 13, 100, bytes.len() - 1] {
            assert_eq!(decode(&bytes[..cut]), Err(ArchiveError::Truncated), "{cut}");
        }
        let mut t = bytes.clone();
        t.push(0);
        assert_eq!(decode(&t), Err(ArchiveError::TrailingBytes));
        let mut m = bytes.clone();
        m[0] ^= 1;
        assert_eq!(decode(&m), Err(ArchiveError::BadMagic));
        let mut v = bytes.clone();
        v[8] = 2;
        assert_eq!(decode(&v), Err(ArchiveError::UnsupportedVersion(2)));
        // Hostile count must not allocate or panic.
        let mut h = bytes;
        h[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode(&h), Err(ArchiveError::Truncated));
    }
}
