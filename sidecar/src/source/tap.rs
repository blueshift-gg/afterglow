//! The record stream `afterglow-fd-tap` writes to stdout (format version 1).
//! `firedancer-tap/tap.c` writes it; this is its only reader.
//!
//! Each record is `u32 len` (little endian, counting the type byte and the
//! payload), then `u8 type`, then the payload. Integers are little endian,
//! hashes 32 raw bytes.
//!
//! | type | record | payload |
//! |---|---|---|
//! | 1 | `hello` | `u16 format_version`, `u8 has_genesis`, `[32] genesis_hash`, `u16 n`, `n` bytes Firedancer version |
//! | 2 | `slot_completed` | `u64 slot`, `u64 parent_slot`, `[32] block_id`, `[32] parent_block_id`, `[32] bank_hash` |
//! | 3 | `root_advanced` | `u64 slot`, `[32] block_id`, `[32] bank_hash` |
//! | 4 | `gap` | `u64 expected_seq`, `u64 found_seq`: the tap was overrun |
//!
//! `hello` comes first and only once. Anything else (an unknown type, a bad
//! length, a second `hello`, a version other than 1) is an error.

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const FORMAT_VERSION: u16 = 1;
/// No record is longer than this; a bigger length means a broken stream.
const MAX_RECORD: u32 = 4096;

pub type Hash = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Hello {
        format_version: u16,
        genesis_hash: Option<Hash>,
        fd_version: String,
    },
    SlotCompleted {
        slot: u64,
        parent_slot: u64,
        block_id: Hash,
        parent_block_id: Hash,
        bank_hash: Hash,
    },
    RootAdvanced {
        slot: u64,
        block_id: Hash,
        bank_hash: Hash,
    },
    Gap {
        expected_seq: u64,
        found_seq: u64,
    },
}

impl Record {
    /// The wire bytes, length prefix included (tests and the fake tap).
    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match self {
            Record::Hello {
                format_version,
                genesis_hash,
                fd_version,
            } => {
                body.push(1);
                body.extend(format_version.to_le_bytes());
                body.push(genesis_hash.is_some() as u8);
                body.extend(genesis_hash.unwrap_or([0; 32]));
                body.extend((fd_version.len() as u16).to_le_bytes());
                body.extend(fd_version.as_bytes());
            }
            Record::SlotCompleted {
                slot,
                parent_slot,
                block_id,
                parent_block_id,
                bank_hash,
            } => {
                body.push(2);
                body.extend(slot.to_le_bytes());
                body.extend(parent_slot.to_le_bytes());
                body.extend(block_id);
                body.extend(parent_block_id);
                body.extend(bank_hash);
            }
            Record::RootAdvanced {
                slot,
                block_id,
                bank_hash,
            } => {
                body.push(3);
                body.extend(slot.to_le_bytes());
                body.extend(block_id);
                body.extend(bank_hash);
            }
            Record::Gap {
                expected_seq,
                found_seq,
            } => {
                body.push(4);
                body.extend(expected_seq.to_le_bytes());
                body.extend(found_seq.to_le_bytes());
            }
        }
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    /// Parse one record body (type byte and payload).
    pub fn decode(body: &[u8]) -> Result<Record> {
        let (&kind, mut p) = body.split_first().context("empty record")?;
        let u64_ = |p: &mut &[u8]| -> Result<u64> {
            ensure!(p.len() >= 8, "record too short");
            let (a, b) = p.split_at(8);
            *p = b;
            Ok(u64::from_le_bytes(a.try_into().unwrap()))
        };
        let hash = |p: &mut &[u8]| -> Result<Hash> {
            ensure!(p.len() >= 32, "record too short");
            let (a, b) = p.split_at(32);
            *p = b;
            Ok(a.try_into().unwrap())
        };
        let r = match kind {
            1 => {
                ensure!(p.len() >= 2 + 1 + 32 + 2, "hello too short");
                let format_version = u16::from_le_bytes([p[0], p[1]]);
                let has_genesis = p[2];
                p = &p[3..];
                let genesis = hash(&mut p)?;
                let n = u16::from_le_bytes([p[0], p[1]]) as usize;
                p = &p[2..];
                ensure!(p.len() >= n, "hello too short");
                let fd_version = String::from_utf8_lossy(&p[..n]).into_owned();
                p = &p[n..];
                ensure!(has_genesis <= 1, "hello: bad has_genesis {has_genesis}");
                Record::Hello {
                    format_version,
                    genesis_hash: (has_genesis == 1).then_some(genesis),
                    fd_version,
                }
            }
            2 => Record::SlotCompleted {
                slot: u64_(&mut p)?,
                parent_slot: u64_(&mut p)?,
                block_id: hash(&mut p)?,
                parent_block_id: hash(&mut p)?,
                bank_hash: hash(&mut p)?,
            },
            3 => Record::RootAdvanced {
                slot: u64_(&mut p)?,
                block_id: hash(&mut p)?,
                bank_hash: hash(&mut p)?,
            },
            4 => Record::Gap {
                expected_seq: u64_(&mut p)?,
                found_seq: u64_(&mut p)?,
            },
            k => bail!("unknown record type {k}"),
        };
        ensure!(p.is_empty(), "record has {} trailing bytes", p.len());
        Ok(r)
    }
}

/// Read the next record; `Ok(None)` at a clean end of stream.
pub async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Record>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("reading the tap"),
    }
    let len = u32::from_le_bytes(len);
    ensure!((1..=MAX_RECORD).contains(&len), "bad record length {len}");
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)
        .await
        .context("tap stream ended inside a record")?;
    Record::decode(&body).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Record> {
        vec![
            Record::Hello {
                format_version: 1,
                genesis_hash: Some([7; 32]),
                fd_version: "26.12.2 (afdbf90)".into(),
            },
            Record::Hello {
                format_version: 1,
                genesis_hash: None,
                fd_version: String::new(),
            },
            Record::SlotCompleted {
                slot: 5,
                parent_slot: 3,
                block_id: [1; 32],
                parent_block_id: [2; 32],
                bank_hash: [3; 32],
            },
            Record::RootAdvanced {
                slot: u64::MAX,
                block_id: [4; 32],
                bank_hash: [5; 32],
            },
            Record::Gap {
                expected_seq: 10,
                found_seq: 70_000,
            },
        ]
    }

    #[tokio::test]
    async fn records_round_trip() {
        let bytes: Vec<u8> = samples().iter().flat_map(Record::encode).collect();
        let mut r = &bytes[..];
        for want in samples() {
            assert_eq!(read_record(&mut r).await.unwrap(), Some(want));
        }
        assert_eq!(read_record(&mut r).await.unwrap(), None);
    }

    #[tokio::test]
    async fn broken_streams_are_errors() {
        let good = samples()[2].encode();
        // Cut inside the payload, and inside the length.
        assert!(read_record(&mut &good[..good.len() - 1]).await.is_err());
        assert_eq!(read_record(&mut &good[..2]).await.unwrap(), None);
        // Unknown type, zero and huge lengths, trailing bytes.
        assert!(read_record(&mut &[1, 0, 0, 0, 9][..]).await.is_err());
        assert!(read_record(&mut &[0, 0, 0, 0][..]).await.is_err());
        assert!(read_record(&mut &[0, 0, 1, 0, 2][..]).await.is_err());
        let mut long = good.clone();
        long[0] += 1;
        long.push(0);
        assert!(read_record(&mut &long[..]).await.is_err());
    }
}
