//! Turns one `getTransaction` result into what the API stores.

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use solana_signature::Signature;

/// A `getTransaction` result with `"encoding": "json"`: only the fields the
/// API reads. (The upstream type, `solana-transaction-status-client-types`,
/// is behind its `agave-unstable-api` feature.)
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransaction {
    pub slot: u64,
    /// Position in its block (newer RPC nodes send it).
    #[serde(default)]
    pub transaction_index: Option<u32>,
    pub transaction: RpcTransactionBody,
    pub meta: Option<RpcMeta>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransactionBody {
    pub signatures: Vec<String>,
    pub message: RpcMessage,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcMessage {
    pub account_keys: Vec<String>,
    pub instructions: Vec<RpcInstruction>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcInstruction {
    pub program_id_index: u16,
    pub accounts: Vec<u16>,
    /// Base58.
    pub data: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcMeta {
    /// `null` when the transaction succeeded.
    pub err: Option<serde_json::Value>,
    #[serde(default)]
    pub inner_instructions: Option<Vec<RpcInnerInstructions>>,
    #[serde(default)]
    pub loaded_addresses: Option<RpcLoadedAddresses>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcInnerInstructions {
    /// The top-level instruction they ran under.
    pub index: u16,
    pub instructions: Vec<RpcInstruction>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RpcLoadedAddresses {
    pub writable: Vec<String>,
    pub readonly: Vec<String>,
}

/// What one transaction told us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// The program's `FinalizedEvent` (or reconstructed by the indexer when
    /// RPC omits `innerInstructions`): a quorum crossed 60%.
    Finalized(Finalized),
    /// The program's `SignedEvent` (or reconstructed by the indexer when RPC
    /// omits `innerInstructions`): signers added to a final quorum.
    Signed {
        quorum: Pubkey,
        ranks: Vec<u16>,
        signed_stake: u64,
    },
    /// A registry instruction changed a Falcon key.
    Key(KeyEvent),
    /// Unfinalized quorum state persisted across transactions/restarts when
    /// RPC omits `innerInstructions`.
    Open(OpenQuorum),
    /// An unfinalized quorum was closed and should be forgotten.
    Close { quorum: Pubkey },
}

/// An unfinalized quorum's metadata and accumulated signer ranks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenQuorum {
    pub quorum: Pubkey,
    pub slot: u64,
    pub epoch: u64,
    pub message: [u8; afterglow::MESSAGE_LEN],
    pub ranks: std::collections::BTreeSet<u16>,
}

/// Top-level or inner quorum instruction decoded for the indexer to resolve
/// into [`Record`]s. `OPEN` is emitted only when RPC omits `innerInstructions`;
/// `VERIFY` and `CLOSE` are emitted unconditionally so existing `open_quorums`
/// rows stay accurate across RPC mode transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuorumOp {
    Open {
        quorum: Pubkey,
        slot: u64,
        epoch: u64,
        message: [u8; afterglow::MESSAGE_LEN],
    },
    Verify {
        quorum: Pubkey,
        ranks: Vec<u16>,
    },
    Close {
        quorum: Pubkey,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finalized {
    /// The checkpoint's slot (from the message).
    pub slot: u64,
    pub epoch: u64,
    pub quorum: Pubkey,
    pub message: [u8; afterglow::MESSAGE_LEN],
    pub signed_stake: u64,
    pub total_stake: u64,
    pub bitmap: Vec<u8>,
    pub bitmap_len: u32,
}

impl Finalized {
    pub fn ranks(&self) -> impl Iterator<Item = u16> + '_ {
        (0..self.bitmap_len as usize)
            .filter(|r| {
                self.bitmap
                    .get(r / 8)
                    .is_some_and(|b| b >> (r % 8) & 1 == 1)
            })
            .map(|r| r as u16)
    }

    pub fn bank_hash(&self) -> &[u8] {
        &self.message[afterglow::MESSAGE_BANK_HASH..]
    }
}

/// A change to the `FalconKey` account `key` (the `["falcon", vote]` PDA).
/// Most key instructions name only that account, so `vote` is known only
/// for `register` and `request_reregister`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub key: Pubkey,
    pub vote: Option<Pubkey>,
    /// The transaction's slot.
    pub slot: u64,
    /// The transaction's position in its block ([`UNKNOWN_TX_INDEX`] if
    /// RPC did not say), and the instruction's position in execution order
    /// within it: together with `slot`, the order the program applied
    /// key changes in, whatever order they are indexed in.
    pub tx_index: u32,
    pub ix_index: u32,
    pub change: KeyChange,
}

/// `tx_index` when RPC sends no `transactionIndex`: such events sort after
/// the slot's known positions (and before baselines, see [`BASELINE_ORDER`]).
pub const UNKNOWN_TX_INDEX: u32 = u32::MAX - 1;
/// `(tx_index, ix_index)` of a baseline: after every event at its slot.
pub const BASELINE_ORDER: (u32, u32) = (u32::MAX, u32::MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeyChange {
    Registered,
    Rotated,
    RecoverySet {
        enabled: bool,
    },
    /// `epoch` is the epoch of the transaction's slot, as the program
    /// stores it; the key can be replaced from `epoch + 3`.
    ReregisterRequested {
        epoch: u64,
    },
    ReregisterCancelled,
    ReregisterFinished,
    /// Not an instruction: the key's onchain state, read by
    /// the key snapshot, for a key whose history starts before the
    /// indexed range. See [`crate::keys`].
    Baseline(crate::keys::KeyState),
}

/// One decoded transaction: always its signature and slot, and the records
/// (none for a failed transaction or one with nothing for us). `has_inner` is
/// `true` when the RPC returned `meta.innerInstructions`; `quorum_ops` holds
/// `OPEN` only when `!has_inner`, and `VERIFY`/`CLOSE` unconditionally (from
/// both top-level and inner instructions) for the indexer to resolve into
/// [`Record`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub signature: Signature,
    pub slot: u64,
    pub has_inner: bool,
    pub records: Vec<Record>,
    pub quorum_ops: Vec<QuorumOp>,
}

/// One instruction with its accounts resolved.
struct Ix {
    program: Pubkey,
    accounts: Vec<Pubkey>,
    data: Vec<u8>,
}

/// Decodes `tx` (fetched with `"json"` encoding). Failed transactions
/// decode to no records or quorum ops: their logs may still mention the program, but
/// nothing they did happened. An error when the transaction cannot be read
/// (no status, no signature, bad account keys): the caller retries rather
/// than mark it applied.
pub fn decode(
    tx: &RpcTransaction,
    schedule: &solana_epoch_schedule::EpochSchedule,
) -> anyhow::Result<Decoded> {
    use anyhow::Context;
    let signature: Signature = tx
        .transaction
        .signatures
        .first()
        .context("transaction has no signature")?
        .parse()
        .context("bad transaction signature")?;
    let slot = tx.slot;
    let mut out = Decoded {
        signature,
        slot,
        has_inner: false,
        records: Vec::new(),
        quorum_ops: Vec::new(),
    };
    // No status: we cannot tell whether it succeeded.
    let meta = tx
        .meta
        .as_ref()
        .with_context(|| format!("transaction {signature} has no meta"))?;
    if meta.err.is_some() {
        return Ok(out);
    }
    let msg = &tx.transaction.message;
    let bad = || format!("transaction {signature} has a bad account key");
    // Static keys, then the loaded writable and readonly addresses.
    let mut keys: Vec<Pubkey> = msg
        .account_keys
        .iter()
        .map(|k| k.parse())
        .collect::<Result<_, _>>()
        .with_context(bad)?;
    if let Some(loaded) = &meta.loaded_addresses {
        for k in loaded.writable.iter().chain(&loaded.readonly) {
            keys.push(k.parse().with_context(bad)?);
        }
    }
    let tx_index = tx.transaction_index.unwrap_or(UNKNOWN_TX_INDEX);
    let mut ix_index = 0u32;
    let resolve = |i: &RpcInstruction| -> Option<Ix> {
        Some(Ix {
            program: *keys.get(i.program_id_index as usize)?,
            accounts: i
                .accounts
                .iter()
                .map(|a| keys.get(*a as usize).copied())
                .collect::<Option<_>>()?,
            data: bs58::decode(&i.data).into_vec().ok()?,
        })
    };
    let has_inner = meta.inner_instructions.is_some();
    out.has_inner = has_inner;
    let inner: Vec<(u16, Vec<Ix>)> = meta
        .inner_instructions
        .iter()
        .flatten()
        .map(|g| (g.index, g.instructions.iter().filter_map(resolve).collect()))
        .collect();
    let program = Pubkey::new_from_array(afterglow::ID);
    // Execution order: each top-level instruction, then its inner ones.
    let at = |ix_index: u32| Position {
        slot,
        tx_index,
        ix_index,
    };
    for (i, top) in msg.instructions.iter().enumerate() {
        if let Some(ix) = resolve(top) {
            if ix.program == program {
                if let Some(rec) = key_event(&ix, at(ix_index), schedule) {
                    out.records.push(rec);
                } else {
                    out.quorum_ops.extend(quorum_op(&ix, schedule, !has_inner));
                }
            }
        }
        ix_index += 1;
        for (_, ixs) in inner.iter().filter(|(g, _)| *g as usize == i) {
            for ix in ixs {
                if ix.program == program {
                    if let Some(rec) = event(ix).or_else(|| key_event(ix, at(ix_index), schedule)) {
                        out.records.push(rec);
                    } else {
                        out.quorum_ops.extend(quorum_op(ix, schedule, false));
                    }
                }
                ix_index += 1;
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct Position {
    slot: u64,
    tx_index: u32,
    ix_index: u32,
}

/// Quorum instruction decoding for fallback checkpoint reconstruction and
/// `open_quorums` tracking. [`decode`] emits `OPEN` only when RPC omits
/// `innerInstructions`, and emits `VERIFY` and `CLOSE` unconditionally (top-level
/// and CPI) so existing `open_quorums` rows stay consistent across mode switches.
/// Account positions per `afterglow_client::ix`:
/// - `open`: `[payer, quorum, table, latest, system]`, `OPEN ‖ message`
/// - `verify`: `[quorum, table, latest, event_authority, program, falcon_key...]`,
///   `VERIFY ‖ n × (rank u16 LE ‖ sig[666])`
/// - `close`: `[quorum, opener, latest]`, `CLOSE`
fn quorum_op(
    ix: &Ix,
    schedule: &solana_epoch_schedule::EpochSchedule,
    include_open: bool,
) -> Option<QuorumOp> {
    const ITEM_LEN: usize = 2 + afterglow::FALCON_SIG_LEN;
    let (&tag, rest) = ix.data.split_first()?;
    match tag {
        afterglow::OPEN if include_open => {
            let message: [u8; afterglow::MESSAGE_LEN] = rest.try_into().ok()?;
            if ix.accounts.len() < 5 || !message.starts_with(&afterglow::MESSAGE_HEADER) {
                return None;
            }
            let slot = u64::from_le_bytes(
                message[afterglow::MESSAGE_SLOT..afterglow::MESSAGE_SLOT + 8]
                    .try_into()
                    .unwrap(),
            );
            Some(QuorumOp::Open {
                quorum: ix.accounts[1],
                slot,
                epoch: schedule.get_epoch(slot),
                message,
            })
        }
        afterglow::VERIFY => {
            let (items, rem) = rest.as_chunks::<ITEM_LEN>();
            if items.is_empty()
                || !rem.is_empty()
                || items.len() > afterglow::MAX_VERIFY
                || ix.accounts.len() != 5 + items.len()
            {
                return None;
            }
            let ranks = items
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(QuorumOp::Verify {
                quorum: ix.accounts[0],
                ranks,
            })
        }
        afterglow::CLOSE if rest.is_empty() && ix.accounts.len() >= 3 => Some(QuorumOp::Close {
            quorum: ix.accounts[0],
        }),
        _ => None,
    }
}

/// An `EMIT` self-CPI: only the program can sign for the event authority, so
/// in a successful transaction it is genuine.
fn event(ix: &Ix) -> Option<Record> {
    let (&tag, data) = ix.data.split_first()?;
    if tag != afterglow::EMIT || ix.accounts.first()?.to_bytes() != afterglow::EVENT_AUTHORITY {
        return None;
    }
    if let Ok(e) = afterglow::FinalizedEvent::parse(data) {
        return Some(Record::Finalized(Finalized {
            slot: e.slot(),
            epoch: e.epoch(),
            quorum: Pubkey::new_from_array(*e.quorum()),
            message: *e.message(),
            signed_stake: e.signed_stake(),
            total_stake: e.total_stake(),
            bitmap: e.bitmap().to_vec(),
            bitmap_len: e.bitmap_len() as u32,
        }));
    }
    if let Ok(e) = afterglow::SignedEvent::parse(data) {
        return Some(Record::Signed {
            quorum: Pubkey::new_from_array(*e.quorum()),
            ranks: e.ranks().collect(),
            signed_stake: e.signed_stake(),
        });
    }
    None
}

/// A registry instruction. Account positions per
/// `afterglow_client::ix`: `register` is `[payer, vote, falcon_key, system]`,
/// `request_reregister` `[falcon_key, vote]`, the rest `[falcon_key]`.
fn key_event(
    ix: &Ix,
    at: Position,
    schedule: &solana_epoch_schedule::EpochSchedule,
) -> Option<Record> {
    let slot = at.slot;
    let (&tag, rest) = ix.data.split_first()?;
    let (key, vote, change) = match tag {
        afterglow::REGISTER => (
            ix.accounts.get(2)?,
            ix.accounts.get(1),
            KeyChange::Registered,
        ),
        afterglow::ROTATE => (ix.accounts.first()?, None, KeyChange::Rotated),
        afterglow::REQUEST_REREGISTER => (
            ix.accounts.first()?,
            ix.accounts.get(1),
            KeyChange::ReregisterRequested {
                epoch: schedule.get_epoch(slot),
            },
        ),
        afterglow::CANCEL_REREGISTER => {
            (ix.accounts.first()?, None, KeyChange::ReregisterCancelled)
        }
        afterglow::FINISH_REREGISTER => (ix.accounts.first()?, None, KeyChange::ReregisterFinished),
        afterglow::SET_BLS_RECOVERY => (
            ix.accounts.first()?,
            None,
            KeyChange::RecoverySet {
                enabled: *rest.first()? == 1,
            },
        ),
        _ => return None,
    };
    Some(Record::Key(KeyEvent {
        key: *key,
        vote: vote.copied(),
        slot,
        tx_index: at.tx_index,
        ix_index: at.ix_index,
        change,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use afterglow_client::ix;
    use afterglow_client::registration::SignedRegistration;
    use solana_epoch_schedule::EpochSchedule;

    fn schedule() -> EpochSchedule {
        // 32-slot epochs from genesis, no warmup: slot 1000 is epoch 31.
        EpochSchedule::custom(32, 32, false)
    }

    fn reg(vote: Pubkey) -> SignedRegistration {
        SignedRegistration {
            vote,
            falcon_pubkey: vec![7; afterglow::FALCON_PK_LEN],
            bls_signature: [1; 96],
            hints: [2; 576],
        }
    }

    #[test]
    fn decodes_finalized_event_from_inner_instruction() {
        let q = pk(9);
        let m = message(1088, 0xab);
        let t = tx(
            sig(1),
            1100,
            &[verify_ix(&q)],
            &[(
                0,
                finalized_emit(PROGRAM, &q, 1088, 17, 70, 100, &m, 10, &[0, 3, 9]),
            )],
            false,
        );
        let d = decode(&t, &schedule()).unwrap();
        assert_eq!(d.signature, sig(1));
        assert_eq!(d.slot, 1100);
        let [Record::Finalized(f)] = d.records.as_slice() else {
            panic!("{:?}", d.records)
        };
        assert_eq!((f.slot, f.epoch, f.quorum), (1088, 17, q));
        assert_eq!((f.signed_stake, f.total_stake, f.bitmap_len), (70, 100, 10));
        assert_eq!(f.message, m);
        assert_eq!(f.ranks().collect::<Vec<_>>(), vec![0, 3, 9]);
        assert_eq!(f.bank_hash(), &[0xab; 32]);
    }

    #[test]
    fn decodes_signed_event() {
        let q = pk(9);
        let t = tx(
            sig(2),
            1200,
            &[verify_ix(&q)],
            &[(0, signed_emit(PROGRAM, &q, 80, 5, &[4, 7]))],
            false,
        );
        let d = decode(&t, &schedule()).unwrap();
        assert_eq!(
            d.records,
            vec![Record::Signed {
                quorum: q,
                ranks: vec![4, 7],
                signed_stake: 80
            }]
        );
    }

    #[test]
    fn decodes_each_key_change() {
        let vote = pk(5);
        let key = ix::falcon_key_address(&vote);
        let s = [3u8; afterglow::FALCON_SIG_LEN];
        let new_pk = vec![8u8; afterglow::FALCON_PK_LEN];
        let cases: Vec<(solana_instruction::Instruction, Option<Pubkey>, KeyChange)> = vec![
            (
                ix::register(&pk(1), &reg(vote)),
                Some(vote),
                KeyChange::Registered,
            ),
            (ix::rotate(&vote, &new_pk, &s), None, KeyChange::Rotated),
            (
                ix::set_bls_recovery(&vote, false, &s),
                None,
                KeyChange::RecoverySet { enabled: false },
            ),
            (
                ix::set_bls_recovery(&vote, true, &s),
                None,
                KeyChange::RecoverySet { enabled: true },
            ),
            (
                ix::request_reregister(&reg(vote)),
                Some(vote),
                KeyChange::ReregisterRequested { epoch: 31 },
            ),
            (
                ix::cancel_reregister(&vote, &s),
                None,
                KeyChange::ReregisterCancelled,
            ),
            (
                ix::finish_reregister(&vote, &new_pk),
                None,
                KeyChange::ReregisterFinished,
            ),
        ];
        for (n, (i, v, change)) in cases.into_iter().enumerate() {
            let t = tx(sig(10 + n as u64), 1000, &[i], &[], false);
            let d = decode(&t, &schedule()).unwrap();
            assert_eq!(
                d.records,
                vec![Record::Key(KeyEvent {
                    key,
                    vote: v,
                    slot: 1000,
                    tx_index: UNKNOWN_TX_INDEX,
                    ix_index: 0,
                    change
                })],
                "case {n}"
            );
        }
        // Through CPI too.
        let t = tx(
            sig(30),
            1000,
            &[verify_ix(&pk(9))],
            &[(0, ix::set_bls_recovery(&vote, false, &s))],
            false,
        );
        assert_eq!(decode(&t, &schedule()).unwrap().records.len(), 1);
    }

    #[test]
    fn failed_transactions_are_ignored() {
        let q = pk(9);
        let m = message(1088, 1);
        let t = tx(
            sig(3),
            1100,
            &[
                verify_ix(&q),
                ix::set_bls_recovery(&pk(5), false, &[0; 666]),
            ],
            &[(
                0,
                finalized_emit(PROGRAM, &q, 1088, 17, 70, 100, &m, 8, &[1]),
            )],
            true,
        );
        let d = decode(&t, &schedule()).unwrap();
        assert_eq!((d.signature, d.slot), (sig(3), 1100));
        assert!(d.records.is_empty(), "{:?}", d.records);
    }

    #[test]
    fn missing_meta_is_an_error() {
        let mut t = tx(sig(6), 1100, &[verify_ix(&pk(9))], &[], false);
        t.meta = None;
        // Not "no records": the caller must retry, never mark it applied.
        assert!(decode(&t, &schedule()).is_err());
        let mut t = tx(sig(7), 1100, &[verify_ix(&pk(9))], &[], false);
        t.transaction.signatures.clear();
        assert!(decode(&t, &schedule()).is_err());
    }

    #[test]
    fn key_events_carry_their_block_position() {
        let vote = pk(5);
        let s = [3u8; afterglow::FALCON_SIG_LEN];
        let mut t = tx(
            sig(8),
            1000,
            &[
                ix::set_bls_recovery(&vote, false, &s),
                verify_ix(&pk(9)),
                ix::cancel_reregister(&vote, &s),
            ],
            &[(1, ix::set_bls_recovery(&vote, true, &s))],
            false,
        );
        t.transaction_index = Some(42);
        let d = decode(&t, &schedule()).unwrap();
        let order: Vec<(u32, u32)> = d
            .records
            .iter()
            .map(|r| match r {
                Record::Key(k) => (k.tx_index, k.ix_index),
                _ => panic!(),
            })
            .collect();
        // Execution order: top 0, top 1, its inner, top 2.
        assert_eq!(order, vec![(42, 0), (42, 2), (42, 3)]);
        // Without `transactionIndex` from RPC, events sort after known ones.
        t.transaction_index = None;
        let d = decode(&t, &schedule()).unwrap();
        let Record::Key(k) = &d.records[0] else {
            panic!()
        };
        assert_eq!(k.tx_index, UNKNOWN_TX_INDEX);
    }

    #[test]
    fn foreign_program_emit_is_ignored() {
        let q = pk(9);
        let m = message(1088, 1);
        let other = pk(77);
        let t = tx(
            sig(4),
            1100,
            &[verify_ix(&q)],
            &[
                (0, finalized_emit(other, &q, 1088, 17, 70, 100, &m, 8, &[1])),
                (0, signed_emit(other, &q, 80, 5, &[4])),
            ],
            false,
        );
        assert!(decode(&t, &schedule()).unwrap().records.is_empty());
        // A top-level EMIT (it could not have succeeded, but never trust it).
        let t = tx(
            sig(5),
            1100,
            &[signed_emit(PROGRAM, &q, 80, 5, &[4])],
            &[],
            false,
        );
        assert!(decode(&t, &schedule()).unwrap().records.is_empty());
    }

    #[test]
    fn decodes_quorum_instructions_when_inner_instructions_are_null() {
        let m = message(1088, 0xcd);
        let q = ix::quorum_address(1088, &m);
        let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
        let open = ix::open(&pk(1), &table, &m);
        let verify = ix::verify(&q, &table, &[(0, pk(2), [4; 666]), (3, pk(3), [5; 666])]);
        let close = ix::close(&q, &pk(1));

        // When innerInstructions is present (even empty), OPEN is skipped,
        // while VERIFY and CLOSE are emitted to keep open_quorums accurate.
        let t_with_inner = tx(
            sig(40),
            1100,
            &[open.clone(), verify.clone(), close.clone()],
            &[],
            false,
        );
        let d = decode(&t_with_inner, &schedule()).unwrap();
        assert!(d.has_inner);
        assert!(d.records.is_empty());
        assert_eq!(
            d.quorum_ops,
            vec![
                QuorumOp::Verify {
                    quorum: q,
                    ranks: vec![0, 3],
                },
                QuorumOp::Close { quorum: q },
            ]
        );

        // When innerInstructions is null (RPC without extended metadata), top-level
        // OPEN / VERIFY / CLOSE are decoded into quorum_ops in order.
        let mut t = t_with_inner;
        t.meta.as_mut().unwrap().inner_instructions = None;
        let d = decode(&t, &schedule()).unwrap();
        assert!(!d.has_inner);
        assert!(d.records.is_empty());
        assert_eq!(
            d.quorum_ops,
            vec![
                QuorumOp::Open {
                    quorum: q,
                    slot: 1088,
                    epoch: 34,
                    message: m,
                },
                QuorumOp::Verify {
                    quorum: q,
                    ranks: vec![0, 3],
                },
                QuorumOp::Close { quorum: q },
            ]
        );

        // Failed transactions still produce no records or ops even without innerInstructions.
        let mut failed = tx(sig(41), 1101, &[open.clone(), verify], &[], true);
        failed.meta.as_mut().unwrap().inner_instructions = None;
        let d = decode(&failed, &schedule()).unwrap();
        assert!(d.records.is_empty());
        assert!(d.quorum_ops.is_empty());

        // Malformed OPEN / VERIFY / CLOSE instructions are ignored.
        let mut bad_open_header = open.clone();
        bad_open_header.data[1] ^= 0xff;
        let mut bad_open_len = open.clone();
        bad_open_len.data.pop();
        let mut bad_open_accts = open.clone();
        bad_open_accts.accounts.pop();
        let empty_verify = ix::verify(&q, &table, &[]);
        let too_many_verify = ix::verify(
            &q,
            &table,
            &[(0, pk(2), [1; 666]); afterglow::MAX_VERIFY + 1],
        );
        let mut trailing_verify = ix::verify(&q, &table, &[(0, pk(2), [1; 666])]);
        trailing_verify.data.push(0);
        let mut bad_verify_accts = ix::verify(&q, &table, &[(0, pk(2), [1; 666])]);
        bad_verify_accts.accounts.pop();
        let mut extra_verify_accts = ix::verify(&q, &table, &[(0, pk(2), [1; 666])]);
        extra_verify_accts
            .accounts
            .push(solana_instruction::AccountMeta::new_readonly(pk(99), false));
        let mut bad_close_data = close.clone();
        bad_close_data.data.push(1);
        let mut bad_close_accts = close.clone();
        bad_close_accts.accounts.pop();
        let mut bad_tx = tx(
            sig(42),
            1102,
            &[
                bad_open_header,
                bad_open_len,
                bad_open_accts,
                empty_verify,
                too_many_verify,
                trailing_verify,
                bad_verify_accts,
                extra_verify_accts,
                bad_close_data,
                bad_close_accts,
            ],
            &[],
            false,
        );
        bad_tx.meta.as_mut().unwrap().inner_instructions = None;
        let d = decode(&bad_tx, &schedule()).unwrap();
        assert!(d.records.is_empty());
        assert!(d.quorum_ops.is_empty());

        // Mixed key_event and quorum_op in one tx without innerInstructions, plus ALT resolution.
        let vote = pk(7);
        let mut mixed = tx(
            sig(43),
            1103,
            &[ix::set_bls_recovery(&vote, false, &[0; 666]), open],
            &[],
            false,
        );
        mixed.meta.as_mut().unwrap().inner_instructions = None;
        // Move the last static account key (system program) into loaded_addresses.readonly.
        let last = mixed.transaction.message.account_keys.pop().unwrap();
        mixed
            .meta
            .as_mut()
            .unwrap()
            .loaded_addresses
            .as_mut()
            .unwrap()
            .readonly
            .push(last);
        let d = decode(&mixed, &schedule()).unwrap();
        assert_eq!(d.records.len(), 1);
        assert!(matches!(d.records[0], Record::Key(_)));
        assert_eq!(
            d.quorum_ops,
            vec![QuorumOp::Open {
                quorum: q,
                slot: 1088,
                epoch: 34,
                message: m,
            }]
        );
    }

    #[test]
    fn decodes_verify_and_close_with_inner_instructions_and_cpi() {
        let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
        let m = message(1088, 0xaa);
        let q = ix::quorum_address(1088, &m);
        let open = ix::open(&pk(1), &table, &m);
        let verify = ix::verify(&q, &table, &[(1, pk(2), [2; 666])]);
        let close = ix::close(&q, &pk(1));
        let dummy = solana_instruction::Instruction {
            program_id: pk(99),
            accounts: vec![],
            data: vec![],
        };
        let t = tx(
            sig(44),
            1104,
            &[open.clone(), dummy],
            &[(1, open), (1, verify), (1, close)],
            false,
        );
        let d = decode(&t, &schedule()).unwrap();
        assert!(d.has_inner);
        assert!(d.records.is_empty());
        assert_eq!(
            d.quorum_ops,
            vec![
                QuorumOp::Verify {
                    quorum: q,
                    ranks: vec![1],
                },
                QuorumOp::Close { quorum: q },
            ]
        );
    }
}
