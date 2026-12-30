//! Builds RPC-shaped transactions (`getTransaction`, `"json"` encoding) for
//! tests, from real instructions.

use afterglow::{EMIT, EVENT_AUTHORITY, FINALIZED_EVENT_DISC, MESSAGE_LEN, SIGNED_EVENT_DISC};
use serde_json::{json, Value};
use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::decode::RpcTransaction;

pub const PROGRAM: Pubkey = Pubkey::new_from_array(afterglow::ID);

/// A distinct signature per `n`.
pub fn sig(n: u64) -> Signature {
    let mut b = [0u8; 64];
    b[..8].copy_from_slice(&n.to_le_bytes());
    b[63] = 1;
    Signature::from(b)
}

pub fn pk(n: u8) -> Pubkey {
    Pubkey::new_from_array([n; 32])
}

/// A transaction at `slot` with top-level `ixs` and `inner` instructions
/// `(top-level index, instruction)`; failed when `err`.
pub fn tx(
    signature: Signature,
    slot: u64,
    ixs: &[Instruction],
    inner: &[(u8, Instruction)],
    err: bool,
) -> RpcTransaction {
    let payer = Pubkey::new_from_array([0xfe; 32]);
    let mut keys: Vec<Pubkey> = vec![payer];
    let index = |k: &Pubkey, keys: &mut Vec<Pubkey>| -> u8 {
        match keys.iter().position(|x| x == k) {
            Some(i) => i as u8,
            None => {
                keys.push(*k);
                (keys.len() - 1) as u8
            }
        }
    };
    let compile = |ix: &Instruction, keys: &mut Vec<Pubkey>, height: Option<u32>| -> Value {
        let accounts: Vec<u8> = ix.accounts.iter().map(|a| index(&a.pubkey, keys)).collect();
        json!({
            "programIdIndex": index(&ix.program_id, keys),
            "accounts": accounts,
            "data": bs58::encode(&ix.data).into_string(),
            "stackHeight": height,
        })
    };
    let top: Vec<Value> = ixs.iter().map(|ix| compile(ix, &mut keys, None)).collect();
    let mut groups: Vec<(u8, Vec<Value>)> = Vec::new();
    for (i, ix) in inner {
        let c = compile(ix, &mut keys, Some(2));
        match groups.iter_mut().find(|(g, _)| g == i) {
            Some((_, v)) => v.push(c),
            None => groups.push((*i, vec![c])),
        }
    }
    let inner: Vec<Value> = groups
        .into_iter()
        .map(|(index, instructions)| json!({"index": index, "instructions": instructions}))
        .collect();
    let error = json!({"InstructionError": [0, {"Custom": 1}]});
    let v = json!({
        "slot": slot,
        "blockTime": null,
        "transaction": {
            "signatures": [signature.to_string()],
            "message": {
                "header": {"numRequiredSignatures": 1, "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 0},
                "accountKeys": keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
                "recentBlockhash": "11111111111111111111111111111111",
                "instructions": top,
            }
        },
        "meta": {
            "err": if err { error.clone() } else { Value::Null },
            "status": if err { json!({"Err": error}) } else { json!({"Ok": null}) },
            "fee": 5000,
            "preBalances": [],
            "postBalances": [],
            "innerInstructions": inner,
            "logMessages": [],
            "loadedAddresses": {"writable": [], "readonly": []},
        },
        "version": 0,
    });
    serde_json::from_value(v).expect("valid transaction JSON")
}

/// An Afterglow v2 message for `slot` whose bank hash is `[bank; 32]`.
pub fn message(slot: u64, bank: u8) -> [u8; MESSAGE_LEN] {
    let mut m = [0u8; MESSAGE_LEN];
    m[..afterglow::MESSAGE_HEADER.len()].copy_from_slice(&afterglow::MESSAGE_HEADER);
    m[afterglow::MESSAGE_SLOT..afterglow::MESSAGE_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    m[afterglow::MESSAGE_BANK_HASH..].fill(bank);
    m
}

/// The bitmap over `len` ranks with `ranks` set.
pub fn bitmap(len: usize, ranks: &[u16]) -> Vec<u8> {
    let mut b = vec![0u8; len.div_ceil(8)];
    for r in ranks {
        b[*r as usize / 8] |= 1 << (r % 8);
    }
    b
}

/// The program's `EMIT` self-CPI carrying a `FinalizedEvent`, from `program`.
#[allow(clippy::too_many_arguments)]
pub fn finalized_emit(
    program: Pubkey,
    quorum: &Pubkey,
    slot: u64,
    epoch: u64,
    signed: u64,
    total: u64,
    message: &[u8; MESSAGE_LEN],
    bitmap_len: u32,
    ranks: &[u16],
) -> Instruction {
    let mut d = vec![EMIT];
    d.extend_from_slice(&FINALIZED_EVENT_DISC);
    d.extend_from_slice(quorum.as_ref());
    d.extend_from_slice(&slot.to_le_bytes());
    d.extend_from_slice(&epoch.to_le_bytes());
    d.extend_from_slice(&signed.to_le_bytes());
    d.extend_from_slice(&total.to_le_bytes());
    d.extend_from_slice(message);
    d.extend_from_slice(&bitmap_len.to_le_bytes());
    d.extend_from_slice(&bitmap(bitmap_len as usize, ranks));
    emit_ix(program, d)
}

/// The program's `EMIT` self-CPI carrying a `SignedEvent`.
pub fn signed_emit(
    program: Pubkey,
    quorum: &Pubkey,
    signed: u64,
    signers: u32,
    ranks: &[u16],
) -> Instruction {
    let mut d = vec![EMIT];
    d.extend_from_slice(&SIGNED_EVENT_DISC);
    d.extend_from_slice(quorum.as_ref());
    d.extend_from_slice(&signed.to_le_bytes());
    d.extend_from_slice(&signers.to_le_bytes());
    d.extend_from_slice(&(ranks.len() as u16).to_le_bytes());
    for r in ranks {
        d.extend_from_slice(&r.to_le_bytes());
    }
    emit_ix(program, d)
}

fn emit_ix(program: Pubkey, data: Vec<u8>) -> Instruction {
    Instruction::new_with_bytes(
        program,
        &data,
        vec![solana_instruction::AccountMeta::new_readonly(
            Pubkey::new_from_array(EVENT_AUTHORITY),
            true,
        )],
    )
}

/// A top-level `verify` instruction (its contents do not matter to the
/// decoder, only that the events are inner instructions under it).
pub fn verify_ix(quorum: &Pubkey) -> Instruction {
    afterglow_client::ix::verify(
        quorum,
        &Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT),
        &[],
    )
}
