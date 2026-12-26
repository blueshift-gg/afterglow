//! Runs register -> init_latest -> open -> verify in Mollusk and writes the
//! resulting accounts to `target/idl-fixtures/{falcon_key,quorum,latest}.bin`
//! for `idl/check.mjs --fixtures`.
#![allow(deprecated)] // solana_account::Account::new in fixtures

mod common;

use std::collections::HashMap;

use common::*;
use mollusk_svm::program::keyed_account_for_system_program;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

fn table_account(entries: &[(Pubkey, u64)]) -> Account {
    use epoch_stakes::*;
    let total: u64 = entries.iter().map(|e| e.1).sum();
    let mut d = vec![0u8; HEADER_LEN + entries.len() * ENTRY_LEN];
    d[..8].copy_from_slice(MAGIC);
    d[OFF_TOTAL..OFF_TOTAL + 8].copy_from_slice(&total.to_le_bytes());
    d[OFF_SUMMED..OFF_SUMMED + 8].copy_from_slice(&total.to_le_bytes());
    d[OFF_COUNT..OFF_COUNT + 4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    d[OFF_STATUS] = STATUS_FINAL;
    d[OFF_BUMP] = 255;
    d[OFF_PAYER..OFF_PAYER + 32].copy_from_slice(&[7u8; 32]);
    for (i, (vote, stake)) in entries.iter().enumerate() {
        let o = HEADER_LEN + i * ENTRY_LEN;
        d[o..o + 32].copy_from_slice(vote.as_ref());
        d[o + 32..o + 40].copy_from_slice(&stake.to_le_bytes());
    }
    Account {
        lamports: 1_000_000_000,
        data: d,
        owner: Pubkey::new_from_array(epoch_stakes::ID),
        executable: false,
        rent_epoch: 0,
    }
}

#[test]
fn write_idl_fixtures() {
    let m = mollusk();
    let voter = Keypair::new();
    let bls = bls_keypair(&voter);
    let vote = Pubkey::new_unique();
    let payer = Pubkey::new_unique();
    let table = Pubkey::new_unique();
    let falcon = falcon_pda(&vote).0;
    let latest = Pubkey::find_program_address(&[pq_quorum::LATEST_SEED], &PROGRAM).0;

    // 11 validators (bitmap of 2 bytes); ours is rank 0 with 70% of the stake.
    let mut entries = vec![(vote, 700u64)];
    entries.extend((0..10).map(|_| (Pubkey::new_unique(), 30u64)));
    let mut accounts: HashMap<Pubkey, Account> = HashMap::new();
    accounts.insert(payer, Account::new(100_000_000_000, 0, &SYSTEM));
    accounts.insert(vote, vote_account_v4(Some(bls_pubkey(&bls))));
    accounts.insert(table, table_account(&entries));

    let run = |accounts: &mut HashMap<Pubkey, Account>, ix: &Instruction| {
        let (sys_key, sys_acc) = keyed_account_for_system_program();
        let accs: Vec<(Pubkey, Account)> = ix
            .accounts
            .iter()
            .map(|a| {
                if a.pubkey == sys_key {
                    (sys_key, sys_acc.clone())
                } else {
                    (a.pubkey, accounts.get(&a.pubkey).cloned().unwrap_or_default())
                }
            })
            .collect();
        let r = m.process_instruction(ix, &accs);
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
        for (k, a) in &r.resulting_accounts {
            accounts.insert(*k, a.clone());
        }
    };

    let (pk, sk) = falcon_keypair();
    let (sig, hints) = register_auth(&bls, &pq_quorum::ID, &vote, &pk, 0);
    run(
        &mut accounts,
        &register_ix(&payer, &vote, &falcon, &pk, &sig, &hints),
    );

    run(
        &mut accounts,
        &Instruction::new_with_bytes(
            PROGRAM,
            &[pq_quorum::INIT_LATEST],
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(latest, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
        ),
    );

    let mut msg = [0u8; 126];
    msg[..21].copy_from_slice(b"afterglow-attestation");
    msg[21] = 1;
    msg[22..54].copy_from_slice(&[0x11; 32]);
    msg[54..62].copy_from_slice(&64u64.to_le_bytes());
    msg[62..94].copy_from_slice(&[0xab; 32]);
    msg[94..126].copy_from_slice(&[0xcd; 32]);
    let quorum = Pubkey::find_program_address(
        &[pq_quorum::QUORUM_SEED, &64u64.to_le_bytes(), &sha256(&msg)],
        &PROGRAM,
    )
    .0;

    let mut data = vec![pq_quorum::OPEN];
    data.extend_from_slice(&msg);
    run(
        &mut accounts,
        &Instruction::new_with_bytes(
            PROGRAM,
            &data,
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(quorum, false),
                AccountMeta::new_readonly(table, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
        ),
    );

    let mut data = vec![pq_quorum::VERIFY];
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&falcon_sign(&sk, &msg));
    run(
        &mut accounts,
        &Instruction::new_with_bytes(
            PROGRAM,
            &data,
            vec![
                AccountMeta::new(quorum, false),
                AccountMeta::new_readonly(table, false),
                AccountMeta::new(latest, false),
                AccountMeta::new_readonly(falcon, false),
            ],
        ),
    );

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/idl-fixtures");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, key) in [("falcon_key", falcon), ("quorum", quorum), ("latest", latest)] {
        let acc = &accounts[&key];
        assert_eq!(acc.owner, PROGRAM);
        std::fs::write(dir.join(format!("{name}.bin")), &acc.data).unwrap();
    }
    // Context the checker cross-checks against.
    let meta = format!(
        "{{\"vote\":\"{vote}\",\"table\":\"{table}\",\"quorum\":\"{quorum}\",\"messageHash\":\"{}\"}}\n",
        sha256(&msg).iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    std::fs::write(dir.join("meta.json"), meta).unwrap();
}
