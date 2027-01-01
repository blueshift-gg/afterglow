//! Runs register -> init_latest -> open -> verify in Mollusk and writes the
//! resulting accounts to `target/idl-fixtures/{falcon_key,quorum,latest}.bin`
//! and the finalizing verify's event (the `EMIT` inner instruction's data) to
//! `finalized_event.bin`, for `idl/check.mjs --fixtures`.
#![allow(deprecated)] // solana_account::Account::new in fixtures

mod common;

use std::collections::HashMap;

use common::*;
use mollusk_svm::program::{create_program_account_loader_v3, keyed_account_for_system_program};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

#[test]
fn write_idl_fixtures() {
    let mut m = mollusk();
    // This cluster's SlotHashes holds the opened message's (64, 0xab..).
    m.sysvars_mut().slot_hashes =
        solana_slot_hashes::SlotHashes::new(&[
            (64, solana_hash::Hash::new_from_array([0xab; 32])).into()
        ]);
    let voter = Keypair::new();
    let bls = bls_keypair(&voter);
    let vote = Pubkey::new_unique();
    let payer = Pubkey::new_unique();
    let table = CURRENT;
    let falcon = falcon_pda(&vote).0;
    let latest = Pubkey::find_program_address(&[afterglow::LATEST_SEED], &PROGRAM).0;

    // 11 validators (bitmap of 2 bytes); ours is rank 0 with 70% of the stake.
    let mut entries = vec![(vote, 700u64)];
    entries.extend((0..10).map(|_| (Pubkey::new_unique(), 30u64)));
    let mut accounts: HashMap<Pubkey, Account> = HashMap::new();
    accounts.insert(payer, Account::new(100_000_000_000, 0, &SYSTEM));
    accounts.insert(vote, vote_account_v4(Some(bls_pubkey(&bls))));
    accounts.insert(table, stakes_account(&entries, 0));

    let run = |accounts: &mut HashMap<Pubkey, Account>, ix: &Instruction| {
        let (sys_key, sys_acc) = keyed_account_for_system_program();
        let accs: Vec<(Pubkey, Account)> = ix
            .accounts
            .iter()
            .map(|a| {
                if a.pubkey == sys_key {
                    (sys_key, sys_acc.clone())
                } else if a.pubkey == PROGRAM {
                    (PROGRAM, create_program_account_loader_v3(&PROGRAM))
                } else {
                    (
                        a.pubkey,
                        accounts.get(&a.pubkey).cloned().unwrap_or_default(),
                    )
                }
            })
            .collect();
        let r = m.process_instruction(ix, &accs);
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
        for (k, a) in &r.resulting_accounts {
            accounts.insert(*k, a.clone());
        }
        r.inner_instructions
            .iter()
            .map(|i| i.instruction.data.clone())
            .collect::<Vec<_>>()
    };

    let (pk, sk) = falcon_keypair();
    let (sig, hints) = register_auth(&bls, &afterglow::ID, &vote, &pk, 0);
    run(
        &mut accounts,
        &register_ix(&payer, &vote, &falcon, &pk, &sig, &hints),
    );

    run(
        &mut accounts,
        &Instruction::new_with_bytes(
            PROGRAM,
            &[afterglow::INIT_LATEST],
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(latest, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
        ),
    );

    let mut msg = [0u8; afterglow::MESSAGE_LEN];
    msg[..21].copy_from_slice(b"afterglow-attestation");
    msg[21] = 2;
    msg[22..54].copy_from_slice(&[0x11; 32]);
    msg[54..62].copy_from_slice(&64u64.to_le_bytes());
    msg[62..94].copy_from_slice(&[0xab; 32]);
    let quorum = Pubkey::find_program_address(
        &[afterglow::QUORUM_SEED, &64u64.to_le_bytes(), &sha256(&msg)],
        &PROGRAM,
    )
    .0;

    let mut data = vec![afterglow::OPEN];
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
                AccountMeta::new_readonly(latest, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
        ),
    );

    let mut data = vec![afterglow::VERIFY];
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&falcon_sign(&sk, &msg));
    let events = run(
        &mut accounts,
        &Instruction::new_with_bytes(
            PROGRAM,
            &data,
            vec![
                AccountMeta::new(quorum, false),
                AccountMeta::new_readonly(table, false),
                AccountMeta::new(latest, false),
                AccountMeta::new_readonly(
                    Pubkey::new_from_array(afterglow::EVENT_AUTHORITY),
                    false,
                ),
                AccountMeta::new_readonly(PROGRAM, false),
                AccountMeta::new_readonly(falcon, false),
            ],
        ),
    );
    assert_eq!(events.len(), 1);

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/idl-fixtures");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, key) in [
        ("falcon_key", falcon),
        ("quorum", quorum),
        ("latest", latest),
    ] {
        let acc = &accounts[&key];
        assert_eq!(acc.owner, PROGRAM);
        std::fs::write(dir.join(format!("{name}.bin")), &acc.data).unwrap();
    }
    std::fs::write(dir.join("finalized_event.bin"), &events[0]).unwrap();
    // Context the checker cross-checks against.
    let meta = format!(
        "{{\"vote\":\"{vote}\",\"table\":\"{table}\",\"quorum\":\"{quorum}\",\"messageHash\":\"{}\"}}\n",
        sha256(&msg).iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    std::fs::write(dir.join("meta.json"), meta).unwrap();
}
