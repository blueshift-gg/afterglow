//! Live end-to-end runs against a real cluster, all program calls in TXv1.
//!
//! ```text
//! # Local quorum. Start the validator first (see README, "Live runs"):
//! cargo run --release -p afterglow-client --example e2e -- local \
//!     --rpc http://127.0.0.1:18899 --ledger <test-ledger> --dir <scratch>
//!
//! # Vote accounts and stake only, for scripts/e2e-local.sh (sidecars,
//! # coordinator and crank do the rest):
//! cargo run --release -p afterglow-client --example e2e -- local-setup \
//!     --rpc http://127.0.0.1:18899 --ledger <test-ledger> --dir <scratch>
//!
//! # One staked vote account for a validator you run yourself (the
//! # Firedancer run, scripts/fd/cluster.sh): node identity and authorized
//! # voter are `--identity`, so the BLS key is derived from it:
//! cargo run --release -p afterglow-client --example e2e -- local-validator \
//!     --rpc http://127.0.0.1:18899 --dir <scratch> --identity <keypair> \
//!     --vote-keypair <keypair> --stake-sol <SOL>
//!
//! # Every transaction an address sent, with instruction, size and CU:
//! cargo run --release -p afterglow-client --example e2e -- report \
//!     --rpc <url> --payer-pubkey <address> --dir <scratch>
//!
//! # Devnet registration (program already deployed):
//! cargo run --release -p afterglow-client --example e2e -- devnet \
//!     --rpc https://api.devnet.solana.com --dir <scratch> [--payer ~/.config/solana/id.json] \
//!     [--create-only]   # vote account only, to register through the coordinator
//! ```
//!
//! `local` creates 4 vote accounts with BLS keys (vote program
//! `InitializeAccountV2`, proof of possession, each with its own node
//! identity and 100 SOL for Alpenglow's admission ticket), delegates stake to them,
//! registers them and the test validator's own vote account, cranks the
//! epoch-stakes program (deployed on the validator at its live address) with
//! `epoch-stakes-crank`, opens a quorum on an Afterglow message against
//! `current` and cranks it to final.
//!
//! `devnet` creates one vote account with a BLS key (falling back to
//! `InitializeAccount` + `Authorize(VoterWithBLS)` while SIMD-0464 is
//! inactive), registers its Falcon key
//! and checks the `FalconKey` account. Keypairs live in `--dir` and are
//! reused on a re-run.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use afterglow::stakes::{StakeSet, STAKES_CURRENT, STAKES_PREVIOUS};
use afterglow::{
    FalconKey, Latest, Quorum, FALCON_SIG_LEN, MESSAGE_BANK_HASH, MESSAGE_GENESIS, MESSAGE_HEADER,
    MESSAGE_LEN, MESSAGE_SLOT, PREPARED_LEN, THRESHOLD_BPS,
};
use afterglow_client::{
    ix,
    quorum::{plan_batches, signature_valid},
    registration, tx,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _};
use serde_json::{json, Value};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::v1::{Message, TransactionConfig};
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_stake_interface::{
    instruction as stake_ix,
    state::{Authorized, Lockup, StakeStateV2},
};
use solana_vote_interface::{
    instruction::{self as vote_ix, CreateVoteAccountConfig},
    state::{VoteAuthorize, VoteInit, VoteInitV2, VoteStateV4, VoterWithBLSArgs},
};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
/// Loaded-accounts-data limit for the setup transactions (builtins only).
const SETUP_LOADED_DATA: u32 = 256 * 1024;
const SETUP_CU: u32 = 200_000;
/// Stake delegated to each new local vote account.
const STAKE_SOL: u64 = 75_000;
/// Lamports kept in each new local vote account, for Alpenglow's validator
/// admission ticket.
const VOTE_FUNDING_SOL: u64 = 100;

// ---------------------------------------------------------------- RPC

struct Rpc {
    url: String,
    agent: ureq::Agent,
}

impl Rpc {
    fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(60))
                .build(),
        }
    }

    fn call(&self, method: &str, params: Value) -> Res<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut wait = Duration::from_millis(500);
        loop {
            match self.agent.post(&self.url).send_json(body.clone()) {
                Ok(r) => {
                    let v: Value = r.into_json()?;
                    if let Some(e) = v.get("error") {
                        return Err(format!("{method}: {e}").into());
                    }
                    return Ok(v["result"].clone());
                }
                // Public RPCs rate-limit: back off and retry.
                Err(ureq::Error::Status(429, _)) | Err(ureq::Error::Transport(_))
                    if wait <= Duration::from_secs(32) =>
                {
                    std::thread::sleep(wait);
                    wait *= 2;
                }
                Err(e) => return Err(format!("{method}: {e}").into()),
            }
        }
    }

    fn blockhash(&self) -> Res<Hash> {
        let r = self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        Ok(Hash::new_from_array(b58_32(
            r["value"]["blockhash"].as_str().ok_or("no blockhash")?,
        )?))
    }

    /// `(owner, data)`, or `None` if the account does not exist.
    fn account(&self, key: &Pubkey) -> Res<Option<(Pubkey, Vec<u8>)>> {
        let r = self.call(
            "getAccountInfo",
            json!([key.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        let v = &r["value"];
        if v.is_null() {
            return Ok(None);
        }
        let owner: Pubkey = v["owner"].as_str().unwrap_or_default().parse()?;
        let data = B64.decode(v["data"][0].as_str().unwrap_or_default())?;
        Ok(Some((owner, data)))
    }

    fn rent(&self, len: usize) -> Res<u64> {
        self.call("getMinimumBalanceForRentExemption", json!([len]))?
            .as_u64()
            .ok_or_else(|| "rent".into())
    }

    fn balance(&self, key: &Pubkey) -> Res<u64> {
        self.call(
            "getBalance",
            json!([key.to_string(), {"commitment": "confirmed"}]),
        )?["value"]
            .as_u64()
            .ok_or_else(|| "balance".into())
    }

    fn epoch_info(&self) -> Res<Value> {
        self.call("getEpochInfo", json!([{"commitment": "confirmed"}]))
    }

    fn wait_sig(&self, sig: &str) -> Res<()> {
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            let st = &self.call("getSignatureStatuses", json!([[sig]]))?["value"][0];
            if !st.is_null() {
                if !st["err"].is_null() {
                    return Err(format!("transaction {sig} failed: {}", st["err"]).into());
                }
                if matches!(
                    st["confirmationStatus"].as_str(),
                    Some("confirmed" | "finalized")
                ) {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Err(format!("transaction {sig} not confirmed in 90 s").into())
    }

    fn airdrop(&self, to: &Pubkey, lamports: u64) -> Res<()> {
        let sig = self.call(
            "requestAirdrop",
            json!([to.to_string(), lamports, {"commitment": "confirmed"}]),
        )?;
        self.wait_sig(sig.as_str().ok_or("airdrop: no signature")?)
    }

    /// Simulates (for logs and CU), sends, waits for confirmation and reads
    /// back the consumed CU.
    fn send(&self, label: &str, raw: &[u8], log: &mut Vec<TxRecord>) -> Res<String> {
        let b64 = B64.encode(raw);
        let sim = self.call(
            "simulateTransaction",
            json!([b64, {"encoding": "base64", "commitment": "confirmed", "sigVerify": true}]),
        )?;
        let sim_cu = sim["value"]["unitsConsumed"].as_u64();
        if !sim["value"]["err"].is_null() {
            let logs = sim["value"]["logs"].clone();
            return Err(format!(
                "{label}: simulation failed: {}\nlogs: {}",
                sim["value"]["err"],
                serde_json::to_string_pretty(&logs)?
            )
            .into());
        }
        let sig = self
            .call(
                "sendTransaction",
                json!([b64, {"encoding": "base64", "preflightCommitment": "confirmed"}]),
            )?
            .as_str()
            .ok_or("sendTransaction: no signature")?
            .to_string();
        self.wait_sig(&sig)?;
        let mut cu = None;
        for _ in 0..10 {
            let t = self.call(
                "getTransaction",
                json!([sig, {"encoding": "base64", "commitment": "confirmed",
                             "maxSupportedTransactionVersion": 1}]),
            );
            match t {
                Ok(t) if !t.is_null() => {
                    cu = t["meta"]["computeUnitsConsumed"].as_u64();
                    break;
                }
                Ok(_) => std::thread::sleep(Duration::from_millis(500)),
                Err(e) => {
                    eprintln!("  getTransaction: {e} (using simulated CU)");
                    break;
                }
            }
        }
        let (cu, source) = match cu {
            Some(c) => (c, "tx"),
            None => (sim_cu.unwrap_or(0), "sim"),
        };
        println!(
            "  {label}: {sig}  {} B  {cu} CU{}",
            raw.len(),
            if source == "sim" { " (simulated)" } else { "" }
        );
        log.push(TxRecord {
            label: label.to_string(),
            sig: sig.clone(),
            size: raw.len(),
            cu,
        });
        Ok(sig)
    }
}

struct TxRecord {
    label: String,
    sig: String,
    size: usize,
    cu: u64,
}

fn b58_32(s: &str) -> Res<[u8; 32]> {
    bs58::decode(s)
        .into_vec()?
        .try_into()
        .map_err(|_| "expected 32 bytes".into())
}

// ---------------------------------------------------------------- keys and txs

fn read_keypair(path: &Path) -> Res<Keypair> {
    let bytes: Vec<u8> = serde_json::from_slice(&std::fs::read(path)?)?;
    let secret: [u8; 32] = bytes
        .get(..32)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| format!("{}: not a keypair file", path.display()))?;
    Ok(Keypair::new_from_array(secret))
}

/// Loads `dir/name.json`, creating it on first use.
fn keypair_in(dir: &Path, name: &str) -> Res<Keypair> {
    let path = dir.join(format!("{name}.json"));
    if path.exists() {
        return read_keypair(&path);
    }
    let kp = Keypair::new();
    std::fs::write(&path, serde_json::to_string(&kp.to_bytes().to_vec())?)?;
    Ok(kp)
}

/// A Falcon-512 keypair persisted as `dir/name.falcon.{pk,sk}`.
fn falcon_in(dir: &Path, name: &str) -> Res<(Vec<u8>, falcon512::SecretKey)> {
    let pk_path = dir.join(format!("{name}.falcon.pk"));
    let sk_path = dir.join(format!("{name}.falcon.sk"));
    if pk_path.exists() && sk_path.exists() {
        let pk = std::fs::read(&pk_path)?;
        let sk = falcon512::SecretKey::from_bytes(&std::fs::read(&sk_path)?)?;
        return Ok((pk, sk));
    }
    let (pk, sk) = falcon512::keypair();
    std::fs::write(&pk_path, pk.as_bytes())?;
    std::fs::write(&sk_path, sk.as_bytes())?;
    Ok((pk.as_bytes().to_vec(), sk))
}

/// A v1 transaction signed by several keypairs (the first pays). The wire
/// format is the serialized message followed by one signature per signer,
/// in account-key order.
fn build_v1_multi(
    signers: &[&Keypair],
    ixs: &[Instruction],
    blockhash: Hash,
    cu: u32,
    loaded: u32,
) -> Res<Vec<u8>> {
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(cu)
        .with_loaded_accounts_data_size_limit(loaded);
    let msg = Message::try_compile_with_config(&signers[0].pubkey(), ixs, blockhash, config)
        .map_err(|e| format!("compile: {e:?}"))?;
    let mut bytes = msg.serialize();
    let body = bytes.clone();
    let n = msg.header.num_required_signatures as usize;
    for key in &msg.account_keys[..n] {
        let kp = signers
            .iter()
            .find(|k| k.pubkey() == *key)
            .ok_or_else(|| format!("missing signer {key}"))?;
        bytes.extend_from_slice(kp.sign_message(&body).as_ref());
    }
    Ok(bytes)
}

/// Creates a vote account whose BLS key is the voter's Alpenglow key
/// (`derive_from_signer(voter, b"alpenglow")`), with a proof of possession
/// over `"ALPENGLOW" ‖ vote`. With `init_v2`, a single vote program
/// `InitializeAccountV2` (SIMD-0464) sets it; otherwise (SIMD-0464 inactive,
/// as on devnet today) `InitializeAccount` followed by
/// `Authorize(voter, VoterWithBLS)` (SIMD-0387), which stores the BLS key
/// immediately. Signers: payer, vote, node, and the voter on the fallback.
/// Commission collectors are the vote account itself.
fn create_vote_ixs(
    rpc: &Rpc,
    payer: &Pubkey,
    vote: &Pubkey,
    node: &Pubkey,
    voter: &Keypair,
    init_v2: bool,
) -> Res<Vec<Instruction>> {
    let bls = registration::bls_keypair(voter);
    let pop_msg = [b"ALPENGLOW".as_slice(), vote.as_ref()].concat();
    let bls_pubkey = bls.public.to_bytes_compressed();
    let pop = bls
        .proof_of_possession(Some(&pop_msg))
        .to_bytes_compressed();
    let lamports = rpc.rent(VoteStateV4::size_of())?;
    if init_v2 {
        let init = VoteInitV2 {
            node_pubkey: *node,
            authorized_voter: voter.pubkey(),
            authorized_voter_bls_pubkey: bls_pubkey,
            authorized_voter_bls_proof_of_possession: pop,
            authorized_withdrawer: voter.pubkey(),
            inflation_rewards_commission_bps: 0,
            block_revenue_commission_bps: 0,
        };
        return Ok(vote_ix::create_account_with_config_v2(
            payer,
            vote,
            &init,
            vote,
            vote,
            lamports,
            CreateVoteAccountConfig::default(),
        ));
    }
    let init = VoteInit {
        node_pubkey: *node,
        authorized_voter: voter.pubkey(),
        authorized_withdrawer: voter.pubkey(),
        commission: 0,
    };
    let mut ixs = vote_ix::create_account_with_config(
        payer,
        vote,
        &init,
        lamports,
        CreateVoteAccountConfig::default(),
    );
    ixs.push(vote_ix::authorize(
        vote,
        &voter.pubkey(),
        &voter.pubkey(),
        VoteAuthorize::VoterWithBLS(VoterWithBLSArgs {
            bls_pubkey,
            bls_proof_of_possession: pop,
        }),
    ));
    Ok(ixs)
}

/// System program `Transfer`.
fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: Pubkey::default(),
        accounts: vec![
            solana_instruction::AccountMeta::new(*from, true),
            solana_instruction::AccountMeta::new(*to, false),
        ],
        data,
    }
}

/// Whether a feature account is activated.
fn feature_active(rpc: &Rpc, feature: &str) -> Res<bool> {
    // Feature account data: Option<u64> activation slot.
    Ok(rpc
        .account(&feature.parse()?)?
        .is_some_and(|(owner, data)| {
            owner.to_string() == "Feature111111111111111111111111111111111111"
                && data.first() == Some(&1)
        }))
}

const INIT_V2_FEATURE: &str = "VoteAccount1nitia1izeV211111111111111111111";

fn register(
    rpc: &Rpc,
    payer: &Keypair,
    voter: &Keypair,
    vote: &Pubkey,
    falcon_pk: &[u8],
    label: &str,
    log: &mut Vec<TxRecord>,
) -> Res<()> {
    let signed = registration::sign_register(voter, *vote, falcon_pk);
    let raw = tx::build_v1(
        payer,
        &[ix::register(&payer.pubkey(), &signed)],
        rpc.blockhash()?,
        tx::REGISTER_CU,
        tx::DEFAULT_LOADED_DATA_LIMIT,
        0,
    )?;
    rpc.send(label, &raw, log)?;
    Ok(())
}

/// Reads the `FalconKey` for `vote` back and checks every field a fresh
/// registration sets.
fn check_falcon_key(rpc: &Rpc, vote: &Pubkey, falcon_pk: &[u8]) -> Res<()> {
    let addr = ix::falcon_key_address(vote);
    let (owner, data) = rpc.account(&addr)?.ok_or("FalconKey missing")?;
    let k = FalconKey::parse(&owner.to_bytes(), &data).map_err(|e| format!("{e:?}"))?;
    let prepared = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(falcon_pk)
        .and_then(|p| p.try_prepare_pubkey())
        .map_err(|_| "prepare")?;
    let ok = k.vote() == &vote.to_bytes()
        && k.counter() == 1
        && k.registered_slot() > 0
        && k.pending_key_hash().is_none()
        && k.pending_epoch() == 0
        && k.bls_recovery()
        && k.prepared_key()[..] == prepared.as_bytes()[..];
    println!(
        "  FalconKey {addr}: vote ok, counter {}, registered_slot {}, bls_recovery {}, \
         prepared key matches: {ok}",
        k.counter(),
        k.registered_slot(),
        k.bls_recovery()
    );
    if !ok {
        return Err(format!("FalconKey {addr} does not match the registration").into());
    }
    Ok(())
}

// ---------------------------------------------------------------- local

struct Validator {
    name: String,
    voter: Keypair,
    vote: Pubkey,
    falcon_pk: Vec<u8>,
    falcon_sk: falcon512::SecretKey,
}

/// Checks the features the local run needs, funds the payer and creates the
/// four staked BLS vote accounts (`val0..val3`, reused on a re-run). Returns
/// the payer and the validators, the test validator's own vote account last.
fn local_validators(
    rpc: &Rpc,
    ledger: &Path,
    dir: &Path,
    log: &mut Vec<TxRecord>,
) -> Res<(Keypair, Vec<Validator>)> {
    for (feature, name) in [
        (
            "txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL",
            "TXv1 (SIMD-0385)",
        ),
        (
            "AnAP9zPV4KL7czAPQbFhpDKV2tx7g4UGNbK9wvXwjaRo",
            "BLS in vote account (SIMD-0387)",
        ),
        (
            "Gx4XFcrVMt4HUvPzTpTSVkdDVgcDSjKhDN1RqRS6KDuZ",
            "Vote State v4 (SIMD-0185)",
        ),
        (
            "b1sgUiJ3qu7hYm3tNDyyqZNQd6gLGJmJppnLNa93PCQ",
            "BLS12-381 syscalls (SIMD-0388)",
        ),
    ] {
        let active = feature_active(rpc, feature)?;
        println!(
            "feature {name}: {}",
            if active { "active" } else { "INACTIVE" }
        );
        if !active {
            return Err(format!("feature {name} is not active").into());
        }
    }

    // The local run uses InitializeAccountV2, which needs SIMD-0464.
    if !feature_active(rpc, INIT_V2_FEATURE)? {
        return Err("feature Vote Account Initialize V2 (SIMD-0464) is not active".into());
    }
    println!("feature Vote Account Initialize V2 (SIMD-0464): active");

    let payer = keypair_in(dir, "local-payer")?;
    let bootstrap_voter = read_keypair(&ledger.join("vote-account-keypair.json"))?;
    println!("payer {}", payer.pubkey());
    if rpc.balance(&payer.pubkey())? < 300_000 * LAMPORTS_PER_SOL {
        for _ in 0..4 {
            rpc.airdrop(&payer.pubkey(), 100_000 * LAMPORTS_PER_SOL)?;
        }
    }

    // The test validator's own vote account: its authorized voter is the
    // vote keypair and its BLS key is derived from it, as Alpenglow does.
    let bootstrap_vote = bootstrap_voter.pubkey();
    let (_, data) = rpc
        .account(&bootstrap_vote)?
        .ok_or("bootstrap vote account")?;
    if afterglow::vote_bls_key(&data).flatten()
        != Some(
            registration::bls_keypair(&bootstrap_voter)
                .public
                .to_bytes_compressed(),
        )
    {
        return Err("bootstrap vote account BLS key is not derived from its voter".into());
    }

    // Four new vote accounts with BLS keys, each with its own node identity:
    // Alpenglow drops vote accounts that share a node identity (or a BLS key)
    // from an epoch's ranked BLS set, and agave 4.4.1 panics if that leaves
    // it empty ("total stakes should not be 0"). They never vote or lead.
    let mut vals = Vec::new();
    for i in 0..4 {
        let name = format!("val{i}");
        let voter = keypair_in(dir, &format!("local-{name}-voter"))?;
        let vote_kp = keypair_in(dir, &format!("local-{name}-vote"))?;
        let stake_kp = keypair_in(dir, &format!("local-{name}-stake"))?;
        let node = keypair_in(dir, &format!("local-{name}-node"))?;
        let vote = vote_kp.pubkey();
        if rpc.account(&vote)?.is_none() {
            let ixs = create_vote_ixs(rpc, &payer.pubkey(), &vote, &node.pubkey(), &voter, true)?;
            let raw = build_v1_multi(
                &[&payer, &vote_kp, &node],
                &ixs,
                rpc.blockhash()?,
                SETUP_CU,
                SETUP_LOADED_DATA,
            )?;
            rpc.send(&format!("create vote {name} {vote}"), &raw, log)?;
        }
        // Under Alpenglow a vote account that cannot pay the validator
        // admission ticket (SIMD-0357) is left out of the epoch's stake set.
        let balance = rpc.balance(&vote)?;
        if balance < VOTE_FUNDING_SOL * LAMPORTS_PER_SOL {
            let ix = system_transfer(
                &payer.pubkey(),
                &vote,
                VOTE_FUNDING_SOL * LAMPORTS_PER_SOL - balance,
            );
            let raw = build_v1_multi(
                &[&payer],
                &[ix],
                rpc.blockhash()?,
                SETUP_CU,
                SETUP_LOADED_DATA,
            )?;
            rpc.send(
                &format!("fund vote {name} to {VOTE_FUNDING_SOL} SOL"),
                &raw,
                log,
            )?;
        }
        if rpc.account(&stake_kp.pubkey())?.is_none() {
            let ixs = stake_ix::create_account_and_delegate_stake(
                &payer.pubkey(),
                &stake_kp.pubkey(),
                &vote,
                &Authorized::auto(&payer.pubkey()),
                &Lockup::default(),
                STAKE_SOL * LAMPORTS_PER_SOL,
            );
            let raw = build_v1_multi(
                &[&payer, &stake_kp],
                &ixs,
                rpc.blockhash()?,
                SETUP_CU,
                SETUP_LOADED_DATA,
            )?;
            rpc.send(&format!("stake {name} {STAKE_SOL} SOL"), &raw, log)?;
        }
        let (falcon_pk, falcon_sk) = falcon_in(dir, &format!("local-{name}"))?;
        vals.push(Validator {
            name,
            voter,
            vote,
            falcon_pk,
            falcon_sk,
        });
    }
    let (falcon_pk, falcon_sk) = falcon_in(dir, "local-bootstrap")?;
    vals.push(Validator {
        name: "bootstrap".into(),
        voter: bootstrap_voter,
        vote: bootstrap_vote,
        falcon_pk,
        falcon_sk,
    });
    Ok((payer, vals))
}

/// Waits until the four new vote accounts' stake is fully active, then one
/// more epoch so the epoch's stakes include it.
fn wait_stake_active(rpc: &Rpc, vals: &[Validator]) -> Res<()> {
    let ours: Vec<String> = vals[..4].iter().map(|v| v.vote.to_string()).collect();
    // Delegated stake is the stake account balance minus its rent reserve.
    let target = 4 * (STAKE_SOL * LAMPORTS_PER_SOL - rpc.rent(StakeStateV2::size_of())?);
    let active_epoch = loop {
        let va = rpc.call("getVoteAccounts", json!([{"commitment": "confirmed"}]))?;
        let mut active = 0u64;
        for group in ["current", "delinquent"] {
            for a in va[group].as_array().into_iter().flatten() {
                if ours.iter().any(|o| a["votePubkey"].as_str() == Some(o)) {
                    active += a["activatedStake"].as_u64().unwrap_or(0);
                }
            }
        }
        let epoch = rpc.epoch_info()?["epoch"].as_u64().ok_or("epoch")?;
        println!(
            "epoch {epoch}: new stake active {} / {} SOL",
            active / LAMPORTS_PER_SOL,
            target / LAMPORTS_PER_SOL
        );
        if active >= target {
            break epoch;
        }
        std::thread::sleep(Duration::from_secs(5));
    };
    while rpc.epoch_info()?["epoch"].as_u64().ok_or("epoch")? <= active_epoch {
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

/// `local-setup`: the vote accounts and stake only. Registration, the quorum
/// and the epoch-stakes crank are left to sidecars, the coordinator and the
/// crank (scripts/e2e-local.sh). Writes `dir/local-votes.txt`: one
/// `name vote voter-keypair-file` line per validator.
fn local_setup(rpc: &Rpc, ledger: &Path, dir: &Path) -> Res<()> {
    let mut log = Vec::new();
    let alpenglow = feature_active(rpc, ALPENGLOW_FEATURE)?;
    println!(
        "feature Alpenglow (SIMD-0326): {}",
        if alpenglow {
            "active"
        } else {
            "INACTIVE (TowerBFT)"
        }
    );
    let (_payer, vals) = local_validators(rpc, ledger, dir, &mut log)?;
    let mut lines = String::new();
    for v in &vals {
        let voter_file = if v.name == "bootstrap" {
            ledger.join("vote-account-keypair.json")
        } else {
            dir.join(format!("local-{}-voter.json", v.name))
        };
        lines += &format!("{} {} {}\n", v.name, v.vote, voter_file.display());
    }
    std::fs::write(dir.join("local-votes.txt"), lines)?;
    wait_stake_active(rpc, &vals)?;
    summary(&log);
    Ok(())
}

const ALPENGLOW_FEATURE: &str = "A1pengvuM6JEcyNuTnMqepBKhwHE3N6PmUrdATGawhJS";

/// `local-validator`: a BLS vote account (`InitializeAccountV2`) for a node
/// run outside this tool, with `identity` as both node and authorized voter
/// (so its Alpenglow BLS key derives from the identity, as Firedancer's
/// does), funded for the admission ticket, with `stake_sol` delegated.
/// Reuses accounts that already exist. Does not wait for activation.
fn local_validator(
    rpc: &Rpc,
    dir: &Path,
    identity: &Path,
    vote_keypair: &Path,
    stake_sol: u64,
) -> Res<()> {
    let mut log = Vec::new();
    if !feature_active(rpc, INIT_V2_FEATURE)? {
        return Err("feature Vote Account Initialize V2 (SIMD-0464) is not active".into());
    }
    let payer = keypair_in(dir, "local-payer")?;
    let node = read_keypair(identity)?;
    let vote_kp = read_keypair(vote_keypair)?;
    let stake_kp = keypair_in(dir, &format!("local-{}-stake", vote_kp.pubkey()))?;
    let vote = vote_kp.pubkey();
    let need = (stake_sol + VOTE_FUNDING_SOL + 10) * LAMPORTS_PER_SOL;
    while rpc.balance(&payer.pubkey())? < need {
        rpc.airdrop(&payer.pubkey(), 100_000 * LAMPORTS_PER_SOL)?;
    }
    // The node pays its own vote transactions.
    if rpc.balance(&node.pubkey())? < LAMPORTS_PER_SOL {
        let ix = system_transfer(&payer.pubkey(), &node.pubkey(), 10 * LAMPORTS_PER_SOL);
        let raw = build_v1_multi(
            &[&payer],
            &[ix],
            rpc.blockhash()?,
            SETUP_CU,
            SETUP_LOADED_DATA,
        )?;
        rpc.send(&format!("fund identity {}", node.pubkey()), &raw, &mut log)?;
    }
    if rpc.account(&vote)?.is_none() {
        let ixs = create_vote_ixs(rpc, &payer.pubkey(), &vote, &node.pubkey(), &node, true)?;
        let raw = build_v1_multi(
            &[&payer, &vote_kp, &node],
            &ixs,
            rpc.blockhash()?,
            SETUP_CU,
            SETUP_LOADED_DATA,
        )?;
        rpc.send(&format!("create vote {vote}"), &raw, &mut log)?;
    }
    let balance = rpc.balance(&vote)?;
    if balance < VOTE_FUNDING_SOL * LAMPORTS_PER_SOL {
        let ix = system_transfer(
            &payer.pubkey(),
            &vote,
            VOTE_FUNDING_SOL * LAMPORTS_PER_SOL - balance,
        );
        let raw = build_v1_multi(
            &[&payer],
            &[ix],
            rpc.blockhash()?,
            SETUP_CU,
            SETUP_LOADED_DATA,
        )?;
        rpc.send(
            &format!("fund vote to {VOTE_FUNDING_SOL} SOL"),
            &raw,
            &mut log,
        )?;
    }
    if rpc.account(&stake_kp.pubkey())?.is_none() {
        let ixs = stake_ix::create_account_and_delegate_stake(
            &payer.pubkey(),
            &stake_kp.pubkey(),
            &vote,
            &Authorized::auto(&payer.pubkey()),
            &Lockup::default(),
            stake_sol * LAMPORTS_PER_SOL,
        );
        let raw = build_v1_multi(
            &[&payer, &stake_kp],
            &ixs,
            rpc.blockhash()?,
            SETUP_CU,
            SETUP_LOADED_DATA,
        )?;
        rpc.send(&format!("stake {stake_sol} SOL"), &raw, &mut log)?;
    }
    let (_, data) = rpc.account(&vote)?.ok_or("vote account")?;
    let bls = registration::bls_keypair(&node)
        .public
        .to_bytes_compressed();
    if afterglow::vote_bls_key(&data).flatten() != Some(bls) {
        return Err("vote account BLS key is not derived from the identity".into());
    }
    println!(
        "vote {vote} node {} stake {}",
        node.pubkey(),
        stake_kp.pubkey()
    );
    summary(&log);
    Ok(())
}

/// `report`: every transaction `payer` sent (newest last), with the Afterglow
/// instruction it carried, its wire size and consumed CU.
fn report(rpc: &Rpc, payer: &Pubkey) -> Res<()> {
    let mut sigs = Vec::new();
    let mut before: Option<String> = None;
    loop {
        let mut cfg = json!({"limit": 1000, "commitment": "confirmed"});
        if let Some(b) = &before {
            cfg["before"] = json!(b);
        }
        let page = rpc.call("getSignaturesForAddress", json!([payer.to_string(), cfg]))?;
        let page = page.as_array().cloned().unwrap_or_default();
        if page.is_empty() {
            break;
        }
        before = page
            .last()
            .and_then(|x| x["signature"].as_str())
            .map(String::from);
        sigs.extend(page);
    }
    sigs.reverse();
    println!("| Slot | Instruction | Size (B) | CU | Err | Signature |\n|---|---|---|---|---|---|");
    for s in &sigs {
        let sig = s["signature"].as_str().unwrap_or_default();
        let t = rpc.call(
            "getTransaction",
            json!([sig, {"encoding": "json", "commitment": "confirmed",
                         "maxSupportedTransactionVersion": 1}]),
        )?;
        let raw = rpc.call(
            "getTransaction",
            json!([sig, {"encoding": "base64", "commitment": "confirmed",
                         "maxSupportedTransactionVersion": 1}]),
        )?;
        let size = B64
            .decode(raw["transaction"][0].as_str().unwrap_or_default())
            .map(|b| b.len())
            .unwrap_or(0);
        let keys = &t["transaction"]["message"]["accountKeys"];
        let mut names = Vec::new();
        for i in t["transaction"]["message"]["instructions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let prog = keys[i["programIdIndex"].as_u64().unwrap_or(0) as usize]
                .as_str()
                .unwrap_or_default();
            if prog != ix::PROGRAM_ID.to_string() {
                continue;
            }
            let data = bs58::decode(i["data"].as_str().unwrap_or_default())
                .into_vec()
                .unwrap_or_default();
            let name = match data.first() {
                Some(0) => "register".to_string(),
                Some(1) => "rotate".into(),
                Some(2) => "request_reregister".into(),
                Some(3) => "cancel_reregister".into(),
                Some(4) => "finish_reregister".into(),
                Some(5) => "set_bls_recovery".into(),
                Some(6) => "open".into(),
                // verify: tag, then 668-byte (rank u16, signature) items.
                Some(7) => format!("verify ({} sigs)", (data.len() - 1) / (2 + FALCON_SIG_LEN)),
                Some(8) => "close".into(),
                Some(9) => "init_latest".into(),
                _ => "?".into(),
            };
            names.push(name);
        }
        if names.is_empty() {
            names.push("(other)".into());
        }
        println!(
            "| {} | {} | {} | {} | {} | `{}` |",
            s["slot"],
            names.join(" + "),
            size,
            t["meta"]["computeUnitsConsumed"],
            if t["meta"]["err"].is_null() {
                "".into()
            } else {
                t["meta"]["err"].to_string()
            },
            sig
        );
    }
    Ok(())
}

fn local(rpc: &Rpc, ledger: &Path, dir: &Path, epoch_stakes_bin: &Path) -> Res<()> {
    let mut log = Vec::new();
    let (payer, vals) = local_validators(rpc, ledger, dir, &mut log)?;

    // Register everyone (TXv1, BLS-authorized) while stake warms up.
    for v in &vals {
        if rpc.account(&ix::falcon_key_address(&v.vote))?.is_none() {
            register(
                rpc,
                &payer,
                &v.voter,
                &v.vote,
                &v.falcon_pk,
                &format!("register {}", v.name),
                &mut log,
            )?;
        }
        check_falcon_key(rpc, &v.vote, &v.falcon_pk)?;
    }
    if rpc.account(&ix::latest_address())?.is_none() {
        let raw = tx::build_v1(
            &payer,
            &[ix::init_latest(&payer.pubkey())],
            rpc.blockhash()?,
            tx::LIGHT_CU,
            tx::DEFAULT_LOADED_DATA_LIMIT,
            0,
        )?;
        rpc.send("init_latest", &raw, &mut log)?;
    }

    wait_stake_active(rpc, &vals)?;

    // Bring the epoch-stakes program's `current` up to this epoch.
    let epoch_before = rpc.epoch_info()?["epoch"].as_u64().ok_or("epoch")?;
    println!("cranking epoch-stakes (epoch {epoch_before})");
    let status = Command::new(epoch_stakes_bin)
        .args(["--url", &rpc.url, "--keypair"])
        .arg(dir.join("local-payer.json"))
        .status()?;
    if !status.success() {
        return Err("epoch-stakes crank failed".into());
    }
    // `current` holds the newest set; a crank racing an epoch boundary may
    // leave the one we want in `previous`.
    let epoch_after = rpc.epoch_info()?["epoch"].as_u64().ok_or("epoch")?;
    let mut found = None;
    'search: for epoch in [epoch_after, epoch_before] {
        for addr in [STAKES_CURRENT, STAKES_PREVIOUS].map(Pubkey::new_from_array) {
            if let Some((owner, data)) = rpc.account(&addr)? {
                let ok = StakeSet::parse(&addr.to_bytes(), &owner.to_bytes(), &data)
                    .is_ok_and(|s| !s.is_empty() && s.epoch() == epoch);
                if ok {
                    found = Some((epoch, addr, data));
                    break 'search;
                }
            }
        }
    }
    let (epoch, table_addr, table_data) = found.ok_or("no stake set for this epoch")?;
    let table = StakeSet::parse_data(&table_data).map_err(|e| format!("{e:?}"))?;
    println!(
        "stakes {table_addr} (epoch {epoch}): {} entries, total {} SOL",
        table.len(),
        table.total_stake() / LAMPORTS_PER_SOL
    );
    for r in 0..table.len() {
        let (vote, stake) = table.entry(r).unwrap();
        let vote = Pubkey::new_from_array(*vote);
        let name = vals
            .iter()
            .find(|v| v.vote == vote)
            .map_or("?", |v| v.name.as_str());
        println!(
            "  rank {r}: {vote} {name} {} SOL ({:.2}%)",
            stake / LAMPORTS_PER_SOL,
            stake as f64 * 100.0 / table.total_stake() as f64
        );
    }

    // An Afterglow attestation for a block in the table's epoch:
    // "afterglow-attestation" ‖ 2 ‖ genesis_hash ‖ slot LE ‖ bank_hash.
    let sched = rpc.call("getEpochSchedule", json!([]))?;
    let spe = sched["slotsPerEpoch"].as_u64().ok_or("slotsPerEpoch")?;
    let first_normal_epoch = sched["firstNormalEpoch"].as_u64().unwrap_or(0);
    let first_normal_slot = sched["firstNormalSlot"].as_u64().unwrap_or(0);
    let epoch_start = first_normal_slot + (epoch - first_normal_epoch) * spe;
    let blocks = rpc.call(
        "getBlocks",
        json!([epoch_start, epoch_start + spe - 1, {"commitment": "confirmed"}]),
    )?;
    let slot = blocks[0].as_u64().ok_or("no block in the table's epoch")?;
    let block = rpc.call(
        "getBlock",
        json!([slot, {"commitment": "confirmed", "transactionDetails": "none",
                      "rewards": false, "maxSupportedTransactionVersion": 1}]),
    )?;
    let genesis = b58_32(
        rpc.call("getGenesisHash", json!([]))?
            .as_str()
            .ok_or("genesis")?,
    )?;
    // The blockhash stands in for the bank hash: only the program is under
    // test here, and it checks neither.
    let blockhash = b58_32(block["blockhash"].as_str().ok_or("blockhash")?)?;
    let mut msg = [0u8; MESSAGE_LEN];
    msg[..MESSAGE_GENESIS].copy_from_slice(&MESSAGE_HEADER);
    msg[MESSAGE_GENESIS..MESSAGE_SLOT].copy_from_slice(&genesis);
    msg[MESSAGE_SLOT..MESSAGE_BANK_HASH].copy_from_slice(&slot.to_le_bytes());
    msg[MESSAGE_BANK_HASH..].copy_from_slice(&blockhash);
    let quorum = ix::quorum_address(slot, &msg);
    println!("message for slot {slot}, quorum {quorum}");

    let raw = tx::build_v1(
        &payer,
        &[ix::open(&payer.pubkey(), &table_addr, &msg)],
        rpc.blockhash()?,
        tx::LIGHT_CU,
        tx::DEFAULT_LOADED_DATA_LIMIT,
        0,
    )?;
    rpc.send("open", &raw, &mut log)?;

    // Every validator signs the message with its Falcon key.
    let sigs: Vec<(Pubkey, [u8; FALCON_SIG_LEN])> = vals
        .iter()
        .map(|v| (v.vote, registration::falcon_sign(&v.falcon_sk, &msg)))
        .collect();
    // Screen each signature against the signer's on-chain prepared key: one
    // invalid signature would fail a whole verify transaction.
    let mut prepared: std::collections::HashMap<Pubkey, [u8; PREPARED_LEN]> = Default::default();
    for v in &vals {
        let (owner, data) = rpc
            .account(&ix::falcon_key_address(&v.vote))?
            .ok_or("FalconKey missing")?;
        let k = FalconKey::parse(&owner.to_bytes(), &data).map_err(|e| format!("{e:?}"))?;
        prepared.insert(v.vote, *k.prepared_key());
    }
    let accept = |vote: &Pubkey, sig: &[u8; FALCON_SIG_LEN]| {
        prepared
            .get(vote)
            .is_some_and(|key| signature_valid(key, &msg, sig))
    };

    // Signatures arrive in two waves: the four new validators, then the
    // bootstrap validator. Each wave is planned and cranked as it arrives.
    let mut final_seen = false;
    for (wave, upto) in [("wave 1 (val0..val3)", 4), ("wave 2 (+bootstrap)", 5)] {
        let batches = plan_batches(&table, &accept, &sigs[..upto]);
        for (i, items) in batches.iter().enumerate() {
            let raw = tx::build_v1(
                &payer,
                &[ix::verify(&quorum, &table_addr, items)],
                rpc.blockhash()?,
                tx::verify_cu(items.len()),
                tx::DEFAULT_LOADED_DATA_LIMIT,
                0,
            )?;
            let ranks: Vec<u16> = items.iter().map(|x| x.0).collect();
            rpc.send(
                &format!("verify {wave} batch {i} ranks {ranks:?}"),
                &raw,
                &mut log,
            )?;
        }
        let (owner, data) = rpc.account(&quorum)?.ok_or("quorum missing")?;
        let q = Quorum::parse(&owner.to_bytes(), &data).map_err(|e| format!("{e:?}"))?;
        println!(
            "  after {wave}: signers {}, signed {} / {} SOL ({:.2}%), final {}",
            q.signers(),
            q.signed_stake() / LAMPORTS_PER_SOL,
            q.total_stake() / LAMPORTS_PER_SOL,
            q.signed_stake() as f64 * 100.0 / q.total_stake() as f64,
            q.is_final()
        );
        final_seen = q.is_final();
        if final_seen {
            let meets = q.signed_stake() as u128 * 10_000
                >= q.total_stake() as u128 * THRESHOLD_BPS as u128;
            if !meets {
                return Err("final quorum below threshold".into());
            }
        }
    }
    if !final_seen {
        return Err("quorum did not finalize".into());
    }

    let (owner, data) = rpc
        .account(&ix::latest_address())?
        .ok_or("latest missing")?;
    let l = Latest::parse(&owner.to_bytes(), &data).map_err(|e| format!("{e:?}"))?;
    println!(
        "Latest {}: slot {}, quorum {}",
        ix::latest_address(),
        l.slot(),
        Pubkey::new_from_array(*l.quorum())
    );
    if l.slot() != slot || *l.quorum() != quorum.to_bytes() {
        return Err("Latest does not point at the quorum".into());
    }

    summary(&log);
    Ok(())
}

// ---------------------------------------------------------------- devnet

fn devnet(rpc: &Rpc, payer_path: &Path, dir: &Path, create_only: bool) -> Res<()> {
    let mut log = Vec::new();
    let payer = read_keypair(payer_path)?;
    let start_balance = rpc.balance(&payer.pubkey())?;
    println!(
        "payer {} balance {:.6} SOL",
        payer.pubkey(),
        start_balance as f64 / LAMPORTS_PER_SOL as f64
    );
    let (_, prog) = rpc
        .account(&ix::PROGRAM_ID)?
        .ok_or("afterglow is not deployed on this cluster")?;
    println!("program {} ({} B account)", ix::PROGRAM_ID, prog.len());

    let voter = keypair_in(dir, "devnet-voter")?;
    let vote_kp = keypair_in(dir, "devnet-vote")?;
    let identity = keypair_in(dir, "devnet-identity")?;
    let vote = vote_kp.pubkey();
    println!(
        "vote {vote}, voter {}, identity {}",
        voter.pubkey(),
        identity.pubkey()
    );
    if rpc.account(&vote)?.is_none() {
        let init_v2 = feature_active(rpc, INIT_V2_FEATURE)?;
        let ixs = create_vote_ixs(
            rpc,
            &payer.pubkey(),
            &vote,
            &identity.pubkey(),
            &voter,
            init_v2,
        )?;
        let raw = build_v1_multi(
            &[&payer, &vote_kp, &identity, &voter],
            &ixs,
            rpc.blockhash()?,
            SETUP_CU,
            SETUP_LOADED_DATA,
        )?;
        let label = if init_v2 {
            "create vote (InitializeAccountV2)"
        } else {
            "create vote (InitializeAccount + Authorize VoterWithBLS)"
        };
        rpc.send(label, &raw, &mut log)?;
    }
    let (_, data) = rpc.account(&vote)?.ok_or("vote account")?;
    if afterglow::vote_bls_key(&data).flatten()
        != Some(
            registration::bls_keypair(&voter)
                .public
                .to_bytes_compressed(),
        )
    {
        return Err("vote account has no matching BLS key".into());
    }
    println!("  vote account is VoteStateV4 with the voter's BLS key");

    let (falcon_pk, _sk) = falcon_in(dir, "devnet")?;
    if create_only {
        println!("  --create-only: not registering");
    } else if rpc.account(&ix::falcon_key_address(&vote))?.is_none() {
        register(rpc, &payer, &voter, &vote, &falcon_pk, "register", &mut log)?;
    }
    if !create_only {
        check_falcon_key(rpc, &vote, &falcon_pk)?;
    }

    let end_balance = rpc.balance(&payer.pubkey())?;
    println!(
        "spent {:.6} SOL (rent + fees)",
        start_balance.saturating_sub(end_balance) as f64 / LAMPORTS_PER_SOL as f64
    );
    summary(&log);
    Ok(())
}

fn summary(log: &[TxRecord]) {
    println!("\n| Transaction | Signature | Size (B) | CU |\n|---|---|---|---|");
    for t in log {
        println!("| {} | `{}` | {} | {} |", t.label, t.sig, t.size, t.cu);
    }
}

// ---------------------------------------------------------------- main

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let home = std::env::var("HOME").unwrap_or_default();
    let dir = PathBuf::from(opt("--dir").ok_or("--dir <scratch dir> is required")?);
    std::fs::create_dir_all(&dir)?;
    match mode {
        "local" => {
            let rpc = Rpc::new(&opt("--rpc").unwrap_or("http://127.0.0.1:18899".into()));
            let ledger =
                PathBuf::from(opt("--ledger").ok_or("--ledger <test-ledger> is required")?);
            let bin = opt("--epoch-stakes-bin")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../epoch-stakes-program/target/release/epoch-stakes-crank")
                });
            local(&rpc, &ledger, &dir, &bin)
        }
        "local-setup" => {
            let rpc = Rpc::new(&opt("--rpc").unwrap_or("http://127.0.0.1:18899".into()));
            let ledger =
                PathBuf::from(opt("--ledger").ok_or("--ledger <test-ledger> is required")?);
            local_setup(&rpc, &ledger, &dir)
        }
        "local-validator" => {
            let rpc = Rpc::new(&opt("--rpc").unwrap_or("http://127.0.0.1:18899".into()));
            let path = |n: &str| -> Res<PathBuf> {
                Ok(PathBuf::from(opt(n).ok_or(format!("{n} <keypair> is required"))?))
            };
            let stake: u64 = opt("--stake-sol").ok_or("--stake-sol <SOL> is required")?.parse()?;
            local_validator(&rpc, &dir, &path("--identity")?, &path("--vote-keypair")?, stake)
        }
        "report" => {
            let rpc = Rpc::new(&opt("--rpc").unwrap_or("http://127.0.0.1:18899".into()));
            let payer: Pubkey = opt("--payer-pubkey")
                .ok_or("--payer-pubkey <address> is required")?
                .parse()?;
            report(&rpc, &payer)
        }
        "devnet" => {
            let rpc = Rpc::new(&opt("--rpc").unwrap_or("https://api.devnet.solana.com".into()));
            let payer = opt("--payer")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(&home).join(".config/solana/id.json"));
            devnet(
                &rpc,
                &payer,
                &dir,
                args.iter().any(|a| a == "--create-only"),
            )
        }
        _ => Err(
            "usage: e2e <local|local-setup|local-validator|report|devnet> --dir <dir> [--rpc <url>] \
                  [--ledger <dir>] [--epoch-stakes-bin <path>] [--payer <keypair>] \
                  [--payer-pubkey <address>] [--create-only]"
                .into(),
        ),
    }
}
