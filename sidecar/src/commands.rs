//! One-shot key-management commands and the small JSON-RPC client they use.

use std::path::{Path, PathBuf};

use afterglow_client::registration::{
    sign_cancel, sign_recovery, sign_register, sign_reregister, sign_rotate,
};
use afterglow_core::api::{KeyAction, KeyActionPost, SignedRegistration};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

use afterglow_client::falcon_key::{key_name, public_from_prepared};

use crate::config::parse_hash;
use crate::keyfile::read_public;
use crate::signer::FalconKeypair;

/// `keygen [--out <path>]`: a new Falcon-512 key as a JSON file. A directory
/// (or none: the current one) gets `<key name>.json`; anything else is the
/// file's exact path. Never overwrites. Returns the path written.
pub fn keygen(out: Option<&Path>) -> Result<PathBuf> {
    let path = new_key(out)?;
    println!("{}", path.display());
    Ok(path)
}

pub(crate) fn new_key(out: Option<&Path>) -> Result<PathBuf> {
    use pqcrypto_traits::sign::SecretKey as _;
    let kp = FalconKeypair::generate();
    let dir = out.unwrap_or(Path::new("."));
    let path = if out.is_none() || dir.is_dir() {
        dir.join(format!("{}.json", key_name(&kp.public)))
    } else {
        dir.to_path_buf()
    };
    crate::keyfile::write_json_secret(&path, kp.secret.as_bytes())?;
    Ok(path)
}

/// `pubkey <file>`: the key's name (what `status` prints), for any key file
/// form. With `out`, also writes a JSON public key export there.
pub fn pubkey(file: &Path, out: Option<&Path>) -> Result<String> {
    let public = read_public(file)?;
    if let Some(out) = out {
        crate::keyfile::write_json_public(out, &public)?;
    }
    Ok(key_name(&public))
}

/// A Solana keypair file (JSON array of 64 bytes).
pub fn read_keypair(path: &Path) -> Result<Keypair> {
    let bytes: Vec<u8> = serde_json::from_slice(
        &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("{}: not a keypair file", path.display()))?;
    Keypair::try_from(bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("{}: not a keypair file: {e}", path.display()))
}

pub struct RegisterArgs {
    pub voter: PathBuf,
    pub vote: Pubkey,
    pub falcon: PathBuf,
    /// Required unless `out` is set.
    pub coordinator: Option<String>,
    pub out: Option<PathBuf>,
}

/// `register`: BLS-authorize the Falcon key with the voter's Alpenglow BLS
/// key and POST it to `/v1/registrations` (or write it to `--out`).
pub async fn register(a: &RegisterArgs) -> Result<()> {
    let voter = read_keypair(&a.voter)?;
    let falcon = FalconKeypair::load(&a.falcon)?;
    let reg: SignedRegistration = sign_register(&voter, a.vote, &falcon.public);
    if let Some(out) = &a.out {
        std::fs::write(out, serde_json::to_vec_pretty(&reg)?)
            .with_context(|| format!("writing {}", out.display()))?;
        println!("wrote registration for {} to {}", a.vote, out.display());
        return Ok(());
    }
    let coordinator = a
        .coordinator
        .as_deref()
        .context("register: set --coordinator (to submit) or --out (to save)")?;
    submitted(&post_json(coordinator, "/v1/registrations", &reg).await?);
    Ok(())
}

/// The fields of the on-chain `FalconKey` a key action needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FalconKeyState {
    pub counter: u64,
    pub prepared_key: [u8; afterglow::PREPARED_LEN],
    pub bls_recovery: bool,
    /// Hash of the key a pending re-registration will install.
    pub pending_key_hash: Option<[u8; 32]>,
    /// Epoch the pending re-registration was requested in.
    pub pending_epoch: u64,
    /// The key cannot sign checkpoints from before this slot.
    pub registered_slot: u64,
}

/// Fetch and parse `vote`'s `FalconKey` account.
pub async fn fetch_falcon_key(rpc: &str, vote: &Pubkey) -> Result<FalconKeyState> {
    find_falcon_key(rpc, vote).await?.with_context(|| {
        let addr = afterglow_client::ix::falcon_key_address(vote);
        format!("no FalconKey account {addr} for vote {vote}: register first")
    })
}

/// [`fetch_falcon_key`], with `None` if `vote` has none.
pub(crate) async fn find_falcon_key(rpc: &str, vote: &Pubkey) -> Result<Option<FalconKeyState>> {
    let addr = afterglow_client::ix::falcon_key_address(vote);
    let v = rpc_call(
        rpc,
        "getAccountInfo",
        json!([addr.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
    )
    .await?;
    let acct = &v["value"];
    if acct.is_null() {
        return Ok(None);
    }
    let owner = parse_hash(acct["owner"].as_str().context("account owner")?)?;
    let data = B64
        .decode(acct["data"][0].as_str().context("account data")?)
        .context("account data base64")?;
    let fk = afterglow::FalconKey::parse(&owner, &data)
        .map_err(|e| anyhow::anyhow!("{addr} is not a FalconKey: {e:?}"))?;
    if fk.vote() != &vote.to_bytes() {
        bail!("{addr} belongs to a different vote account");
    }
    Ok(Some(FalconKeyState {
        counter: fk.counter(),
        prepared_key: *fk.prepared_key(),
        bls_recovery: fk.bls_recovery(),
        pending_key_hash: fk.pending_key_hash().copied(),
        pending_epoch: fk.pending_epoch(),
        registered_slot: fk.registered_slot(),
    }))
}

/// `status --config <path>`: the vote's onchain Falcon key state, against
/// the key `falcon_key` names (only its public half is read).
pub async fn status(cfg: &crate::config::Config) -> Result<String> {
    use sha2::{Digest, Sha256};
    let vote = cfg.vote_pubkey()?;
    let loaded_public = read_public(&cfg.falcon_key)?;
    let loaded = crate::signer::prepared_key(&loaded_public)?;
    let posts =
        crate::poster::load_posts(&cfg.falcon_key.with_file_name(format!("{vote}.posts.json")));
    let finalized = last_finalized_signed(&cfg.coordinator, posts).await;
    // Without `rpc` (allowed for afterglow-firedancer) the onchain part
    // cannot be read; the rest still can.
    let (registered, bls, pending, onchain) = match cfg.rpc.as_deref() {
        None => {
            let na = || "unavailable (no rpc configured)".to_string();
            (na(), na(), na(), na())
        }
        Some(rpc) => {
            let st = fetch_falcon_key(rpc, &vote).await?;
            let pending = match st.pending_key_hash {
                Some(_) => format!("epoch {}", st.pending_epoch),
                None => "none".into(),
            };
            let onchain = if st.prepared_key == loaded {
                "matches the loaded key".to_string()
            } else {
                let onchain_name = match public_from_prepared(&st.prepared_key) {
                    Some(public) => key_name(&public),
                    None => format!("sha256 {}", hex::encode(Sha256::digest(st.prepared_key))),
                };
                format!("DIFFERS from the loaded key (onchain {onchain_name})")
            };
            let bls = if st.bls_recovery { "on" } else { "off" };
            (
                st.registered_slot.to_string(),
                bls.to_string(),
                pending,
                onchain,
            )
        }
    };
    Ok(format!(
        "vote: {vote}\n\
         falcon key: {}\n\
         registered slot: {registered}\n\
         bls recovery: {bls}\n\
         pending re-registration: {pending}\n\
         onchain key: {onchain}\n\
         last signed checkpoint finalized: {finalized}\n",
        key_name(&loaded_public),
    ))
}

/// How many of the newest kept posts `status` asks the coordinator about.
const STATUS_CHECKPOINTS: usize = 16;

/// The newest checkpoint this sidecar signed (among the posts it keeps, the
/// last 416 slots) that the coordinator reports `finalized` with the same
/// message: its slot, `none yet`, or `unknown` when the coordinator could
/// not be reached. Never fails. The coordinator only knows candidates it
/// holds in memory (448 slots, since its last start), so an older
/// finalization shows as `none yet`.
async fn last_finalized_signed(
    coordinator: &str,
    mut posts: Vec<afterglow_core::api::AttestationPost>,
) -> String {
    use afterglow_core::api::{CheckpointState, CheckpointStatus};
    use sha2::{Digest, Sha256};
    if posts.is_empty() {
        return "none yet".into();
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return "unknown".into();
    };
    posts.sort_by_key(|p| std::cmp::Reverse(p.slot));
    let base = coordinator.trim_end_matches('/');
    let mut reached = false;
    for p in posts.iter().take(STATUS_CHECKPOINTS) {
        let Ok(r) = client
            .get(format!("{base}/v1/checkpoints/{}", p.slot))
            .send()
            .await
        else {
            continue;
        };
        reached = true;
        if !r.status().is_success() {
            continue;
        }
        let Ok(c) = r.json::<CheckpointStatus>().await else {
            continue;
        };
        let ours = hex::decode(&p.message).map(|m| hex::encode(Sha256::digest(m)));
        if c.state == CheckpointState::Finalized && ours.is_ok_and(|h| h == c.message_hash) {
            return p.slot.to_string();
        }
    }
    if reached { "none yet" } else { "unknown" }.into()
}

/// Read the counter and check `--falcon` is the registered key.
async fn current_key(rpc: &str, vote: &Pubkey, falcon: &FalconKeypair) -> Result<FalconKeyState> {
    let st = fetch_falcon_key(rpc, vote).await?;
    if st.prepared_key != falcon.prepared()? {
        bail!("--falcon is not the key registered for {vote}");
    }
    Ok(st)
}

pub struct KeyArgs {
    pub falcon: PathBuf,
    pub vote: Pubkey,
    pub coordinator: String,
    pub rpc: String,
}

/// `rotate`: sign the switch to `new_falcon` with the current key.
pub async fn rotate(a: &KeyArgs, new_falcon: &Path) -> Result<()> {
    let falcon = FalconKeypair::load(&a.falcon)?;
    let new = read_public(new_falcon)?;
    if new == falcon.public {
        bail!("--new-falcon is the current key");
    }
    let st = current_key(&a.rpc, &a.vote, &falcon).await?;
    let sig = sign_rotate(&falcon.secret, &a.vote, &new, st.counter);
    let action = KeyAction::Rotate {
        new_falcon_pubkey: hex::encode(&new),
        signature: hex::encode(sig),
    };
    if submit_key_action(&a.coordinator, &a.vote, action).await? {
        println!("{}", switch_hint(new_falcon, &new));
    }
    Ok(())
}

/// What to tell the operator to do once the new key is registered. A public
/// key export cannot be the sidecar's `falcon_key`, so it is not named as one.
fn switch_hint(new_falcon: &Path, new_public: &[u8]) -> String {
    let name = key_name(new_public);
    match crate::keyfile::read(new_falcon) {
        Ok(crate::keyfile::KeyFile::Secret { .. }) => format!(
            "point the sidecar's falcon_key at {} (key {name}) and restart it",
            new_falcon.display()
        ),
        _ => format!(
            "point the sidecar's falcon_key at the secret key file for {name} and restart it"
        ),
    }
}

/// `disable-bls-recovery`, for good: nothing turns it back on.
pub async fn disable_bls_recovery(a: &KeyArgs) -> Result<()> {
    let falcon = FalconKeypair::load(&a.falcon)?;
    let st = current_key(&a.rpc, &a.vote, &falcon).await?;
    if !st.bls_recovery {
        println!("BLS recovery is already disabled");
        return Ok(());
    }
    let sig = sign_recovery(&falcon.secret, &a.vote, false, st.counter);
    let action = KeyAction::SetBlsRecovery {
        enabled: false,
        signature: hex::encode(sig),
    };
    submit_key_action(&a.coordinator, &a.vote, action).await?;
    Ok(())
}

/// `cancel-reregister`: refuse the pending re-registration with the current
/// key (BLS recovery stays enabled; `disable-bls-recovery` also clears it).
pub async fn cancel_reregister(a: &KeyArgs) -> Result<()> {
    let falcon = FalconKeypair::load(&a.falcon)?;
    let st = current_key(&a.rpc, &a.vote, &falcon).await?;
    let pending = st
        .pending_key_hash
        .with_context(|| format!("no re-registration is pending for {}", a.vote))?;
    let sig = sign_cancel(&falcon.secret, &a.vote, &pending, st.counter);
    let action = KeyAction::CancelReregister {
        signature: hex::encode(sig),
    };
    submit_key_action(&a.coordinator, &a.vote, action).await?;
    Ok(())
}

pub struct ReregisterArgs {
    pub voter: PathBuf,
    pub vote: Pubkey,
    pub new_falcon: PathBuf,
    /// Required unless `out` is set.
    pub coordinator: Option<String>,
    /// Where to read the FalconKey counter; required unless `counter` is set.
    pub rpc: Option<String>,
    pub counter: Option<u64>,
    pub out: Option<PathBuf>,
}

/// `request-reregister`: for a lost Falcon key. The voter's BLS key asks to
/// install `new_falcon` (only its `.pub` is read); `finish-reregister` can
/// do it after two full epochs. With `counter` and `out` it needs no
/// network, for a voter key kept offline.
pub async fn request_reregister(a: &ReregisterArgs) -> Result<()> {
    let voter = read_keypair(&a.voter)?;
    let new = read_public(&a.new_falcon)?;
    let counter = match (a.counter, &a.rpc) {
        (Some(c), _) => c,
        (None, Some(rpc)) => {
            let st = fetch_falcon_key(rpc, &a.vote).await?;
            if !st.bls_recovery {
                bail!(
                    "BLS recovery is disabled for {}: only the registered Falcon key can change it",
                    a.vote
                );
            }
            st.counter
        }
        (None, None) => bail!("request-reregister: set --rpc or --counter"),
    };
    let reg = sign_reregister(&voter, a.vote, &new, counter);
    let action = KeyAction::RequestReregister(Box::new(reg));
    if let Some(out) = &a.out {
        let body = KeyActionPost {
            vote: a.vote.to_string(),
            action,
        };
        std::fs::write(out, serde_json::to_vec_pretty(&body)?)
            .with_context(|| format!("writing {}", out.display()))?;
        println!(
            "wrote the request to {}: POST it to <coordinator>/v1/key-actions",
            out.display()
        );
        return Ok(());
    }
    let coordinator = a
        .coordinator
        .as_deref()
        .context("request-reregister: set --coordinator (to submit) or --out (to save)")?;
    if submit_key_action(coordinator, &a.vote, action).await? {
        println!("run finish-reregister with the same --new-falcon after two full epochs");
    }
    Ok(())
}

/// `finish-reregister`: install the requested key once its delay has passed.
pub async fn finish_reregister(vote: &Pubkey, new_falcon: &Path, coordinator: &str) -> Result<()> {
    let new = read_public(new_falcon)?;
    let action = KeyAction::FinishReregister {
        new_falcon_pubkey: hex::encode(&new),
    };
    if submit_key_action(coordinator, vote, action).await? {
        println!("{}", switch_hint(new_falcon, &new));
    }
    Ok(())
}

/// Posts a key action; whether its transaction was confirmed.
async fn submit_key_action(coordinator: &str, vote: &Pubkey, action: KeyAction) -> Result<bool> {
    let body = KeyActionPost {
        vote: vote.to_string(),
        action,
    };
    Ok(submitted(
        &post_json(coordinator, "/v1/key-actions", &body).await?,
    ))
}

/// Prints the coordinator's answer to a paid submission; whether the
/// transaction was confirmed. One that was not may still land or never
/// will, so nothing that depends on it should be done yet.
fn submitted(resp: &str) -> bool {
    let confirmed =
        serde_json::from_str::<Value>(resp).is_ok_and(|v| v["confirmed"].as_bool() != Some(false));
    if confirmed {
        println!("submitted and confirmed: {resp}");
    } else {
        println!("sent but NOT confirmed: {resp}\ncheck the signature, and run the command again if it did not land");
    }
    confirmed
}

/// A client that gives up after `secs`: without a limit one stalled
/// connection hangs a command, or the sidecar's key check, for good.
fn http(secs: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(secs))
        .build()
        .expect("http client")
}

/// POST `body` as JSON to `<coordinator><path>`; the response body on 2xx.
pub(crate) async fn post_json(
    coordinator: &str,
    path: &str,
    body: &impl serde::Serialize,
) -> Result<String> {
    let url = format!("{}{path}", coordinator.trim_end_matches('/'));
    // The coordinator answers once the transaction is confirmed or given up on.
    let r = http(90)
        .post(&url)
        .json(body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("POST {url}: {status}: {text}");
    }
    Ok(text)
}

/// `scheme://host[:port]` of `url`, dropping credentials, path and query
/// (RPC URLs often embed API keys).
pub fn redact_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) if u.host_str().is_some() => {
            let mut out = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
            if let Some(port) = u.port() {
                out += &format!(":{port}");
            }
            out
        }
        _ => "<invalid url>".into(),
    }
}

/// One JSON-RPC call; returns `result`.
pub async fn rpc_call(url: &str, method: &str, params: Value) -> Result<Value> {
    // reqwest errors embed the full URL; report only scheme and host.
    let fail = |e: reqwest::Error| {
        anyhow::anyhow!("{method} via {}: {}", redact_url(url), e.without_url())
    };
    let v: Value = http(10)
        .post(url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .map_err(fail)?
        .error_for_status()
        .map_err(fail)?
        .json()
        .await
        .map_err(fail)?;
    if let Some(e) = v.get("error") {
        bail!("{method}: {e}");
    }
    v.get("result")
        .cloned()
        .with_context(|| format!("{method}: no result"))
}

/// The cluster's genesis hash.
pub async fn fetch_genesis_hash(rpc: &str) -> Result<[u8; 32]> {
    let v = rpc_call(rpc, "getGenesisHash", json!([])).await?;
    parse_hash(v.as_str().context("getGenesisHash: not a string")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::prepared_key;
    use crate::testutil::serve;
    use axum::{http::StatusCode, routing::post, Json, Router};
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
    use sha2::Digest;
    use solana_bls_signatures::{SignatureCompressed, VerifiableSignature};
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::{Arc, Mutex};

    fn write_keypair(dir: &Path, kp: &Keypair) -> PathBuf {
        let p = dir.join("voter.json");
        std::fs::write(&p, serde_json::to_string(&kp.to_bytes().to_vec()).unwrap()).unwrap();
        p
    }

    #[tokio::test]
    async fn register_command_writes_valid_payload() {
        let dir = tempfile::tempdir().unwrap();
        let voter = Keypair::new();
        let falcon = dir.path().join("falcon.key");
        keygen(Some(&falcon)).unwrap();
        let out = dir.path().join("reg.json");
        let vote = Pubkey::new_unique();
        register(&RegisterArgs {
            voter: write_keypair(dir.path(), &voter),
            vote,
            falcon: falcon.clone(),
            coordinator: None,
            out: Some(out.clone()),
        })
        .await
        .unwrap();

        let reg: SignedRegistration =
            serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let pk = FalconKeypair::load(&falcon).unwrap().public;
        assert_eq!(reg.vote, vote);
        assert_eq!(reg.falcon_pubkey, pk);
        let hash: [u8; 32] = sha2::Sha256::digest(&pk).into();
        let msg = afterglow::register_message(&afterglow::ID, &vote.to_bytes(), &hash, 0);
        let bls = solana_bls_signatures::Keypair::derive_from_signer(&voter, b"alpenglow").unwrap();
        SignatureCompressed(reg.bls_signature)
            .verify(&bls.public, &msg)
            .expect("BLS signature verifies");
        // A different voter's BLS key does not verify it.
        let other =
            solana_bls_signatures::Keypair::derive_from_signer(&Keypair::new(), b"alpenglow")
                .unwrap();
        assert!(SignatureCompressed(reg.bls_signature)
            .verify(&other.public, &msg)
            .is_err());
    }

    /// A JSON-RPC node serving one FalconKey account, and an Afterglow
    /// coordinator recording key actions.
    async fn fake_cluster(
        vote: Pubkey,
        falcon_pk: &[u8],
        counter: u64,
        pending: Option<[u8; 32]>,
    ) -> (String, String, Arc<Mutex<Vec<KeyActionPost>>>) {
        fake_cluster_prepared(vote, prepared_key(falcon_pk).unwrap(), counter, pending).await
    }

    async fn fake_cluster_prepared(
        vote: Pubkey,
        prepared: [u8; 1024],
        counter: u64,
        pending: Option<[u8; 32]>,
    ) -> (String, String, Arc<Mutex<Vec<KeyActionPost>>>) {
        let mut data = vec![0u8; afterglow::FALCON_KEY_LEN];
        data[..8].copy_from_slice(&afterglow::FALCON_KEY_DISC);
        data[afterglow::FK_VOTE..afterglow::FK_VOTE + 32].copy_from_slice(&vote.to_bytes());
        data[afterglow::FK_COUNTER..afterglow::FK_COUNTER + 8]
            .copy_from_slice(&counter.to_le_bytes());
        data[afterglow::FK_BLS_RECOVERY] = 1;
        data[afterglow::FK_REGISTERED_SLOT..afterglow::FK_REGISTERED_SLOT + 8]
            .copy_from_slice(&1234u64.to_le_bytes());
        if let Some(h) = pending {
            data[afterglow::FK_PENDING_HASH..afterglow::FK_PENDING_HASH + 32].copy_from_slice(&h);
            data[afterglow::FK_PENDING_EPOCH..afterglow::FK_PENDING_EPOCH + 8]
                .copy_from_slice(&9u64.to_le_bytes());
        }
        data[afterglow::FK_PREPARED..afterglow::FK_PREPARED + afterglow::PREPARED_LEN]
            .copy_from_slice(&prepared);
        let addr = afterglow_client::ix::falcon_key_address(&vote).to_string();
        let account = json!({
            "data": [B64.encode(&data), "base64"],
            "owner": bs58::encode(afterglow::ID).into_string(),
            "lamports": 1, "executable": false, "rentEpoch": 0, "space": data.len(),
        });
        let rpc = Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let value = if req["method"] == "getAccountInfo" && req["params"][0] == addr {
                    account.clone()
                } else {
                    Value::Null
                };
                async move {
                    Json(json!({"jsonrpc": "2.0", "id": 1,
                        "result": {"context": {"slot": 1}, "value": value}}))
                }
            }),
        );
        let posts: Arc<Mutex<Vec<KeyActionPost>>> = Default::default();
        let p2 = posts.clone();
        let coordinator = Router::new().route(
            "/v1/key-actions",
            post(move |Json(p): Json<KeyActionPost>| {
                p2.lock().unwrap().push(p);
                async { (StatusCode::OK, "{\"signature\":\"x\"}") }
            }),
        );
        (serve(rpc).await, serve(coordinator).await, posts)
    }

    fn falcon_verifies(sig_hex: &str, msg: &[u8], pk: &[u8]) -> bool {
        let sig = hex::decode(sig_hex).unwrap();
        assert_eq!(sig.len(), 666);
        let len = sig.iter().rposition(|&b| b != 0).unwrap() + 1;
        let sig = pqcrypto_falcon::falcon512::DetachedSignature::from_bytes(&sig[..len]).unwrap();
        let pk = pqcrypto_falcon::falcon512::PublicKey::from_bytes(pk).unwrap();
        pqcrypto_falcon::falcon512::verify_detached_signature(&sig, msg, &pk).is_ok()
    }

    #[tokio::test]
    async fn key_commands_sign_with_onchain_counter() {
        let dir = tempfile::tempdir().unwrap();
        let (cur, new) = (dir.path().join("cur.key"), dir.path().join("new.key"));
        keygen(Some(&cur)).unwrap();
        keygen(Some(&new)).unwrap();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let new_pk = FalconKeypair::load(&new).unwrap().public;
        let vote = Pubkey::new_unique();
        let (rpc, coordinator, posts) = fake_cluster(vote, &cur_pk, 7, None).await;
        let args = KeyArgs {
            falcon: cur.clone(),
            vote,
            coordinator,
            rpc,
        };

        disable_bls_recovery(&args).await.unwrap();
        rotate(&args, &new).await.unwrap();

        let posts = posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2);
        let pid = afterglow::ID;
        let vb = vote.to_bytes();
        match &posts[0].action {
            KeyAction::SetBlsRecovery { enabled, signature } => {
                assert!(!enabled);
                let msg = afterglow::recovery_message(&pid, &vb, false, 7);
                assert!(falcon_verifies(signature, &msg, &cur_pk));
            }
            a => panic!("{a:?}"),
        }
        match &posts[1].action {
            KeyAction::Rotate {
                new_falcon_pubkey,
                signature,
            } => {
                assert_eq!(hex::decode(new_falcon_pubkey).unwrap(), new_pk);
                let h: [u8; 32] = sha2::Sha256::digest(&new_pk).into();
                let msg = afterglow::rotate_message(&pid, &vb, &h, 7);
                assert!(falcon_verifies(signature, &msg, &cur_pk));
            }
            a => panic!("{a:?}"),
        }
        assert!(posts.iter().all(|p| p.vote == vote.to_string()));

        // Signing with a key that is not the registered one is refused.
        let wrong = KeyArgs {
            falcon: new.clone(),
            ..args
        };
        let e = disable_bls_recovery(&wrong).await.unwrap_err();
        assert!(e.to_string().contains("not the key registered"), "{e}");
    }

    #[tokio::test]
    async fn reregister_commands_sign_what_the_program_checks() {
        let dir = tempfile::tempdir().unwrap();
        let (cur, new) = (dir.path().join("cur.key"), dir.path().join("new.key"));
        keygen(Some(&cur)).unwrap();
        // A raw pair, since only its `.pub` is kept below (a lost key).
        let kp_new = FalconKeypair::generate();
        kp_new.save(&new).unwrap();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let new_pk = kp_new.public.clone();
        let new_hash: [u8; 32] = sha2::Sha256::digest(&new_pk).into();
        let voter_path = dir.path().join("voter.json");
        let voter = Keypair::new();
        std::fs::write(
            &voter_path,
            serde_json::to_vec(&voter.to_bytes().to_vec()).unwrap(),
        )
        .unwrap();
        let vote = Pubkey::new_unique();
        let (pid, vb) = (afterglow::ID, vote.to_bytes());

        // Nothing pending: the lost-key path, and nothing to cancel or alarm.
        let (rpc, coordinator, posts) = fake_cluster(vote, &cur_pk, 7, None).await;
        let args = KeyArgs {
            falcon: cur.clone(),
            vote,
            coordinator: coordinator.clone(),
            rpc: rpc.clone(),
        };
        let e = cancel_reregister(&args).await.unwrap_err();
        assert!(
            e.to_string().contains("no re-registration is pending"),
            "{e}"
        );
        let metrics = crate::run::Metrics::default();
        let ours = prepared_key(&cur_pk).unwrap();
        crate::run::check_key(&rpc, &vote, &ours, &metrics).await;
        assert_eq!(metrics.pending_reregister.load(Relaxed), 0);
        assert_eq!(metrics.key_mismatch.load(Relaxed), 0);
        // Another key registered than the one loaded: the alarm is up.
        crate::run::check_key(&rpc, &vote, &prepared_key(&new_pk).unwrap(), &metrics).await;
        assert_eq!(metrics.key_mismatch.load(Relaxed), 1);
        // Naming the new key takes its public half only: the secret need
        // not be on the host that holds the voter key.
        std::fs::remove_file(&new).unwrap();
        let online = ReregisterArgs {
            voter: voter_path.clone(),
            vote,
            new_falcon: new.clone(),
            coordinator: Some(coordinator.clone()),
            rpc: Some(rpc.clone()),
            counter: None,
            out: None,
        };
        request_reregister(&online).await.unwrap();
        finish_reregister(&vote, &new, &coordinator).await.unwrap();
        // Offline: the counter is given and the request goes to a file.
        let out = dir.path().join("request.json");
        request_reregister(&ReregisterArgs {
            coordinator: None,
            rpc: None,
            counter: Some(7),
            out: Some(out.clone()),
            ..online
        })
        .await
        .unwrap();
        let mut got = posts.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "the offline request posts nothing");
        got.push(serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap());
        assert_eq!(
            serde_json::to_value(&got[2]).unwrap()["vote"],
            serde_json::to_value(&got[0]).unwrap()["vote"]
        );
        match &got[0].action {
            KeyAction::RequestReregister(reg) => {
                assert_eq!((reg.vote, &reg.falcon_pubkey), (vote, &new_pk));
                let bls = solana_bls_signatures::Keypair::derive_from_signer(&voter, b"alpenglow")
                    .unwrap();
                let msg = afterglow::reregister_message(&pid, &vb, &new_hash, 7);
                assert!(SignatureCompressed(reg.bls_signature)
                    .verify(&bls.public, &msg)
                    .is_ok());
            }
            a => panic!("{a:?}"),
        }
        match &got[1].action {
            KeyAction::FinishReregister { new_falcon_pubkey } => {
                assert_eq!(hex::decode(new_falcon_pubkey).unwrap(), new_pk);
            }
            a => panic!("{a:?}"),
        }

        // One pending: the alarm is up, and the current key can refuse it.
        let (rpc, coordinator, posts) = fake_cluster(vote, &cur_pk, 8, Some(new_hash)).await;
        crate::run::check_key(&rpc, &vote, &ours, &metrics).await;
        assert_eq!(metrics.pending_reregister.load(Relaxed), 1);
        cancel_reregister(&KeyArgs {
            coordinator,
            rpc,
            ..args
        })
        .await
        .unwrap();
        let got = posts.lock().unwrap().clone();
        match &got[0].action {
            KeyAction::CancelReregister { signature } => {
                let msg = afterglow::cancel_message(&pid, &vb, &new_hash, 8);
                assert!(falcon_verifies(signature, &msg, &cur_pk));
            }
            a => panic!("{a:?}"),
        }
    }

    #[test]
    fn status_prints_key_state() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cur, other) = (dir.path().join("cur.key"), dir.path().join("other.key"));
        keygen(Some(&cur)).unwrap();
        // A raw pair, since only its `.pub` is kept below.
        let kp_other = FalconKeypair::generate();
        kp_other.save(&other).unwrap();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let other_pk = kp_other.public.clone();
        let name = |pk: &[u8]| afterglow_client::falcon_key::key_name(pk);
        let vote = Pubkey::new_unique();
        let config = |rpc: &str, key: &Path| crate::config::test_config(key, &vote, Some(rpc));

        let (rpc, _, _) = rt.block_on(fake_cluster(vote, &cur_pk, 7, None));
        let out = rt.block_on(status(&config(&rpc, &cur))).unwrap();
        for line in [
            format!("vote: {vote}"),
            format!("falcon key: {}", name(&cur_pk)),
            "registered slot: 1234".into(),
            "bls recovery: on".into(),
            "pending re-registration: none".into(),
            "onchain key: matches the loaded key".into(),
            // No posts kept beside the key yet.
            "last signed checkpoint finalized: none yet".into(),
        ] {
            assert!(out.lines().any(|l| l == line), "{line:?} in\n{out}");
        }

        // A pending re-registration, and another key loaded than the one
        // registered (only the public half is needed).
        let (rpc, _, _) = rt.block_on(fake_cluster(vote, &cur_pk, 8, Some([3; 32])));
        std::fs::remove_file(&other).unwrap();
        let out = rt.block_on(status(&config(&rpc, &other))).unwrap();
        for line in [
            format!("falcon key: {}", name(&other_pk)),
            "pending re-registration: epoch 9".into(),
            format!(
                "onchain key: DIFFERS from the loaded key (onchain {})",
                name(&cur_pk)
            ),
        ] {
            assert!(out.lines().any(|l| l == line), "{line:?} in\n{out}");
        }
    }

    /// A Firedancer config needs no `rpc`: `status` still prints what it
    /// can (the loaded key, the coordinator's view of kept posts) and says
    /// the onchain part is unavailable.
    #[tokio::test]
    async fn status_works_without_rpc_on_firedancer() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("fd.key");
        keygen(Some(&key)).unwrap();
        let pk = FalconKeypair::load(&key).unwrap().public;
        let hash = afterglow_client::falcon_key::key_name(&pk);
        let vote = Pubkey::new_unique();
        let mut cfg = crate::config::test_config(&key, &vote, None);
        cfg.coordinator = "http://127.0.0.1:9".into();
        let out = status(&cfg).await.unwrap();
        for line in [
            format!("vote: {vote}"),
            format!("falcon key: {hash}"),
            "registered slot: unavailable (no rpc configured)".into(),
            "bls recovery: unavailable (no rpc configured)".into(),
            "pending re-registration: unavailable (no rpc configured)".into(),
            "onchain key: unavailable (no rpc configured)".into(),
            "last signed checkpoint finalized: none yet".into(),
        ] {
            assert!(out.lines().any(|l| l == line), "{line:?} in\n{out}");
        }
    }

    #[test]
    fn keygen_into_a_dir_names_the_file_after_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = keygen(Some(dir.path())).unwrap();
        let kp = FalconKeypair::load(&path).unwrap();
        let name = afterglow_client::falcon_key::key_name(&kp.public);
        assert_eq!(path, dir.path().join(format!("{name}.json")));
    }

    #[test]
    fn keygen_to_a_file_path_uses_it_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let want = dir.path().join("falcon.json");
        assert_eq!(keygen(Some(&want)).unwrap(), want);
        FalconKeypair::load(&want).unwrap();
    }

    #[test]
    fn keygen_into_a_missing_dir_fails_clearly() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("missing").join("x.json");
        let e = format!("{:#}", keygen(Some(&bad)).unwrap_err());
        assert!(e.contains("missing"), "{e}");
    }

    #[test]
    fn keygen_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.json");
        std::fs::write(&p, "keep").unwrap();
        let e = format!("{:#}", keygen(Some(&p)).unwrap_err());
        assert!(e.contains("refusing to overwrite"), "{e}");
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
    }

    #[test]
    fn pubkey_prints_the_same_name_for_every_form() {
        let dir = tempfile::tempdir().unwrap();
        let name = afterglow_client::falcon_key::key_name;
        let js = keygen(Some(&dir.path().join("a.json"))).unwrap();
        let want_js = name(&FalconKeypair::load(&js).unwrap().public);
        let export = dir.path().join("a.pub.json");
        assert_eq!(pubkey(&js, Some(&export)).unwrap(), want_js);
        assert_eq!(pubkey(&export, None).unwrap(), want_js);
        let kp = FalconKeypair::generate();
        let raw = dir.path().join("r.key");
        kp.save(&raw).unwrap();
        assert_eq!(pubkey(&raw, None).unwrap(), name(&kp.public));
        std::fs::remove_file(crate::signer::public_path(&raw)).unwrap();
        assert_eq!(pubkey(&raw, None).unwrap(), name(&kp.public));
    }

    #[test]
    fn switch_hint_names_the_key_and_never_an_export_as_falcon_key() {
        let dir = tempfile::tempdir().unwrap();
        let new = keygen(Some(&dir.path().join("new.json"))).unwrap();
        let pk = FalconKeypair::load(&new).unwrap().public;
        let name = key_name(&pk);
        let export = dir.path().join("new.pub.json");
        pubkey(&new, Some(&export)).unwrap();

        let h = switch_hint(&new, &pk);
        assert!(
            h.contains(&new.display().to_string()) && h.contains(&name),
            "{h}"
        );
        let h = switch_hint(&export, &pk);
        assert!(h.contains(&name), "{h}");
        assert!(!h.contains(&export.display().to_string()), "{h}");
        assert!(h.contains("secret key file"), "{h}");
    }

    #[tokio::test]
    async fn pubkey_out_writes_an_export_new_falcon_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let cur = keygen(Some(&dir.path().join("cur.json"))).unwrap();
        let new = keygen(Some(&dir.path().join("new.json"))).unwrap();
        let new_pk = FalconKeypair::load(&new).unwrap().public;
        let export = dir.path().join("new.pub.json");
        pubkey(&new, Some(&export)).unwrap();
        assert!(pubkey(&new, Some(&export)).is_err(), "never overwrites");
        let vote = Pubkey::new_unique();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let (rpc, coord, posts) = fake_cluster(vote, &cur_pk, 7, None).await;
        let args = KeyArgs {
            falcon: cur,
            vote,
            coordinator: coord,
            rpc,
        };
        rotate(&args, &export).await.unwrap();
        let posts = posts.lock().unwrap();
        match &posts[0].action {
            KeyAction::Rotate {
                new_falcon_pubkey, ..
            } => assert_eq!(hex::decode(new_falcon_pubkey).unwrap(), new_pk),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn status_falls_back_to_hex_for_an_unrecoverable_onchain_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k.json");
        keygen(Some(&key)).unwrap();
        let vote = Pubkey::new_unique();
        // A prepared key with coefficients >= q.
        let bad = [0xFFu8; 1024];
        let (rpc, _, _) = fake_cluster_prepared(vote, bad, 7, None).await;
        let out = status(&crate::config::test_config(&key, &vote, Some(&rpc)))
            .await
            .unwrap();
        let want = format!(
            "onchain key: DIFFERS from the loaded key (onchain sha256 {})",
            hex::encode(sha2::Sha256::digest(bad))
        );
        assert!(out.lines().any(|l| l == want), "{want:?} in\n{out}");
    }

    #[tokio::test]
    async fn status_reports_last_finalized_signed_checkpoint() {
        use afterglow_core::api::{AttestationPost, CheckpointState, CheckpointStatus};
        let post = |slot: u64, msg: &str| AttestationPost {
            vote: "v".into(),
            slot,
            message: msg.into(),
            signature: "00".into(),
        };
        // 255 pending; 191 finalized, but over another message unless `ours`;
        // 127 finalized over ours.
        let coordinator = |ours_191: bool| {
            let app = Router::new().route(
                "/v1/checkpoints/{slot}",
                axum::routing::get(
                    move |axum::extract::Path(slot): axum::extract::Path<u64>| async move {
                        let (state, msg) = match slot {
                            255 => (CheckpointState::Pending, "ff"),
                            191 if ours_191 => (CheckpointState::Finalized, "bb"),
                            191 => (CheckpointState::Finalized, "ee"),
                            127 => (CheckpointState::Finalized, "aa"),
                            _ => return StatusCode::NOT_FOUND.into_response(),
                        };
                        Json(CheckpointStatus {
                            slot,
                            message_hash: hex::encode(sha2::Sha256::digest(
                                hex::decode(msg).unwrap(),
                            )),
                            bank_hash: String::new(),
                            signed_stake: 3,
                            locked_stake: 0,
                            signers: 3,
                            total_stake: 4,
                            state,
                        })
                        .into_response()
                    },
                ),
            );
            serve(app)
        };
        use axum::response::IntoResponse;
        let posts = vec![
            post(127, "aa"),
            post(191, "bb"),
            post(255, "ff"),
            post(63, "cc"),
        ];
        assert_eq!(
            last_finalized_signed(&coordinator(true).await, posts.clone()).await,
            "191"
        );
        assert_eq!(
            last_finalized_signed(&coordinator(false).await, posts.clone()).await,
            "127"
        );
        assert_eq!(
            last_finalized_signed(&coordinator(true).await, vec![]).await,
            "none yet"
        );
        assert_eq!(
            last_finalized_signed(&coordinator(true).await, vec![post(255, "ff")]).await,
            "none yet"
        );
        // Nothing listens on port 1.
        assert_eq!(
            last_finalized_signed("http://127.0.0.1:1", posts.clone()).await,
            "unknown"
        );

        // Through `status`, from the posts file beside the key.
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        keygen(Some(&key)).unwrap();
        let pk = FalconKeypair::load(&key).unwrap().public;
        let vote = Pubkey::new_unique();
        std::fs::write(
            dir.path().join(format!("{vote}.posts.json")),
            serde_json::to_vec(&json!({"boot_id": "a", "posts": posts})).unwrap(),
        )
        .unwrap();
        let (rpc, _, _) = fake_cluster(vote, &pk, 1, None).await;
        let url = coordinator(true).await;
        let mut cfg = crate::config::test_config(&key, &vote, Some(&rpc));
        cfg.coordinator = url;
        let out = status(&cfg).await.unwrap();
        assert!(
            out.lines()
                .any(|l| l == "last signed checkpoint finalized: 191"),
            "{out}"
        );
    }

    #[test]
    fn redact_url_keeps_only_scheme_and_host() {
        assert_eq!(
            redact_url("https://user:pw@rpc.example.com:8443/abc/key?api-key=s#f"),
            "https://rpc.example.com:8443"
        );
        assert_eq!(redact_url("http://127.0.0.1:8899"), "http://127.0.0.1:8899");
        assert_eq!(redact_url("not a url/secret"), "<invalid url>");
    }

    #[tokio::test]
    async fn rpc_errors_do_not_leak_url_secrets() {
        let e = rpc_call(
            "http://user:pw@127.0.0.1:9/secretpath?api-key=k",
            "getGenesisHash",
            json!([]),
        )
        .await
        .unwrap_err();
        let e = format!("{e:#}");
        assert!(e.contains("http://127.0.0.1:9"), "{e}");
        for secret in ["user", "pw", "secretpath", "api-key"] {
            assert!(!e.contains(secret), "{e}");
        }
    }

    #[tokio::test]
    async fn register_needs_coordinator_or_out() {
        let dir = tempfile::tempdir().unwrap();
        let falcon = dir.path().join("falcon.key");
        keygen(Some(&falcon)).unwrap();
        let e = register(&RegisterArgs {
            voter: write_keypair(dir.path(), &Keypair::new()),
            vote: Pubkey::new_unique(),
            falcon,
            coordinator: None,
            out: None,
        })
        .await
        .unwrap_err();
        assert!(e.to_string().contains("--coordinator"), "{e}");
    }

    #[tokio::test]
    async fn missing_falcon_key_account_is_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("k");
        keygen(Some(&k)).unwrap();
        let pk = FalconKeypair::load(&k).unwrap().public;
        let (rpc, coordinator, _) = fake_cluster(Pubkey::new_unique(), &pk, 0, None).await;
        let args = KeyArgs {
            falcon: k,
            vote: Pubkey::new_unique(),
            coordinator,
            rpc,
        };
        let e = disable_bls_recovery(&args).await.unwrap_err();
        assert!(e.to_string().contains("register first"), "{e}");
    }
}
