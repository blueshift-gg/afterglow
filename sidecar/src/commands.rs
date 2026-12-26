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

use crate::config::parse_hash;
use crate::signer::{prepared_key, FalconKeypair};

/// `keygen --out <file>`: new Falcon-512 keypair at `<file>` and `<file>.pub`.
pub fn keygen(out: &Path) -> Result<()> {
    FalconKeypair::generate().save(out)?;
    println!(
        "wrote {} (secret) and {}",
        out.display(),
        crate::signer::public_path(out).display()
    );
    Ok(())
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
    pub server: Option<String>,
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
    let server = a
        .server
        .as_deref()
        .context("register: set --server (to submit) or --out (to save)")?;
    let resp = post_json(server, "/v1/registrations", &reg).await?;
    println!("registration submitted: {resp}");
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
}

/// Fetch and parse `vote`'s `FalconKey` account.
pub async fn fetch_falcon_key(rpc: &str, vote: &Pubkey) -> Result<FalconKeyState> {
    let addr = afterglow_client::ix::falcon_key_address(vote);
    let v = rpc_call(
        rpc,
        "getAccountInfo",
        json!([addr.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
    )
    .await?;
    let acct = &v["value"];
    if acct.is_null() {
        bail!("no FalconKey account {addr} for vote {vote}: register first");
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
    Ok(FalconKeyState {
        counter: fk.counter(),
        prepared_key: *fk.prepared_key(),
        bls_recovery: fk.bls_recovery(),
        pending_key_hash: fk.pending_key_hash().copied(),
    })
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
    pub server: String,
    pub rpc: String,
}

/// `rotate`: sign the switch to `new_falcon` with the current key.
pub async fn rotate(a: &KeyArgs, new_falcon: &Path) -> Result<()> {
    let falcon = FalconKeypair::load(&a.falcon)?;
    let new = FalconKeypair::load(new_falcon)?;
    prepared_key(&new.public)?;
    if new.public == falcon.public {
        bail!("--new-falcon is the current key");
    }
    let st = current_key(&a.rpc, &a.vote, &falcon).await?;
    let sig = sign_rotate(&falcon.secret, &a.vote, &new.public, st.counter);
    let action = KeyAction::Rotate {
        new_falcon_pubkey: hex::encode(&new.public),
        signature: hex::encode(sig),
    };
    submit_key_action(&a.server, &a.vote, action).await?;
    println!(
        "once the rotation lands, point the sidecar's falcon_key at {}",
        new_falcon.display()
    );
    Ok(())
}

/// `enable-bls-recovery` / `disable-bls-recovery`.
pub async fn set_bls_recovery(a: &KeyArgs, enabled: bool) -> Result<()> {
    let falcon = FalconKeypair::load(&a.falcon)?;
    let st = current_key(&a.rpc, &a.vote, &falcon).await?;
    if st.bls_recovery == enabled {
        println!(
            "BLS recovery is already {}; submitting anyway",
            if enabled { "enabled" } else { "disabled" }
        );
    }
    let sig = sign_recovery(&falcon.secret, &a.vote, enabled, st.counter);
    let action = KeyAction::SetBlsRecovery {
        enabled,
        signature: hex::encode(sig),
    };
    submit_key_action(&a.server, &a.vote, action).await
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
    submit_key_action(&a.server, &a.vote, action).await
}

/// `request-reregister`: for a lost Falcon key. The voter's BLS key asks to
/// install `new_falcon`; `finish-reregister` can do it two epochs later.
pub async fn request_reregister(
    voter: &Path,
    vote: &Pubkey,
    new_falcon: &Path,
    server: &str,
    rpc: &str,
) -> Result<()> {
    let voter = read_keypair(voter)?;
    let new = FalconKeypair::load(new_falcon)?;
    let st = fetch_falcon_key(rpc, vote).await?;
    if !st.bls_recovery {
        bail!("BLS recovery is disabled for {vote}: only the registered Falcon key can change it");
    }
    let reg = sign_reregister(&voter, *vote, &new.public, st.counter);
    submit_key_action(server, vote, KeyAction::RequestReregister(Box::new(reg))).await?;
    println!("run finish-reregister with the same --new-falcon two epochs from now");
    Ok(())
}

/// `finish-reregister`: install the requested key once its delay has passed.
pub async fn finish_reregister(vote: &Pubkey, new_falcon: &Path, server: &str) -> Result<()> {
    let new = FalconKeypair::load(new_falcon)?;
    let action = KeyAction::FinishReregister {
        new_falcon_pubkey: hex::encode(&new.public),
    };
    submit_key_action(server, vote, action).await?;
    println!("point the sidecar's falcon_key at {}", new_falcon.display());
    Ok(())
}

async fn submit_key_action(server: &str, vote: &Pubkey, action: KeyAction) -> Result<()> {
    let body = KeyActionPost {
        vote: vote.to_string(),
        action,
    };
    let resp = post_json(server, "/v1/key-actions", &body).await?;
    println!("key action submitted: {resp}");
    Ok(())
}

/// POST `body` as JSON to `<server><path>`; the response body on 2xx.
async fn post_json(server: &str, path: &str, body: &impl serde::Serialize) -> Result<String> {
    let url = format!("{}{path}", server.trim_end_matches('/'));
    let r = reqwest::Client::new()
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
    let v: Value = reqwest::Client::new()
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
        keygen(&falcon).unwrap();
        let out = dir.path().join("reg.json");
        let vote = Pubkey::new_unique();
        register(&RegisterArgs {
            voter: write_keypair(dir.path(), &voter),
            vote,
            falcon: falcon.clone(),
            server: None,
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
    /// server recording key actions.
    async fn fake_cluster(
        vote: Pubkey,
        falcon_pk: &[u8],
        counter: u64,
        pending: Option<[u8; 32]>,
    ) -> (String, String, Arc<Mutex<Vec<KeyActionPost>>>) {
        let mut data = vec![0u8; afterglow::FALCON_KEY_LEN];
        data[..8].copy_from_slice(&afterglow::FALCON_KEY_DISC);
        data[afterglow::FK_VOTE..afterglow::FK_VOTE + 32].copy_from_slice(&vote.to_bytes());
        data[afterglow::FK_COUNTER..afterglow::FK_COUNTER + 8]
            .copy_from_slice(&counter.to_le_bytes());
        data[afterglow::FK_BLS_RECOVERY] = 1;
        if let Some(h) = pending {
            data[afterglow::FK_PENDING_HASH..afterglow::FK_PENDING_HASH + 32].copy_from_slice(&h);
        }
        data[afterglow::FK_PREPARED..afterglow::FK_PREPARED + afterglow::PREPARED_LEN]
            .copy_from_slice(&prepared_key(falcon_pk).unwrap());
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
        let server = Router::new().route(
            "/v1/key-actions",
            post(move |Json(p): Json<KeyActionPost>| {
                p2.lock().unwrap().push(p);
                async { (StatusCode::OK, "{\"signature\":\"x\"}") }
            }),
        );
        (serve(rpc).await, serve(server).await, posts)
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
        keygen(&cur).unwrap();
        keygen(&new).unwrap();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let new_pk = FalconKeypair::load(&new).unwrap().public;
        let vote = Pubkey::new_unique();
        let (rpc, server, posts) = fake_cluster(vote, &cur_pk, 7, None).await;
        let args = KeyArgs {
            falcon: cur.clone(),
            vote,
            server,
            rpc,
        };

        set_bls_recovery(&args, false).await.unwrap();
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
        let e = set_bls_recovery(&wrong, true).await.unwrap_err();
        assert!(e.to_string().contains("not the key registered"), "{e}");
    }

    #[tokio::test]
    async fn reregister_commands_sign_what_the_program_checks() {
        let dir = tempfile::tempdir().unwrap();
        let (cur, new) = (dir.path().join("cur.key"), dir.path().join("new.key"));
        keygen(&cur).unwrap();
        keygen(&new).unwrap();
        let cur_pk = FalconKeypair::load(&cur).unwrap().public;
        let new_pk = FalconKeypair::load(&new).unwrap().public;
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
        let (rpc, server, posts) = fake_cluster(vote, &cur_pk, 7, None).await;
        let args = KeyArgs {
            falcon: cur.clone(),
            vote,
            server: server.clone(),
            rpc: rpc.clone(),
        };
        let e = cancel_reregister(&args).await.unwrap_err();
        assert!(
            e.to_string().contains("no re-registration is pending"),
            "{e}"
        );
        let metrics = crate::run::Metrics::default();
        crate::run::check_key(&rpc, &vote, &metrics).await;
        assert_eq!(metrics.pending_reregister.load(Relaxed), 0);
        request_reregister(&voter_path, &vote, &new, &server, &rpc)
            .await
            .unwrap();
        finish_reregister(&vote, &new, &server).await.unwrap();
        let got = posts.lock().unwrap().clone();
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
        let (rpc, server, posts) = fake_cluster(vote, &cur_pk, 8, Some(new_hash)).await;
        crate::run::check_key(&rpc, &vote, &metrics).await;
        assert_eq!(metrics.pending_reregister.load(Relaxed), 1);
        cancel_reregister(&KeyArgs {
            server,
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
    async fn register_needs_server_or_out() {
        let dir = tempfile::tempdir().unwrap();
        let falcon = dir.path().join("falcon.key");
        keygen(&falcon).unwrap();
        let e = register(&RegisterArgs {
            voter: write_keypair(dir.path(), &Keypair::new()),
            vote: Pubkey::new_unique(),
            falcon,
            server: None,
            out: None,
        })
        .await
        .unwrap_err();
        assert!(e.to_string().contains("--server"), "{e}");
    }

    #[tokio::test]
    async fn missing_falcon_key_account_is_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("k");
        keygen(&k).unwrap();
        let pk = FalconKeypair::load(&k).unwrap().public;
        let (rpc, server, _) = fake_cluster(Pubkey::new_unique(), &pk, 0, None).await;
        let args = KeyArgs {
            falcon: k,
            vote: Pubkey::new_unique(),
            server,
            rpc,
        };
        let e = set_bls_recovery(&args, false).await.unwrap_err();
        assert!(e.to_string().contains("register first"), "{e}");
    }
}
