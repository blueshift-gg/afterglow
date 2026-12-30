//! The signing loop and its `/health` + `/metrics` endpoint.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use axum::{extract::State, http::StatusCode, routing::get, Router};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::commands::fetch_genesis_hash;
use crate::poster::{expired, Poster};
use crate::signer::{HighWater, Signer};
use crate::source::finalized;

/// How often the finalized tip is read.
const POLL_EVERY: Duration = Duration::from_secs(3);
/// `/health` reports unhealthy if no root arrived for this long.
pub const HEALTH_MAX_ROOT_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Metrics {
    pub windows_signed: AtomicU64,
    pub posts_ok: AtomicU64,
    /// Attestations the coordinator permanently rejected (not retried).
    pub posts_rejected: AtomicU64,
    /// Failed delivery attempts (each retry counts).
    pub posts_failed: AtomicU64,
    /// Attestations dropped because they became 640 slots old.
    pub posts_expired: AtomicU64,
    pub last_root_slot: AtomicU64,
    /// Unix time of the last root, milliseconds; 0 = none yet.
    pub last_root_unix_ms: AtomicU64,
    /// 1 while a BLS re-registration is pending on the vote's FalconKey.
    pub pending_reregister: AtomicU64,
    /// 1 while the vote's FalconKey holds another key than the one loaded.
    pub key_mismatch: AtomicU64,
}

impl Metrics {
    /// Prometheus text exposition.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (name, kind, help, v) in [
            (
                "windows_signed",
                "counter",
                "Checkpoints signed.",
                &self.windows_signed,
            ),
            (
                "posts_ok",
                "counter",
                "Attestations accepted by the coordinator.",
                &self.posts_ok,
            ),
            (
                "posts_rejected",
                "counter",
                "Attestations permanently rejected by the coordinator.",
                &self.posts_rejected,
            ),
            (
                "posts_failed",
                "counter",
                "Failed attestation post attempts.",
                &self.posts_failed,
            ),
            (
                "posts_expired",
                "counter",
                "Attestations dropped after 640 slots.",
                &self.posts_expired,
            ),
            (
                "last_root_slot",
                "gauge",
                "Slot of the newest root.",
                &self.last_root_slot,
            ),
            (
                "pending_reregister",
                "gauge",
                "1 while a BLS re-registration of the Falcon key is pending.",
                &self.pending_reregister,
            ),
            (
                "key_mismatch",
                "gauge",
                "1 while the registered Falcon key is not the one this sidecar signs with.",
                &self.key_mismatch,
            ),
        ] {
            let n = format!("afterglow_sidecar_{name}");
            out += &format!(
                "# HELP {n} {help}\n# TYPE {n} {kind}\n{n} {}\n",
                v.load(Relaxed)
            );
        }
        out
    }

    fn root_age(&self) -> Option<Duration> {
        let ms = self.last_root_unix_ms.load(Relaxed);
        (ms != 0).then(|| Duration::from_millis(now_ms().saturating_sub(ms)))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Poll the node's finalized tip forever: sign the checkpoint of each window
/// that closes, once, and hand it to the poster. It resumes from `mark`, so
/// windows that closed while the sidecar was down are signed too. `mark` is
/// advanced first; failing to write it ends the loop, and so does a node that
/// is no longer on the signer's cluster. `tip` is the poster's expiry clock. An
/// RPC failure is retried, and `/health` goes stale while the tip stands still.
pub async fn run_loop(
    rpc: &str,
    signer: &Signer,
    mark: &mut HighWater,
    poster: &mut Poster,
    tip: &watch::Sender<u64>,
    metrics: &Metrics,
) -> Result<()> {
    let mut poll = tokio::time::interval(POLL_EVERY);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut cursor = mark.slot();
    loop {
        poll.tick().await;
        let (newest, checkpoints) = match finalized(rpc, cursor).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("reading finalized SlotHashes: {e:#}");
                continue;
            }
        };
        if cursor.is_some_and(|c| newest <= c) {
            continue;
        }
        if !checkpoints.is_empty() {
            // Another cluster's higher slots would raise `mark` past ours.
            match fetch_genesis_hash(rpc).await {
                Ok(g) => ensure!(g == signer.genesis, "`rpc` is now on another cluster"),
                Err(e) => {
                    tracing::warn!("checking the genesis hash: {e:#}");
                    continue;
                }
            }
        }
        cursor = Some(newest);
        tip.send_replace(newest);
        metrics.last_root_slot.store(newest, Relaxed);
        metrics.last_root_unix_ms.store(now_ms(), Relaxed);
        for a in checkpoints {
            if expired(a.slot, newest) {
                tracing::warn!(
                    slot = a.slot,
                    newest,
                    "checkpoint already 640 slots old; not signing"
                );
                continue;
            }
            if !mark.advance(a.slot)? {
                // Routine after a restart: the block after `mark` closes its window.
                tracing::info!(slot = a.slot, "window already signed; not signing again");
                continue;
            }
            let post = signer.sign(&a);
            metrics.windows_signed.fetch_add(1, Relaxed);
            tracing::info!(slot = a.slot, "signed checkpoint");
            poster.post(post);
        }
    }
}

/// Reads `vote`'s FalconKey and raises the alarm while a re-registration is
/// pending: the BLS key asked to replace the Falcon key, and unless this
/// validator did that itself, it has two epochs to refuse. Also while the
/// key registered is not `ours`: a takeover that finished, or a rotation
/// the config was not updated for; either way nothing we sign counts.
pub async fn check_key(
    rpc: &str,
    vote: &solana_pubkey::Pubkey,
    ours: &[u8; afterglow::PREPARED_LEN],
    metrics: &Metrics,
) {
    match crate::commands::fetch_falcon_key(rpc, vote).await {
        Ok(k) => {
            let mismatch = k.prepared_key != *ours;
            metrics.key_mismatch.store(mismatch.into(), Relaxed);
            if mismatch {
                tracing::error!(%vote, "the registered Falcon key is not the one in falcon_key: \
                    attestations signed here are rejected");
            }
            let pending = k.pending_key_hash.is_some();
            metrics.pending_reregister.store(pending.into(), Relaxed);
            if pending {
                tracing::error!(%vote, "a re-registration of the Falcon key is pending; \
                    if you did not request it, run disable-bls-recovery now");
            }
        }
        Err(e) => tracing::warn!("checking the FalconKey: {e:#}"),
    }
}

async fn health(State(m): State<Arc<Metrics>>) -> (StatusCode, String) {
    let slot = m.last_root_slot.load(Relaxed);
    match m.root_age() {
        Some(age) if age <= HEALTH_MAX_ROOT_AGE => (
            StatusCode::OK,
            format!("ok: last root slot {slot}, {}s ago\n", age.as_secs()),
        ),
        Some(age) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("stale: last root slot {slot}, {}s ago\n", age.as_secs()),
        ),
        None => (StatusCode::SERVICE_UNAVAILABLE, "no roots yet\n".into()),
    }
}

async fn metrics(State(m): State<Arc<Metrics>>) -> String {
    m.render()
}

pub fn http_router(m: Arc<Metrics>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .with_state(m)
}

/// Serve `/health` and `/metrics` on `bind` in the background.
pub async fn serve_http(bind: SocketAddr, m: Arc<Metrics>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding metrics on {bind}"))?;
    tracing::info!(%bind, "serving /health and /metrics");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, http_router(m)).await {
            tracing::error!("metrics server: {e}");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::{FalconKeypair, Signer};
    use crate::testutil::{serve, wait_until};
    use afterglow_client::quorum::signature_valid;
    use afterglow_core::api::AttestationPost;
    use afterglow_core::Attestation;
    use axum::{routing::post, Json};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use serde_json::{json, Value};
    use solana_pubkey::Pubkey;
    use solana_slot_hashes::SlotHashes;
    use std::sync::Mutex;

    /// A node on cluster `genesis` whose newest `SlotHashes` entry is `tip`,
    /// with blocks at every slot up to it except 63 and 64.
    async fn node(
        genesis: [u8; 32],
        tip: Arc<AtomicU64>,
        bank_hash: fn(u64) -> [u8; 32],
    ) -> String {
        let app = Router::new().route(
            "/",
            post(move |Json(call): Json<Value>| async move {
                if call["method"] == "getGenesisHash" {
                    return Json(json!({"result": bs58::encode(genesis).into_string()}));
                }
                let hashes: SlotHashes = (0..=tip.load(Relaxed))
                    .rev()
                    .filter(|s| ![63, 64].contains(s))
                    .map(|s| (s, bank_hash(s).into()))
                    .collect();
                let data = B64.encode(wincode::serialize(&hashes).unwrap());
                Json(json!({"result": {"value": {"data": [data]}}}))
            }),
        );
        serve(app).await
    }

    #[tokio::test]
    async fn run_loop_signs_each_window_once() {
        let posts: Arc<Mutex<Vec<AttestationPost>>> = Default::default();
        let p2 = posts.clone();
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(p): Json<AttestationPost>| {
                p2.lock().unwrap().push(p);
                async { StatusCode::OK }
            }),
        );
        let url = serve(app).await;

        let kp = FalconKeypair::generate();
        let prepared = kp.prepared().unwrap();
        let genesis = [0x6E; 32];
        let vote = Pubkey::new_unique();
        let signer = Signer {
            falcon_sk: kp.secret,
            vote,
            genesis,
        };
        let metrics = Arc::new(Metrics::default());
        let (tip_tx, tip_rx) = watch::channel(0);
        let mut poster = Poster::new(&url, tip_rx, metrics.clone());
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        std::fs::write(&key, b"").unwrap();
        let mut mark = HighWater::load(&key, &vote).unwrap();

        // Started inside window 0: signs 62 (63 and 64 have no block), 127
        // and 191.
        let tip = Arc::new(AtomicU64::new(10));
        let rpc = node(genesis, tip.clone(), |s| [s as u8; 32]).await;
        let signed = |n| {
            let metrics = metrics.clone();
            wait_until("signatures", move || {
                let ok = metrics.posts_ok.load(Relaxed) >= n;
                async move { ok }
            })
        };
        tokio::select! {
            r = run_loop(&rpc, &signer, &mut mark, &mut poster, &tip_tx, &metrics) => panic!("{r:?}"),
            _ = async {
                wait_until("first poll", || async { metrics.last_root_slot.load(Relaxed) == 10 }).await;
                tip.store(200, Relaxed);
                signed(3).await;
            } => {}
        }
        // A second sidecar on the same key, or on a rotated one, is turned away.
        let rotated = dir.path().join("rotated.key");
        std::fs::write(&rotated, b"").unwrap();
        assert!(HighWater::load(&key, &vote).is_err());
        assert!(HighWater::load(&rotated, &vote).is_err());
        drop(mark);

        // Restarted after a rotation. A node on another cluster ends the loop
        // before the mark moves.
        let mut mark = HighWater::load(&rotated, &vote).unwrap();
        let tip = Arc::new(AtomicU64::new(500));
        let rpc = node([0; 32], tip, |s| [s as u8; 32]).await;
        let wrong = run_loop(&rpc, &signer, &mut mark, &mut poster, &tip_tx, &metrics);
        let ended = tokio::time::timeout(Duration::from_secs(10), wrong).await;
        ended.expect("kept running").unwrap_err();

        // On a fork, with 255 closed while the sidecar was down: the mark on
        // disk remembers window 2, so only 255 is new.
        let tip = Arc::new(AtomicU64::new(256));
        let rpc = node(genesis, tip, |s| [!(s as u8); 32]).await;
        tokio::select! {
            r = run_loop(&rpc, &signer, &mut mark, &mut poster, &tip_tx, &metrics) => panic!("{r:?}"),
            _ = signed(4) => {}
        }

        let mut got = posts.lock().unwrap().clone();
        got.sort_by_key(|p| p.slot);
        let want = [(62, 62), (127, 127), (191, 191), (255, !255)];
        assert_eq!(got.len(), want.len(), "exactly one POST per window");
        for (p, (slot, hash)) in got.iter().zip(want) {
            assert_eq!((p.slot, &p.vote), (slot, &vote.to_string()));
            let bank_hash = [hash; 32];
            let msg = Attestation { slot, bank_hash }.message_bytes(&genesis);
            assert_eq!(p.message, hex::encode(msg));
            let sig: [u8; 666] = hex::decode(&p.signature).unwrap().try_into().unwrap();
            assert!(signature_valid(&prepared, &msg, &sig), "slot {slot}");
        }
        assert_eq!(metrics.windows_signed.load(Relaxed), 4);
    }

    #[tokio::test]
    async fn health_and_metrics_endpoints() {
        let m = Arc::new(Metrics::default());
        let url = serve(http_router(m.clone())).await;
        let get = |path: &'static str| {
            let url = url.clone();
            async move {
                let r = reqwest::get(format!("{url}{path}")).await.unwrap();
                (r.status().as_u16(), r.text().await.unwrap())
            }
        };
        assert_eq!(get("/health").await.0, 503);
        m.last_root_slot.store(5, Relaxed);
        m.last_root_unix_ms.store(now_ms(), Relaxed);
        assert_eq!(get("/health").await.0, 200);
        let (code, body) = get("/metrics").await;
        assert_eq!(code, 200);
        for name in [
            "last_root_slot 5",
            "windows_signed 0",
            "posts_ok 0",
            "posts_failed 0",
        ] {
            assert!(
                body.contains(&format!("afterglow_sidecar_{name}\n")),
                "{body}"
            );
        }
        m.last_root_unix_ms.store(1, Relaxed);
        assert_eq!(get("/health").await.0, 503);
    }
}
