//! The signing loop and its `/health` + `/metrics` endpoint.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use afterglow_core::CheckpointTracker;
use anyhow::{Context, Result};
use axum::{extract::State, http::StatusCode, routing::get, Router};
use tokio::sync::watch;

use crate::poster::{expired, Poster};
use crate::signer::{HighWater, Signer};
use crate::source::FooterSource;

/// `/health` reports unhealthy if no footer arrived for this long.
pub const HEALTH_MAX_FOOTER_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Metrics {
    pub footers_seen: AtomicU64,
    pub windows_signed: AtomicU64,
    pub posts_ok: AtomicU64,
    /// Attestations the server permanently rejected (not retried).
    pub posts_rejected: AtomicU64,
    /// Failed delivery attempts (each retry counts).
    pub posts_failed: AtomicU64,
    /// Attestations dropped because they became 640 slots old.
    pub posts_expired: AtomicU64,
    /// Windows whose checkpoint could not be determined (stream gaps,
    /// restarts, unknown certified block).
    pub windows_skipped: AtomicU64,
    pub last_footer_slot: AtomicU64,
    /// Unix time of the last footer, milliseconds; 0 = none yet.
    pub last_footer_unix_ms: AtomicU64,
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
                "footers_seen",
                "counter",
                "Finalized footers received.",
                &self.footers_seen,
            ),
            (
                "windows_signed",
                "counter",
                "Checkpoints signed.",
                &self.windows_signed,
            ),
            (
                "posts_ok",
                "counter",
                "Attestations accepted by the server.",
                &self.posts_ok,
            ),
            (
                "posts_rejected",
                "counter",
                "Attestations permanently rejected by the server.",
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
                "windows_skipped",
                "counter",
                "Windows with no determinable checkpoint.",
                &self.windows_skipped,
            ),
            (
                "last_footer_slot",
                "gauge",
                "Slot of the newest footer.",
                &self.last_footer_slot,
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

    fn footer_age(&self) -> Option<Duration> {
        let ms = self.last_footer_unix_ms.load(Relaxed);
        (ms != 0).then(|| Duration::from_millis(now_ms().saturating_sub(ms)))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Read footers forever: track checkpoints, sign each new one once and hand
/// it to the poster. `mark` is advanced first, and a slot at or below it is
/// never signed; failing to write it ends the loop. `tip` is advanced to the newest footer slot (the
/// poster's expiry clock). Returns only if the source fails.
pub async fn run_loop<S: FooterSource>(
    mut source: S,
    signer: &Signer,
    mark: &mut HighWater,
    poster: &mut Poster,
    tip: &watch::Sender<u64>,
    metrics: &Metrics,
) -> Result<()> {
    // Created at the first footer so a fresh start does not count every
    // window since genesis as skipped.
    let mut tracker: Option<CheckpointTracker> = None;
    loop {
        let f = source.next().await?;
        metrics.footers_seen.fetch_add(1, Relaxed);
        metrics.last_footer_unix_ms.store(now_ms(), Relaxed);
        tip.send_if_modified(|t| {
            let newer = f.slot > *t;
            if newer {
                *t = f.slot;
            }
            newer
        });
        let newest = *tip.borrow();
        metrics.last_footer_slot.store(newest, Relaxed);

        let t = tracker.get_or_insert_with(|| CheckpointTracker::new(f.slot));
        let checkpoints = t.push(f);
        metrics.windows_skipped.store(t.skipped(), Relaxed);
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
                tracing::warn!(slot = a.slot, "slot already signed; not signing again");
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
    let slot = m.last_footer_slot.load(Relaxed);
    match m.footer_age() {
        Some(age) if age <= HEALTH_MAX_FOOTER_AGE => (
            StatusCode::OK,
            format!("ok: last footer slot {slot}, {}s ago\n", age.as_secs()),
        ),
        Some(age) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("stale: last footer slot {slot}, {}s ago\n", age.as_secs()),
        ),
        None => (StatusCode::SERVICE_UNAVAILABLE, "no footers yet\n".into()),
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
    use afterglow_core::{Attestation, FinalizedFooter};
    use axum::{routing::post, Json};
    use solana_pubkey::Pubkey;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Yields the given footers, then fails (ending the loop).
    struct FakeSource(VecDeque<FinalizedFooter>);

    impl FooterSource for FakeSource {
        async fn next(&mut self) -> Result<FinalizedFooter> {
            self.0.pop_front().context("fake source exhausted")
        }
    }

    fn bank_hash(slot: u64) -> [u8; 32] {
        let mut h = [0xB0; 32];
        h[..8].copy_from_slice(&slot.to_le_bytes());
        h
    }

    fn block_id(slot: u64) -> [u8; 32] {
        let mut h = [0x1D; 32];
        h[..8].copy_from_slice(&slot.to_le_bytes());
        h
    }

    /// A linear chain `first..=last` where block `64k` records the
    /// certificate for `64k - 1`.
    fn chain(first: u64, last: u64) -> Vec<FinalizedFooter> {
        (first..=last)
            .map(|s| FinalizedFooter {
                slot: s,
                parent_slot: s.saturating_sub(1),
                bank_hash: bank_hash(s),
                cert: (s > 0 && s % 64 == 0).then(|| (s - 1, block_id(s - 1))),
            })
            .collect()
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

        // Windows 0..=2 (checkpoints 63, 127, 191), with the recording
        // blocks replayed (duplicates must not re-sign).
        let mut footers = chain(0, 64 * 3 + 10);
        let replays: Vec<_> = footers
            .iter()
            .filter(|f| f.cert.is_some())
            .copied()
            .collect();
        for r in replays {
            let at = footers.iter().position(|f| f.slot == r.slot).unwrap();
            footers.insert(at + 1, r);
        }
        let n = footers.len() as u64;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        std::fs::write(&key, b"").unwrap();
        let mut mark = HighWater::load(&key, &signer.vote).unwrap();
        let err = run_loop(
            FakeSource(footers.into()),
            &signer,
            &mut mark,
            &mut poster,
            &tip_tx,
            &metrics,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exhausted"));

        wait_until("3 posts", || async { metrics.posts_ok.load(Relaxed) >= 3 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = posts.lock().unwrap().clone();
        assert_eq!(got.len(), 3, "exactly one POST per window");
        let mut slots: Vec<u64> = got.iter().map(|p| p.slot).collect();
        slots.sort();
        assert_eq!(slots, vec![63, 127, 191]);
        for p in &got {
            assert_eq!(p.vote, vote.to_string());
            let msg: [u8; 126] = hex::decode(&p.message).unwrap().try_into().unwrap();
            let want = Attestation {
                slot: p.slot,
                block_id: block_id(p.slot),
                bank_hash: bank_hash(p.slot),
            };
            assert_eq!(msg, want.message_bytes(&genesis));
            let sig: [u8; 666] = hex::decode(&p.signature).unwrap().try_into().unwrap();
            assert!(signature_valid(&prepared, &msg, &sig), "slot {}", p.slot);
        }
        assert_eq!(metrics.footers_seen.load(Relaxed), n);
        assert_eq!(metrics.windows_signed.load(Relaxed), 3);
        assert_eq!(metrics.windows_skipped.load(Relaxed), 0);
        assert_eq!(metrics.last_footer_slot.load(Relaxed), 64 * 3 + 10);

        // A second sidecar on the same key is turned away.
        assert!(HighWater::load(&key, &signer.vote).is_err());
        drop(mark);
        // After a restart the same chain, or another block at a slot it
        // signed, is not signed again: the mark on disk remembers.
        let mut mark = HighWater::load(&key, &signer.vote).unwrap();
        let mut again = chain(0, 64 * 3 + 10);
        again.iter_mut().for_each(|f| f.bank_hash[31] ^= 1);
        let _ = run_loop(
            FakeSource(again.into()),
            &signer,
            &mut mark,
            &mut poster,
            &tip_tx,
            &metrics,
        )
        .await;
        assert_eq!(metrics.windows_signed.load(Relaxed), 3);
    }

    #[tokio::test]
    async fn run_loop_does_not_sign_stale_checkpoints() {
        let metrics = Arc::new(Metrics::default());
        let (tip_tx, tip_rx) = watch::channel(0);
        // Nothing listens here; no post may even be attempted.
        let mut poster = Poster::new("http://127.0.0.1:9", tip_rx, metrics.clone());
        let signer = Signer {
            falcon_sk: FalconKeypair::generate().secret,
            vote: Pubkey::new_unique(),
            genesis: [0; 32],
        };
        tip_tx.send(10_000).unwrap(); // e.g. a newer footer was seen before
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        std::fs::write(&key, b"").unwrap();
        let mut mark = HighWater::load(&key, &signer.vote).unwrap();
        let _ = run_loop(
            FakeSource(chain(0, 70).into()),
            &signer,
            &mut mark,
            &mut poster,
            &tip_tx,
            &metrics,
        )
        .await;
        assert_eq!(metrics.windows_signed.load(Relaxed), 0);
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
        m.footers_seen.store(5, Relaxed);
        m.last_footer_unix_ms.store(now_ms(), Relaxed);
        assert_eq!(get("/health").await.0, 200);
        let (code, body) = get("/metrics").await;
        assert_eq!(code, 200);
        for name in [
            "footers_seen 5",
            "windows_signed 0",
            "posts_ok 0",
            "posts_failed 0",
            "windows_skipped 0",
        ] {
            assert!(
                body.contains(&format!("afterglow_sidecar_{name}\n")),
                "{body}"
            );
        }
        m.last_footer_unix_ms.store(1, Relaxed);
        assert_eq!(get("/health").await.0, 503);
    }
}
