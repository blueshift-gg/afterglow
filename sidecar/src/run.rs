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
use crate::source::{finalized, rooted};

/// How often the finalized tip is read.
const POLL_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(3)
};
/// `/health` reports unhealthy if no root arrived for this long.
pub const HEALTH_MAX_ROOT_AGE: Duration = Duration::from_secs(30);
/// `/health` reports unhealthy if checkpoints have waited this long on the
/// rooted check without one passing, while roots keep arriving.
pub const HEALTH_MAX_ROOTED_WAIT: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
pub struct Metrics {
    pub windows_signed: AtomicU64,
    pub posts_ok: AtomicU64,
    /// Attestations the coordinator permanently rejected (not retried).
    pub posts_rejected: AtomicU64,
    /// Attestations the coordinator found stale (`NotNewerThanLatest` or
    /// `TooOld`: already at or below its `Latest`, or too old to open). Not a
    /// failure: normal when re-posting after a coordinator restart.
    pub posts_stale: AtomicU64,
    /// Failed delivery attempts (each retry counts).
    pub posts_failed: AtomicU64,
    /// Attestations dropped because they became `SIDECAR_EXPIRY_SLOTS` (416)
    /// slots behind the finalized tip (`CANDIDATE_LIFETIME` less 32).
    pub posts_expired: AtomicU64,
    pub last_root_slot: AtomicU64,
    /// Unix time of the last root, milliseconds; 0 = none yet.
    pub last_root_unix_ms: AtomicU64,
    /// 1 while a BLS re-registration is pending on the vote's FalconKey.
    pub pending_reregister: AtomicU64,
    /// 1 while the vote's FalconKey holds another key than the one loaded.
    pub key_mismatch: AtomicU64,
    /// Attestations sent again after the coordinator restarted.
    pub reposts: AtomicU64,
    /// Polls whose checkpoints were held back by the rooted check.
    pub rooted_check_waits: AtomicU64,
    /// Unix ms since checkpoints have been waiting on the rooted check
    /// without one passing; 0 = none waiting.
    pub rooted_waiting_since_ms: AtomicU64,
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
                "posts_stale",
                "counter",
                "Attestations the coordinator found stale (not newer than Latest, or too old); benign.",
                &self.posts_stale,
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
                "Attestations dropped 416 slots behind the finalized tip (CANDIDATE_LIFETIME - 32).",
                &self.posts_expired,
            ),
            (
                "reposts",
                "counter",
                "Attestations re-posted after the coordinator restarted.",
                &self.reposts,
            ),
            (
                "rooted_check_waits",
                "counter",
                "Polls whose checkpoints waited on the rooted check.",
                &self.rooted_check_waits,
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

    /// Checkpoints are waiting on the rooted check.
    fn rooted_wait(&self) {
        self.rooted_check_waits.fetch_add(1, Relaxed);
        let _ = self
            .rooted_waiting_since_ms
            .compare_exchange(0, now_ms().max(1), Relaxed, Relaxed);
    }

    /// How long checkpoints have waited on the rooted check without one
    /// passing; `None` while none is waiting.
    fn rooted_wait_age(&self) -> Option<Duration> {
        let ms = self.rooted_waiting_since_ms.load(Relaxed);
        (ms != 0).then(|| Duration::from_millis(now_ms().saturating_sub(ms)))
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

/// One stretch of unbroken polling. Nothing at or below `baseline` is signed.
#[derive(Clone, Copy, Debug)]
struct Session {
    /// The newest finalized slot of the session's first successful poll.
    baseline: u64,
    /// The newest finalized slot whose closed windows are all handled.
    cursor: u64,
}

/// Poll the node's finalized tip forever: sign the checkpoint of each window
/// that closes, once, and hand it to the poster.
///
/// It signs only what it watched the node replay and root (spec 2.4, 6.1). A
/// session's first successful poll sets its baseline and signs nothing; any
/// failed poll ends the session, and the next one starts over. So windows
/// that closed while the sidecar was down, or before a snapshot-booted node
/// replayed past them, are never signed: their `SlotHashes` entries may come
/// from the snapshot's producer. Then each batch of checkpoints is signed
/// only once `getBlocks` lists every checkpoint block and closing block as
/// rooted; until then nothing is signed and the cursor stays put.
///
/// `mark` is the double-sign guard across restarts and forks: it is advanced
/// before each signature, and failing to write it ends the loop, as does a
/// node that is no longer on the signer's cluster. `tip` is the poster's
/// expiry clock, and `/health` goes stale while the tip stands still.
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
    let mut session: Option<Session> = None;
    tracing::info!(mark = ?mark.slot(), "newest slot signed before");
    loop {
        poll.tick().await;
        // In the background: a coordinator restart is noticed within a poll.
        poster.probe_boot_id();
        let (cursor, baseline) = match session {
            Some(s) => (Some(s.cursor), s.baseline),
            // The first poll of a session signs nothing.
            None => (None, u64::MAX),
        };
        let (newest, checkpoints) = match finalized(rpc, cursor, baseline).await {
            Ok(r) => r,
            Err(e) => {
                if session.take().is_some() {
                    tracing::warn!("reading finalized SlotHashes: {e:#}; starting a new session");
                } else {
                    tracing::warn!("reading finalized SlotHashes: {e:#}");
                }
                continue;
            }
        };
        if cursor.is_some_and(|c| newest <= c) {
            continue;
        }
        let checkpoints: Vec<_> = checkpoints
            .into_iter()
            .filter(|c| {
                let slot = c.attestation.slot;
                let old = expired(slot, newest);
                if old {
                    tracing::warn!(
                        slot,
                        newest,
                        "checkpoint already 416 slots behind the finalized tip; not signing"
                    );
                }
                !old
            })
            .collect();
        if session.is_none() || !checkpoints.is_empty() {
            // Another cluster's higher slots would raise `mark` past ours.
            match fetch_genesis_hash(rpc).await {
                Ok(g) => ensure!(g == signer.genesis, "`rpc` is now on another cluster"),
                Err(e) => {
                    tracing::warn!("checking the genesis hash: {e:#}; starting a new session");
                    session = None;
                    continue;
                }
            }
        }
        tip.send_replace(newest);
        metrics.last_root_slot.store(newest, Relaxed);
        metrics.last_root_unix_ms.store(now_ms(), Relaxed);
        let Some(s) = session.as_mut() else {
            tracing::info!(
                baseline = newest,
                "new session; signing windows closed after it"
            );
            session = Some(Session {
                baseline: newest,
                cursor: newest,
            });
            continue;
        };
        let slots: Vec<u64> = checkpoints
            .iter()
            .flat_map(|c| [c.attestation.slot, c.child])
            .collect();
        match rooted(rpc, &slots).await {
            Ok(true) => metrics.rooted_waiting_since_ms.store(0, Relaxed),
            Ok(false) => {
                metrics.rooted_wait();
                tracing::info!(?slots, "checkpoints not rooted by the node yet; waiting");
                continue;
            }
            Err(e) => {
                metrics.rooted_wait();
                tracing::warn!("checking the checkpoints are rooted: {e:#}");
                continue;
            }
        }
        s.cursor = newest;
        for c in checkpoints {
            let a = c.attestation;
            if !mark.advance(a.slot)? {
                // After a restart onto a fork, or behind the mark.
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
        // Roots arrive, but nothing gets past the rooted check: signing is stuck.
        Some(age) if age <= HEALTH_MAX_ROOT_AGE => match m.rooted_wait_age() {
            Some(wait) if wait >= HEALTH_MAX_ROOTED_WAIT => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("rooted check failing for {}s\n", wait.as_secs()),
            ),
            _ => (
                StatusCode::OK,
                format!("ok: last root slot {slot}, {}s ago\n", age.as_secs()),
            ),
        },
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
    use crate::testutil::{serve, wait_until, Node};
    use afterglow_client::quorum::signature_valid;
    use afterglow_core::api::{AttestationAccepted, AttestationPost, BootId};
    use afterglow_core::Attestation;
    use axum::{
        routing::{get, post},
        Json,
    };
    use solana_pubkey::Pubkey;
    use std::sync::Mutex;

    /// A sidecar wired to a mock coordinator that records every POST.
    struct Rig {
        signer: Signer,
        prepared: [u8; afterglow::PREPARED_LEN],
        mark: HighWater,
        poster: Poster,
        tip: watch::Sender<u64>,
        metrics: Arc<Metrics>,
        posts: Arc<Mutex<Vec<AttestationPost>>>,
        /// The mock coordinator's boot id: set it to "restart" it.
        boot: Arc<Mutex<String>>,
        dir: tempfile::TempDir,
    }

    const GENESIS: [u8; 32] = [0x6E; 32];

    async fn rig() -> Rig {
        let posts: Arc<Mutex<Vec<AttestationPost>>> = Default::default();
        let boot = Arc::new(Mutex::new("a".to_string()));
        let (p2, b2, b3) = (posts.clone(), boot.clone(), boot.clone());
        let app = Router::new()
            .route(
                "/v1/attestations",
                post(move |Json(p): Json<AttestationPost>| {
                    p2.lock().unwrap().push(p);
                    let body = AttestationAccepted {
                        signed_stake: 1,
                        total_stake: 2,
                        boot_id: b2.lock().unwrap().clone(),
                        lock_recommended: false,
                    };
                    async { (StatusCode::ACCEPTED, Json(body)) }
                }),
            )
            .route(
                "/v1/boot",
                get(move || {
                    let boot_id = b3.lock().unwrap().clone();
                    async { Json(BootId { boot_id }) }
                }),
            );
        let url = serve(app).await;
        let kp = FalconKeypair::generate();
        let prepared = kp.prepared().unwrap();
        let vote = Pubkey::new_unique();
        let signer = Signer {
            falcon_sk: kp.secret,
            vote,
            genesis: GENESIS,
        };
        let metrics = Arc::new(Metrics::default());
        let (tip, tip_rx) = watch::channel(0);
        let poster = Poster::new(&url, tip_rx, metrics.clone());
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        std::fs::write(&key, b"").unwrap();
        let mark = HighWater::load(&key, &vote).unwrap();
        Rig {
            signer,
            prepared,
            mark,
            poster,
            tip,
            metrics,
            posts,
            boot,
            dir,
        }
    }

    impl Rig {
        /// Run the loop against `rpc` until `script` finishes.
        async fn drive(&mut self, rpc: &str, script: impl std::future::Future<Output = ()>) {
            let Rig {
                signer,
                mark,
                poster,
                tip,
                metrics,
                ..
            } = self;
            tokio::select! {
                r = run_loop(rpc, signer, mark, poster, tip, metrics) => panic!("{r:?}"),
                _ = script => {}
            }
        }

        /// Release the mark, as a stopped sidecar does, and load it again
        /// beside `key` (which must exist).
        fn restart(&mut self, key: &str) {
            let spare = self.dir.path().join("spare.key");
            std::fs::write(&spare, b"").unwrap();
            let spare = HighWater::load(&spare, &Pubkey::new_unique()).unwrap();
            drop(std::mem::replace(&mut self.mark, spare));
            let key = self.dir.path().join(key);
            self.mark = HighWater::load(&key, &self.signer.vote).unwrap();
        }

        fn signed(&self) -> u64 {
            self.metrics.windows_signed.load(Relaxed)
        }

        /// The (slot, bank hash byte) of every POST so far, by slot, each
        /// checked against the signer's key.
        async fn posted(&self) -> Vec<(u64, u8)> {
            let n = self.signed() as usize;
            wait_until("posts", || async { self.posts.lock().unwrap().len() >= n }).await;
            let mut got = self.posts.lock().unwrap().clone();
            got.sort_by_key(|p| p.slot);
            got.iter()
                .map(|p| {
                    assert_eq!(p.vote, self.signer.vote.to_string());
                    let msg = hex::decode(&p.message).unwrap();
                    let bank_hash: [u8; 32] = msg[msg.len() - 32..].try_into().unwrap();
                    let a = Attestation {
                        slot: p.slot,
                        bank_hash,
                    };
                    let msg = a.message_bytes(&GENESIS);
                    assert_eq!(hex::encode(msg), p.message);
                    let sig: [u8; 666] = hex::decode(&p.signature).unwrap().try_into().unwrap();
                    assert!(
                        signature_valid(&self.prepared, &msg, &sig),
                        "slot {}",
                        p.slot
                    );
                    (p.slot, bank_hash[0])
                })
                .collect()
        }
    }

    /// Wait until `n` checkpoints were signed in all.
    async fn reaches(m: &Metrics, n: u64) {
        wait_until("signatures", || async {
            m.windows_signed.load(Relaxed) >= n
        })
        .await;
    }

    fn same(s: u64) -> [u8; 32] {
        [s as u8; 32]
    }

    #[tokio::test]
    async fn run_loop_signs_each_window_once() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        // Started inside window 0: signs 62 (63 and 64 have no block), 127
        // and 191.
        let node = Node::new(GENESIS, 10, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            reaches(&m, 3).await;
        })
        .await;
        // A second sidecar on the same key, or on a rotated one, is turned away.
        let vote = r.signer.vote;
        let key = r.dir.path().join("falcon.key");
        let rotated = r.dir.path().join("rotated.key");
        std::fs::write(&rotated, b"").unwrap();
        assert!(HighWater::load(&key, &vote).is_err());
        assert!(HighWater::load(&rotated, &vote).is_err());

        // Restarted after a rotation. A node on another cluster ends the loop
        // at its first poll, before the mark moves.
        r.restart("rotated.key");
        let wrong = Node::new([0; 32], 500, same).serve().await;
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            run_loop(
                &wrong,
                &r.signer,
                &mut r.mark,
                &mut r.poster,
                &r.tip,
                &r.metrics,
            ),
        )
        .await;
        ended.expect("kept running").unwrap_err();
        assert_eq!(r.mark.slot(), Some(191));

        // On a fork, with 255 closed while the sidecar was down: a new
        // session never signs what closed before it began, so only 319 is
        // new.
        let node = Node::new(GENESIS, 256, |s| [!(s as u8); 32]);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(330, Relaxed);
            reaches(&m, 4).await;
        })
        .await;

        assert_eq!(
            r.posted().await,
            [(62, 62), (127, 127), (191, 191), (319, !(319u64 as u8))],
            "exactly one POST per window"
        );
        assert_eq!(r.signed(), 4);
    }

    #[tokio::test]
    async fn boot_probe_reposts_without_waiting_for_next_post() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 10, same);
        let rpc = node.serve().await;
        let (posts, boot) = (r.posts.clone(), r.boot.clone());
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            reaches(&m, 3).await;
            wait_until("posts", || async { posts.lock().unwrap().len() == 3 }).await;
            // The coordinator restarts; no window closes from here on, so
            // no post of the sidecar's own would carry the new boot id.
            *boot.lock().unwrap() = "b".into();
            wait_until("re-posts", || async { posts.lock().unwrap().len() >= 6 }).await;
            node.polls_after(5).await;
        })
        .await;
        let posts = r.posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 6, "each kept post re-sent once");
        let mut first = posts[..3].to_vec();
        let mut again = posts[3..].to_vec();
        first.sort_by_key(|p| p.slot);
        again.sort_by_key(|p| p.slot);
        assert_eq!(first, again, "byte-identical re-posts");
        assert_eq!(r.signed(), 3, "nothing signed again");
        assert_eq!(m.reposts.load(Relaxed), 3);
    }

    #[tokio::test]
    async fn first_poll_signs_nothing() {
        let mut r = rig().await;
        let node = Node::new(GENESIS, 300, same);
        let rpc = node.serve().await;
        r.drive(&rpc, node.polls_after(4)).await;
        assert_eq!(r.signed(), 0);
        assert_eq!(r.mark.slot(), None);
        assert_eq!(r.metrics.last_root_slot.load(Relaxed), 300);
    }

    #[tokio::test]
    async fn baseline_skips_checkpoints_at_or_below_first_poll() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 130, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            // The finalized chain now runs 127 -> 131 and 191 -> 193: 127 is
            // at or below the baseline (130), so its window is not signed.
            *node.missing.lock().unwrap() = vec![63, 64, 128, 129, 130, 192];
            node.tip.store(200, Relaxed);
            reaches(&m, 1).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(191, 191)]);
    }

    #[tokio::test]
    async fn failed_poll_starts_a_new_session() {
        let mut r = rig().await;
        let node = Node::new(GENESIS, 100, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.fail_poll.store(true, Relaxed);
            node.polls_after(1).await;
            node.tip.store(400, Relaxed);
            node.fail_poll.store(false, Relaxed);
            node.polls_after(4).await;
        })
        .await;
        // 127 .. 383 closed after the first session's baseline, but the new
        // session's baseline is 400.
        assert_eq!(r.signed(), 0);
        assert_eq!(r.metrics.last_root_slot.load(Relaxed), 400);
    }

    #[tokio::test]
    async fn unrooted_child_waits() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 100, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            // 192 closes 191's window but is not rooted yet.
            node.rooted.store(191, Relaxed);
            node.tip.store(200, Relaxed);
            node.polls_after(3).await;
            assert_eq!(m.windows_signed.load(Relaxed), 0);
            assert!(node.block_calls.load(Relaxed) > 0);
            node.rooted.store(u64::MAX, Relaxed);
            reaches(&m, 2).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(127, 127), (191, 191)]);
    }

    #[tokio::test]
    async fn rooted_check_failure_signs_nothing() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 100, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.blocks.store(1, Relaxed);
            node.tip.store(200, Relaxed);
            node.polls_after(3).await;
            assert_eq!(m.windows_signed.load(Relaxed), 0, "getBlocks failed");
            node.blocks.store(2, Relaxed);
            node.polls_after(3).await;
            assert_eq!(m.windows_signed.load(Relaxed), 0, "getBlocks empty");
            // The cursor stayed put, so both windows are still signed.
            node.blocks.store(0, Relaxed);
            reaches(&m, 2).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(127, 127), (191, 191)]);
    }

    /// A Firedancer node, replayed from two recorded `SlotHashes` reads
    /// 136 slots apart (windows 319 and 383 close between them): the
    /// first poll sets the baseline, the second finds both checkpoints,
    /// and `getBlocks` answers 501 every time. Nothing is signed, the
    /// cursor stays put, and the waits count towards a red `/health`.
    #[tokio::test]
    async fn firedancer_node_signs_nothing() {
        use crate::testutil::{firedancer as fd, Recorded};
        let mut r = rig().await;
        let m = r.metrics.clone();
        r.signer.genesis = bs58::decode(fd::GENESIS_HASH_2)
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        let blocks = fd::status(fd::GET_BLOCKS_2_STATUS);
        assert_eq!(blocks, 501);
        let node = Recorded::new(&[
            ("getAccountInfo", 200, fd::SLOT_HASHES_A),
            ("getAccountInfo", 200, fd::SLOT_HASHES_B),
            ("getGenesisHash", 200, fd::GENESIS_2),
            ("getBlocks", blocks, b""),
        ]);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            wait_until("rooted checks", || async { node.calls("getBlocks") >= 3 }).await;
        })
        .await;
        assert_eq!(r.signed(), 0);
        assert!(m.rooted_check_waits.load(Relaxed) >= 3);
        assert_ne!(m.rooted_waiting_since_ms.load(Relaxed), 0);
        assert_eq!(m.last_root_slot.load(Relaxed), 417);
        // After a restart the node still answers with the newer read: the
        // new session's baseline is 417, so 319 and 383 are never signed
        // and not even checked again.
        r.restart("falcon.key");
        let (polls, checks) = (node.calls("getAccountInfo"), node.calls("getBlocks"));
        r.drive(&rpc, async {
            wait_until("polls", || async {
                node.calls("getAccountInfo") >= polls + 4
            })
            .await;
        })
        .await;
        assert_eq!(node.calls("getBlocks"), checks);
        assert_eq!(r.signed(), 0);
        assert!(r.posts.lock().unwrap().is_empty());
        assert_eq!(r.mark.slot(), None);
    }

    #[tokio::test]
    async fn restart_does_not_resign_marked_slot() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 100, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            reaches(&m, 2).await;
        })
        .await;
        // Restarted on a fork whose finalized tip is behind the mark: the new
        // session's baseline (150) is below 191, but the mark still refuses it.
        r.restart("falcon.key");
        assert_eq!(r.mark.slot(), Some(191));
        let node = Node::new(GENESIS, 150, |s| [!(s as u8); 32]);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            node.polls_after(4).await;
        })
        .await;
        assert_eq!(r.signed(), 2);
        assert_eq!(r.posted().await, [(127, 127), (191, 191)]);
    }

    #[tokio::test]
    async fn health_red_when_rooted_check_stuck() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let url = serve(http_router(m.clone())).await;
        let health = || {
            let url = url.clone();
            async move {
                let r = reqwest::get(format!("{url}/health")).await.unwrap();
                (r.status().as_u16(), r.text().await.unwrap())
            }
        };
        let node = Node::new(GENESIS, 100, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            // New finalized slots keep arriving, but 192 is never rooted.
            node.rooted.store(191, Relaxed);
            node.tip.store(200, Relaxed);
            node.polls_after(3).await;
            assert!(m.rooted_check_waits.load(Relaxed) >= 2);
            assert_ne!(m.rooted_waiting_since_ms.load(Relaxed), 0);
            // Waiting, but not for long yet.
            assert_eq!(health().await.0, 200);
            // Two minutes in.
            m.rooted_waiting_since_ms.store(
                now_ms() - HEALTH_MAX_ROOTED_WAIT.as_millis() as u64 - 1_000,
                Relaxed,
            );
            node.polls_after(1).await;
            let (code, body) = health().await;
            assert_eq!(code, 503, "{body}");
            assert!(body.contains("rooted check failing for 121s"), "{body}");
            let metrics = reqwest::get(format!("{url}/metrics"))
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(
                metrics.contains("afterglow_sidecar_rooted_check_waits "),
                "{metrics}"
            );
            // A pass clears it.
            node.rooted.store(u64::MAX, Relaxed);
            reaches(&m, 2).await;
            assert_eq!(m.rooted_waiting_since_ms.load(Relaxed), 0);
            assert_eq!(health().await.0, 200);
        })
        .await;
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
