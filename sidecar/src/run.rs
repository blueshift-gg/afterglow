//! The signing loop and its `/health` + `/metrics` endpoint.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use axum::{extract::State, http::StatusCode, routing::get, Router};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use tokio::signal::unix::{signal, SignalKind};

use crate::cadence::CadenceHandle;
use crate::config::{parse_hash, Client, Config};
use crate::poster::{expired, Poster};
use crate::signer::{FalconKeypair, HighWater, Signer};
use crate::source::CheckpointSource;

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
/// `/health` reports unhealthy once the finalized tip is this many slots (ten
/// windows) past the last signature, or past the first root if there is none:
/// polls that keep failing in between, or a slot record ahead of the chain,
/// leave the roots fresh while no window is ever signed.
pub const HEALTH_MAX_UNSIGNED_SLOTS: u64 = 640;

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
    /// The tip when a checkpoint was last signed, or at the first root; 0 =
    /// no root yet.
    pub signed_at_slot: AtomicU64,
    /// Sessions started: each failed poll ends one.
    pub sessions: AtomicU64,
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
    /// 1 while the checkpoint source is down (`firedancer`: no tap attached).
    pub source_down: AtomicU64,
    /// `firedancer`: taps started.
    pub fd_tap_starts: AtomicU64,
    /// `firedancer`: tap sessions ended (gap, exit, bad record, mismatch).
    pub fd_session_resets: AtomicU64,
    /// `firedancer`: roots whose bank hash differed from their replayed one.
    pub fd_bank_hash_mismatches: AtomicU64,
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
                "sessions",
                "counter",
                "Signing sessions started; one that keeps rising means polls keep failing.",
                &self.sessions,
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
                "fd_tap_starts",
                "counter",
                "Firedancer taps started.",
                &self.fd_tap_starts,
            ),
            (
                "fd_session_resets",
                "counter",
                "Firedancer tap sessions ended (gap, tap exit, bad record, bank hash mismatch).",
                &self.fd_session_resets,
            ),
            (
                "fd_bank_hash_mismatches",
                "counter",
                "Firedancer roots whose bank hash differed from the replayed block's; never signed.",
                &self.fd_bank_hash_mismatches,
            ),
            (
                "source_down",
                "gauge",
                "1 while the checkpoint source is down (firedancer: no tap attached).",
                &self.source_down,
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

/// Poll the node's rooted tip forever: sign the checkpoint of each window
/// that closes, once, and hand it to the poster.
///
/// It signs only what it watched the node replay and root (spec 2.4, 6.1). A
/// session's first successful poll sets its baseline and signs nothing; any
/// failed poll ends the session, and the next one starts over. So windows
/// that were final while the sidecar was down, or before a snapshot-booted node
/// replayed past them, are never signed: their `SlotHashes` entries may come
/// from the snapshot's producer. Then each batch of checkpoints is signed
/// only once the source confirms every checkpoint block and the block after it is
/// rooted (`agave`: `getBlocks`; `firedancer`: rooted by construction); until
/// then nothing is signed and the cursor stays put.
///
/// `mark` is the double-sign guard across restarts and forks: it is advanced
/// before each signature, and failing to write it ends the loop, as does a
/// node that is no longer on the signer's cluster. `tip` is the poster's
/// expiry clock, and `/health` goes stale while the tip stands still.
///
/// Windows are those of the coordinator's `cadence`, read at every poll and
/// fetched again at the start of each session. Until one is known nothing
/// is read or signed.
///
/// When `poster` is `None` (`--dry-run`), no requests are sent to the
/// coordinator and `mark` is an in-memory guard: each poll logs the tip read
/// and each checkpoint that would be signed and posted.
pub async fn run_loop<S: CheckpointSource>(
    source: &mut S,
    signer: &Signer,
    mark: &mut HighWater,
    mut poster: Option<&mut Poster>,
    tip: &watch::Sender<u64>,
    metrics: &Metrics,
    cadence: &mut CadenceHandle,
) -> Result<()> {
    let dry_run = poster.is_none();
    let mut poll = tokio::time::interval(POLL_EVERY);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut session: Option<Session> = None;
    let mut waiting_logged = false;
    tracing::info!(mark = ?mark.slot(), dry_run, "newest slot signed before");
    loop {
        poll.tick().await;
        // In the background: a coordinator restart is noticed within a poll.
        if let Some(p) = poster.as_deref() {
            p.probe_boot_id();
        }
        let Some(cad) = *cadence.rx.borrow_and_update() else {
            if !std::mem::replace(&mut waiting_logged, true) {
                tracing::info!("waiting for the coordinator's cadence (GET /v1/cadence)");
            }
            continue;
        };
        let (cursor, baseline) = match session {
            Some(s) => (Some(s.cursor), s.baseline),
            // The first poll of a session signs nothing.
            None => (None, u64::MAX),
        };
        let (newest, checkpoints) = match source.finalized(cursor, baseline, &cad).await {
            Ok(r) => r,
            Err(e) => {
                // A wait the source logged once already is not logged per poll.
                let quiet = crate::source::is_waiting(&e);
                if session.take().is_some() {
                    if !quiet {
                        tracing::warn!(
                            "reading finalized checkpoints: {e:#}; starting a new session"
                        );
                    }
                } else if !quiet {
                    tracing::warn!("reading finalized checkpoints: {e:#}");
                }
                continue;
            }
        };
        if cursor.is_some_and(|c| newest <= c) {
            continue;
        }
        if dry_run {
            tracing::info!(
                newest_root = newest,
                candidates = checkpoints.len(),
                "dry-run: finalized tip advanced"
            );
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
            match source.genesis_hash().await {
                Ok(g) => ensure!(g == signer.genesis, "the node is now on another cluster"),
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
        let _ = metrics
            .signed_at_slot
            .compare_exchange(0, newest, Relaxed, Relaxed);
        let Some(s) = session.as_mut() else {
            metrics.sessions.fetch_add(1, Relaxed);
            // The coordinator may have changed its cadence while we were away.
            cadence.refresh.notify_one();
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
        match source.rooted(&slots).await {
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
            if !mark.advance(a.slot, &cad)? {
                // After a restart onto a fork, or behind the mark.
                tracing::info!(slot = a.slot, "window already signed; not signing again");
                continue;
            }
            let post = signer.sign(&a);
            metrics.windows_signed.fetch_add(1, Relaxed);
            metrics.signed_at_slot.store(newest, Relaxed);
            if let Some(p) = poster.as_deref_mut() {
                tracing::info!(slot = a.slot, "signed checkpoint");
                p.post(post);
            } else {
                tracing::info!(
                    slot = a.slot,
                    closing_child = c.child,
                    bank_hash = %bs58::encode(a.bank_hash).into_string(),
                    vote = %post.vote,
                    message = %post.message,
                    "dry-run: would sign and post checkpoint attestation"
                );
            }
        }
    }
}

/// How often `run` looks at its own FalconKey.
const KEY_CHECK_EVERY: Duration = Duration::from_secs(60);

/// `run`: sign and post checkpoints from the source `source` builds, until
/// SIGTERM or Ctrl-C. `client` names the binary in logs and hints.
///
/// With `dry_run`: takes no file locks, never writes `<vote>.slot` or
/// `<vote>.posts.json`, binds no metrics port, and sends no attestations to
/// the coordinator—only logs events and the checkpoints it would sign.
pub async fn run<S, F>(cfg: Config, client: Client, dry_run: bool, source: F) -> Result<()>
where
    S: CheckpointSource,
    F: FnOnce(Arc<Metrics>) -> Result<S>,
{
    tracing::info!("{} {}", client.binary(), crate::VERSION);
    let vote = cfg.vote_pubkey()?;
    let falcon = FalconKeypair::load(&cfg.falcon_key)?;
    let genesis = parse_hash(&cfg.genesis_hash)?;
    // Unreachable is no reason to stop: the source checks the genesis hash
    // itself before anything is signed, and for `firedancer` the RPC serves
    // only the FalconKey alarm, which checks it again below.
    let mut rpc_checked = false;
    if let Some(rpc) = &cfg.rpc {
        match crate::commands::fetch_genesis_hash(rpc).await {
            Ok(g) => {
                anyhow::ensure!(
                    g == genesis,
                    "`rpc` is on another cluster than `genesis_hash`"
                );
                rpc_checked = true;
            }
            Err(e) => tracing::warn!("`rpc`: fetching the genesis hash: {e:#}; will retry"),
        }
    }
    let registered = falcon.prepared()?;
    let mut mark = if dry_run {
        HighWater::dry_run(&cfg.falcon_key, &vote)?
    } else {
        HighWater::load(&cfg.falcon_key, &vote)?
    };
    let signer = Signer {
        falcon_sk: falcon.secret,
        vote,
        genesis,
    };
    let metrics = Arc::new(Metrics::default());
    let mut source = source(metrics.clone())?;
    if !dry_run {
        serve_http(cfg.metrics_bind, metrics.clone()).await?;
    }
    if let Some(rpc) = cfg.rpc.clone() {
        let metrics = metrics.clone();
        tokio::spawn(async move {
            loop {
                if !rpc_checked {
                    match crate::commands::fetch_genesis_hash(&rpc).await {
                        Ok(g) if g == genesis => rpc_checked = true,
                        Ok(_) => tracing::error!(
                            "`rpc` is on another cluster than `genesis_hash`: the FalconKey \
                             alarm is off"
                        ),
                        Err(e) => tracing::warn!("`rpc`: fetching the genesis hash: {e:#}"),
                    }
                    if !rpc_checked {
                        tokio::time::sleep(KEY_CHECK_EVERY).await;
                        continue;
                    }
                }
                // A stalled connection must not end the checks for good.
                if tokio::time::timeout(
                    KEY_CHECK_EVERY,
                    check_key(&rpc, &vote, &registered, &metrics),
                )
                .await
                .is_err()
                {
                    tracing::warn!("checking the FalconKey: timed out");
                }
                tokio::time::sleep(KEY_CHECK_EVERY).await;
            }
        });
    } else {
        tracing::warn!(
            "no `rpc`: the FalconKey alarm (pending re-registration, key mismatch) is off"
        );
    }
    let (tip_tx, tip_rx) = watch::channel(0u64);
    let mut cadence = if dry_run {
        // Use the coordinator's cadence if reachable; fall back to default 64
        // so dry-run still works offline without a reachable coordinator.
        let client_http = reqwest::Client::new();
        let initial = match crate::cadence::fetch(&client_http, &cfg.coordinator).await {
            Ok(c) => {
                tracing::info!(modulo = c.modulo, "dry-run: fetched checkpoint cadence");
                c
            }
            Err(e) => {
                let c = afterglow_core::Cadence::DEFAULT;
                tracing::warn!(
                    modulo = c.modulo,
                    "dry-run: fetching cadence failed ({e:#}); using default"
                );
                c
            }
        };
        CadenceHandle::fixed(initial)
    } else {
        CadenceHandle::spawn(reqwest::Client::new(), cfg.coordinator.clone())
    };
    let mut poster = if dry_run {
        tracing::info!(
            %vote,
            "{} running in --dry-run mode (no locks, disk writes, or attestation posts)",
            client.binary()
        );
        None
    } else {
        let lock_command = format!(
            "{} disable-bls-recovery --key {} --vote {vote} --coordinator {} --rpc <RPC URL>",
            client.binary(),
            cfg.falcon_key.display(),
            cfg.coordinator
        );
        // Beside the slot record (`<vote>.slot`), so a restart can still re-post
        // what it signed before.
        let store = cfg.falcon_key.with_file_name(format!("{vote}.posts.json"));
        let mut p = Poster::new(&cfg.coordinator, tip_rx, metrics.clone())
            .with_lock_command(lock_command)
            .with_restart_notify(cadence.refresh.clone())
            .with_store(store);
        // What was still retrying when the last run ended goes out again now,
        // whether or not the coordinator restarted.
        p.redeliver_kept();
        tracing::info!(%vote, coordinator = %cfg.coordinator, "{} running", client.binary());
        Some(p)
    };

    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let result = tokio::select! {
        r = run_loop(&mut source, &signer, &mut mark, poster.as_mut(), &tip_tx, &metrics, &mut cadence) => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = term.recv() => Ok(()),
    };
    tracing::info!("shutting down");
    result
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
    if m.source_down.load(Relaxed) == 1 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "checkpoint source down (Firedancer tap not attached)\n".into(),
        );
    }
    let unsigned = match m.signed_at_slot.load(Relaxed) {
        0 => 0,
        at => slot.saturating_sub(at),
    };
    match m.root_age() {
        // Roots arrive, but nothing gets past the rooted check: signing is stuck.
        Some(age) if age <= HEALTH_MAX_ROOT_AGE => match m.rooted_wait_age() {
            Some(wait) if wait >= HEALTH_MAX_ROOTED_WAIT => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("rooted check failing for {}s\n", wait.as_secs()),
            ),
            _ if unsigned > HEALTH_MAX_UNSIGNED_SLOTS => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "nothing signed for {unsigned} slots: polls keep failing, or the slot \
                     record is ahead of the chain (see the log)\n"
                ),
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
        cadence: CadenceHandle,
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
            cadence: CadenceHandle::fixed(afterglow_core::Cadence::DEFAULT),
        }
    }

    impl Rig {
        /// Run the loop against `rpc` until `script` finishes.
        async fn drive(&mut self, rpc: &str, script: impl std::future::Future<Output = ()>) {
            let mut agave = crate::source::agave::Agave { rpc: rpc.into() };
            self.drive_source(&mut agave, script).await
        }

        /// Run the loop on `source` until `script` finishes.
        async fn drive_source<S: CheckpointSource>(
            &mut self,
            source: &mut S,
            script: impl std::future::Future<Output = ()>,
        ) {
            let Rig {
                signer,
                mark,
                poster,
                tip,
                metrics,
                cadence,
                ..
            } = self;
            tokio::select! {
                r = run_loop(source, signer, mark, Some(poster), tip, metrics, cadence) => panic!("{r:?}"),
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
            // Seen once in ~4 full-workspace runs on macOS: the released
            // lock still briefly held ("in use"). Retry for up to 5 s; a
            // lock that stays held still fails.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            self.mark = loop {
                match HighWater::load(&key, &self.signer.vote) {
                    Ok(m) => break m,
                    Err(e) if std::time::Instant::now() < deadline => {
                        assert!(format!("{e:#}").contains("in use"), "{e:#}");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => panic!("{e:#}"),
                }
            };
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
        // Started inside window 0: signs 128 and 192 (64 has no block, so
        // its window has no checkpoint).
        let node = Node::new(GENESIS, 10, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            reaches(&m, 2).await;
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
                &mut crate::source::agave::Agave { rpc: wrong },
                &r.signer,
                &mut r.mark,
                Some(&mut r.poster),
                &r.tip,
                &r.metrics,
                &mut r.cadence,
            ),
        )
        .await;
        ended.expect("kept running").unwrap_err();
        assert_eq!(r.mark.slot(), Some(192));

        // On a fork, with 256 final while the sidecar was down: a new
        // session never signs what was final before it began, so only 320
        // is new.
        let node = Node::new(GENESIS, 256, |s| [!(s as u8); 32]);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(330, Relaxed);
            reaches(&m, 3).await;
        })
        .await;

        assert_eq!(
            r.posted().await,
            [(128, 128), (192, 192), (320, !(320u64 as u8))],
            "exactly one POST per checkpoint"
        );
        assert_eq!(r.signed(), 3);
    }

    /// The coordinator's modulo, not 64: under 128 only 128 and 256 are
    /// checkpoints (not 192).
    #[tokio::test]
    async fn signs_on_a_non_64_cadence() {
        let mut r = rig().await;
        r.cadence = CadenceHandle::fixed(afterglow_core::Cadence { modulo: 128 });
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 10, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(300, Relaxed);
            reaches(&m, 2).await;
        })
        .await;
        assert_eq!(r.posted().await, [(128, 128), (256, 256u64 as u8)]);
    }

    /// Until the coordinator's cadence is known nothing is read or signed;
    /// once it is, a session starts and signs what is final after it.
    #[tokio::test]
    async fn signs_nothing_until_a_cadence_is_known() {
        let mut r = rig().await;
        let (tx, rx) = watch::channel(None);
        let refresh = r.cadence.refresh.clone();
        r.cadence = CadenceHandle { rx, refresh };
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 10, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            tokio::time::sleep(POLL_EVERY * 4).await;
            node.tip.store(200, Relaxed);
            tokio::time::sleep(POLL_EVERY * 4).await;
            assert_eq!(node.polls.load(Relaxed), 0, "no poll without a cadence");
            assert_eq!(m.windows_signed.load(Relaxed), 0);
            tx.send(Some(afterglow_core::Cadence::DEFAULT)).unwrap();
            node.polls_after(1).await;
            node.tip.store(330, Relaxed);
            reaches(&m, 2).await;
        })
        .await;
        assert_eq!(r.posted().await, [(256, 256u64 as u8), (320, 320u64 as u8)]);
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
            reaches(&m, 2).await;
            wait_until("posts", || async { posts.lock().unwrap().len() == 2 }).await;
            // The coordinator restarts; no checkpoint is final from here on,
            // so no post of the sidecar's own would carry the new boot id.
            *boot.lock().unwrap() = "b".into();
            wait_until("re-posts", || async { posts.lock().unwrap().len() >= 4 }).await;
            node.polls_after(5).await;
        })
        .await;
        let posts = r.posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 4, "each kept post re-sent once");
        let mut first = posts[..2].to_vec();
        let mut again = posts[2..].to_vec();
        first.sort_by_key(|p| p.slot);
        again.sort_by_key(|p| p.slot);
        assert_eq!(first, again, "byte-identical re-posts");
        assert_eq!(r.signed(), 2, "nothing signed again");
        assert_eq!(m.reposts.load(Relaxed), 2);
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
            // The finalized chain now runs 128 -> 131: 128 is at or below
            // the baseline (130), so it is not signed though 131 is after it.
            *node.missing.lock().unwrap() = vec![129, 130];
            node.tip.store(200, Relaxed);
            reaches(&m, 1).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(192, 192)]);
    }

    /// A bank's `SlotHashes` ends at its parent: on the first poll of a node
    /// booted from a snapshot at 320 (a checkpoint), the newest entry is 319.
    /// 320's hash is the snapshot producer's, so it is never signed.
    #[tokio::test]
    async fn snapshot_block_is_never_signed() {
        let mut r = rig().await;
        let m = r.metrics.clone();
        let node = Node::new(GENESIS, 319, same);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(321, Relaxed);
            node.polls_after(3).await;
            node.tip.store(390, Relaxed);
            reaches(&m, 1).await;
        })
        .await;
        assert_eq!(r.posted().await, [(384, 384u64 as u8)]);
    }

    /// Roots keep coming but nothing is ever signed: `/health` goes red.
    #[tokio::test]
    async fn health_red_when_nothing_is_signed() {
        let mut r = rig().await;
        // A slot record from another cluster, far ahead of this one.
        assert!(r
            .mark
            .advance(1_000_000, &afterglow_core::Cadence::DEFAULT)
            .unwrap());
        let url = serve(http_router(r.metrics.clone())).await;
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
            node.polls_after(2).await;
            for tip in [400, 700] {
                node.tip.store(tip, Relaxed);
                node.polls_after(3).await;
                assert_eq!(health().await.0, 200, "tip {tip}");
            }
            node.tip.store(800, Relaxed);
            node.polls_after(3).await;
            let (code, body) = health().await;
            assert_eq!(code, 503, "{body}");
            assert!(body.contains("nothing signed for 700 slots"), "{body}");
        })
        .await;
        assert_eq!(r.signed(), 0);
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
            // 193 follows the checkpoint 192 but is not rooted yet.
            node.rooted.store(192, Relaxed);
            node.tip.store(200, Relaxed);
            node.polls_after(3).await;
            assert_eq!(m.windows_signed.load(Relaxed), 0);
            assert!(node.block_calls.load(Relaxed) > 0);
            node.rooted.store(u64::MAX, Relaxed);
            reaches(&m, 2).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(128, 128), (192, 192)]);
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
            // The cursor stayed put, so both checkpoints are still signed.
            node.blocks.store(0, Relaxed);
            reaches(&m, 2).await;
            node.polls_after(3).await;
        })
        .await;
        assert_eq!(r.posted().await, [(128, 128), (192, 192)]);
    }

    /// A Firedancer node, replayed from two recorded `SlotHashes` reads
    /// 136 slots apart (two checkpoints fall between them): the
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
            // Not the node's own count: that rises before the answer is handled.
            wait_until("rooted checks", || async {
                m.rooted_check_waits.load(Relaxed) >= 3
            })
            .await;
        })
        .await;
        assert_eq!(r.signed(), 0);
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
        // session's baseline (150) is below 192, but the mark still refuses it.
        r.restart("falcon.key");
        assert_eq!(r.mark.slot(), Some(192));
        let node = Node::new(GENESIS, 150, |s| [!(s as u8); 32]);
        let rpc = node.serve().await;
        r.drive(&rpc, async {
            node.polls_after(1).await;
            node.tip.store(200, Relaxed);
            node.polls_after(4).await;
        })
        .await;
        assert_eq!(r.signed(), 2);
        assert_eq!(r.posted().await, [(128, 128), (192, 192)]);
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
        // Fresh roots, but the Firedancer tap is down.
        m.last_root_unix_ms.store(now_ms(), Relaxed);
        m.source_down.store(1, Relaxed);
        let (code, body) = get("/health").await;
        assert_eq!(code, 503, "{body}");
        assert!(body.contains("tap"), "{body}");
        assert!(get("/metrics")
            .await
            .1
            .contains("afterglow_sidecar_source_down 1\n"));
    }

    mod firedancer {
        //! The signing loop on the `firedancer` adapter, fed by a fake tap.
        use super::*;
        use crate::source::firedancer::tests::{bank, completed, hello, id, root, run_of, Taps};
        use crate::source::tap::Record;

        async fn waits_for_root(m: &Metrics, slot: u64) {
            wait_until("root", || async { m.last_root_slot.load(Relaxed) >= slot }).await;
        }
        async fn waits_for_reset(m: &Metrics, n: u64) {
            wait_until("reset", || async { m.fd_session_resets.load(Relaxed) >= n }).await;
        }

        #[tokio::test]
        async fn fd_first_root_sets_baseline_nothing_signed() {
            let mut r = rig().await;
            let m = r.metrics.clone();
            let taps = Taps::default();
            let mut fd = taps.source(m.clone());
            r.drive_source(&mut fd, async {
                wait_until("tap", || async { taps.count() == 1 }).await;
                // Checkpoints 64, 128 and 192 were final before the first
                // root seen.
                taps.send([hello()]);
                taps.send(run_of(1, 200));
                taps.send([root(200)]);
                waits_for_root(&m, 200).await;
                tokio::time::sleep(POLL_EVERY * 4).await;
                assert_eq!(m.windows_signed.load(Relaxed), 0);
                assert_eq!(m.source_down.load(Relaxed), 0);
                taps.send(run_of(201, 260));
                taps.send([root(260)]);
                reaches(&m, 1).await;
                tokio::time::sleep(POLL_EVERY * 4).await;
            })
            .await;
            assert_eq!(r.posted().await, [(256, 0)]);
        }

        #[tokio::test]
        async fn fd_gap_ends_session_and_rebaselines() {
            let mut r = rig().await;
            let m = r.metrics.clone();
            let taps = Taps::default();
            let mut fd = taps.source(m.clone());
            r.drive_source(&mut fd, async {
                wait_until("tap", || async { taps.count() == 1 }).await;
                taps.send([hello()]);
                taps.send(run_of(1, 200));
                taps.send([root(200)]);
                waits_for_root(&m, 200).await;
                taps.send(run_of(201, 260));
                taps.send([root(260)]);
                reaches(&m, 1).await;
                // Overrun: what the tap missed is unknown, so start over.
                taps.send(run_of(261, 330));
                taps.send([Record::Gap {
                    expected_seq: 7,
                    found_seq: 70_000,
                }]);
                waits_for_reset(&m, 1).await;
                wait_until("new tap", || async { taps.count() == 2 }).await;
                // 320 was final before the new tap's first root: not signed.
                taps.send([hello()]);
                taps.send(run_of(300, 330));
                taps.send([root(330)]);
                waits_for_root(&m, 330).await;
                taps.send(run_of(331, 400));
                taps.send([root(400)]);
                reaches(&m, 2).await;
                tokio::time::sleep(POLL_EVERY * 4).await;
            })
            .await;
            assert_eq!(r.posted().await, [(256, 0), (384, (384 % 256) as u8)]);
        }

        #[tokio::test]
        async fn fd_root_bank_hash_mismatch_never_signs() {
            let mut r = rig().await;
            let m = r.metrics.clone();
            let taps = Taps::default();
            let mut fd = taps.source(m.clone());
            r.drive_source(&mut fd, async {
                wait_until("tap", || async { taps.count() == 1 }).await;
                taps.send([hello()]);
                taps.send(run_of(1, 200));
                taps.send([root(200)]);
                waits_for_root(&m, 200).await;
                // Window 255 closes, but the root's bank hash is not the
                // one replay reported for that block.
                taps.send(run_of(201, 260));
                taps.send([Record::RootAdvanced {
                    slot: 260,
                    block_id: id(260, 0),
                    bank_hash: bank(260, 9),
                }]);
                waits_for_reset(&m, 1).await;
                assert_eq!(m.fd_bank_hash_mismatches.load(Relaxed), 1);
                // The new tap's first root is a new baseline: 255 stays unsigned.
                wait_until("new tap", || async { taps.count() == 2 }).await;
                taps.send([hello(), completed(270, 269), root(270)]);
                waits_for_root(&m, 270).await;
                tokio::time::sleep(POLL_EVERY * 4).await;
            })
            .await;
            assert_eq!(r.signed(), 0);
        }

        /// Log lines, captured.
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);

        thread_local! {
            static CAPTURE: std::cell::RefCell<Option<Captured>> = const { std::cell::RefCell::new(None) };
        }

        /// Writes to this thread's capture, if any.
        struct ThreadWriter;
        impl std::io::Write for ThreadWriter {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                CAPTURE.with(|c| {
                    if let Some(c) = c.borrow().as_ref() {
                        c.0.lock().unwrap().extend_from_slice(b);
                    }
                });
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// Captures what this thread logs from now on. One global subscriber
        /// for the whole test binary: a thread-scoped one can miss events
        /// whose callsite interest another test thread cached first.
        fn capture() -> Captured {
            static INIT: std::sync::Once = std::sync::Once::new();
            INIT.call_once(|| {
                let _ = tracing::subscriber::set_global_default(
                    tracing_subscriber::fmt()
                        .with_ansi(false)
                        .with_writer(|| ThreadWriter)
                        .finish(),
                );
            });
            let c = Captured::default();
            CAPTURE.with(|t| *t.borrow_mut() = Some(c.clone()));
            c
        }

        /// While the loop waits out a tap's restart backoff it polls many
        /// times; the wait is logged once, not on every poll.
        #[tokio::test]
        async fn tap_backoff_logged_once_per_wait() {
            let logs = capture();
            let mut r = rig().await;
            let m = r.metrics.clone();
            let taps = Taps::default();
            let wait = Duration::from_millis(800);
            let mut fd = taps.source(m.clone()).with_backoff(wait, wait);
            r.drive_source(&mut fd, async {
                wait_until("tap", || async { taps.count() == 1 }).await;
                taps.end("tap exited (exit status: 1)");
                wait_until("new tap", || async { taps.count() == 2 }).await;
            })
            .await;
            let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            let n = |s: &str| text.lines().filter(|l| l.contains(s)).count();
            assert_eq!(n("restarting the tap after a delay"), 1, "{text}");
            assert_eq!(n("restarting the tap in"), 0, "{text}");
        }

        #[tokio::test]
        async fn fd_wrong_cluster_stops() {
            let mut r = rig().await;
            let m = r.metrics.clone();
            let taps = Taps::default();
            let mut fd = taps.source(m.clone());
            let feed = async {
                wait_until("tap", || async { taps.count() == 1 }).await;
                taps.send([Record::Hello {
                    format_version: 1,
                    genesis_hash: Some([1; 32]),
                    fd_version: "other cluster".into(),
                }]);
                taps.send(run_of(1, 200));
                taps.send([root(200)]);
                std::future::pending::<()>().await;
            };
            let ended = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::select! {
                    r = run_loop(&mut fd, &r.signer, &mut r.mark, Some(&mut r.poster), &r.tip, &r.metrics, &mut r.cadence) => r,
                    _ = feed => unreachable!(),
                }
            })
            .await
            .expect("the loop ends");
            assert!(format!("{:#}", ended.unwrap_err()).contains("another cluster"));
            assert_eq!(m.last_root_slot.load(Relaxed), 0, "no root taken");
        }

        #[tokio::test]
        async fn fd_dry_run_logs_events_and_checkpoints_without_posting_or_writing() {
            let logs = capture();
            let mut r = rig().await;
            let key = r.dir.path().join("falcon.key");
            // Dry-run does not take locks (can run even while a real sidecar holds the lock)
            // and never creates or updates `<vote>.slot` on disk.
            let mut dry_mark = HighWater::dry_run(&key, &r.signer.vote).unwrap();
            let m = r.metrics.clone();
            let taps = Taps::default();
            let mut fd = taps.source(m.clone()).with_verbose(true);
            tokio::select! {
                res = run_loop(
                    &mut fd,
                    &r.signer,
                    &mut dry_mark,
                    None,
                    &r.tip,
                    &r.metrics,
                    &mut r.cadence,
                ) => panic!("{res:?}"),
                _ = async {
                    wait_until("tap", || async { taps.count() == 1 }).await;
                    taps.send([Record::Hello {
                        format_version: 1,
                        genesis_hash: Some(GENESIS),
                        fd_version: "test".into(),
                    }]);
                    taps.send([completed(60, 59), root(60)]);
                    wait_until("baseline", || async { m.last_root_slot.load(Relaxed) == 60 }).await;
                    taps.send(run_of(61, 130));
                    taps.send([root(130)]);
                    reaches(&m, 2).await;
                } => {}
            }
            // Zero HTTP posts sent to the coordinator.
            assert!(r.posts.lock().unwrap().is_empty());
            // `<vote>.slot` was never written to disk by dry_mark.
            let slot_file = key.with_file_name(format!("{}.slot", r.signer.vote));
            assert!(!slot_file.exists());
            assert_eq!(dry_mark.slot(), Some(128));

            let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            assert!(text.contains("tap event: slot_completed"), "{text}");
            assert!(text.contains("tap event: root_advanced"), "{text}");
            assert!(
                text.contains("dry-run: would sign and post checkpoint attestation"),
                "{text}"
            );
            assert!(text.contains("slot=64"), "{text}");
            assert!(text.contains("slot=128"), "{text}");
        }
    }
}
