//! Delivery of signed attestations to the Afterglow coordinator.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use afterglow_core::api::{AttestationAccepted, AttestationPost, BootId};
use afterglow_core::CANDIDATE_LIFETIME;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::run::Metrics;

/// How one attestation's delivery ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostOutcome {
    Accepted,
    /// Gave up: the slot became [`SIDECAR_EXPIRY_SLOTS`] old before the coordinator
    /// accepted it.
    Expired,
    /// The coordinator permanently rejected it (4xx other than 408/409/425/429).
    Rejected,
    /// The coordinator found it stale (422 `NotNewerThanLatest` or `TooOld`):
    /// nothing to deliver, not an error.
    Stale,
    /// The run loop exited (shutdown) before delivery finished.
    Abandoned,
}

/// Whether a non-success status is worth retrying.
/// Retried: 408, 425, 429 and 5xx (the coordinator answers 503 while an epoch's
/// stake set is not published yet). Any other 4xx is permanent.
pub fn retryable(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
}

/// Slots behind the finalized tip at which the sidecar gives up on a post.
/// The coordinator counts [`CANDIDATE_LIFETIME`] slots against the processed
/// slot, which runs about 32 slots ahead of the finalized slot the sidecar
/// sees. Counting the full lifetime against finalized would keep posts the
/// coordinator already refuses, so the sidecar expires 32 slots earlier.
pub const SIDECAR_EXPIRY_SLOTS: u64 = CANDIDATE_LIFETIME - 32;

/// Whether a 422 body (`{"code": ..}`) says the attestation is stale: at or
/// below the coordinator's `Latest`, or too old to open. Expected for most
/// kept posts re-sent after a coordinator restart.
fn is_stale(body: &str) -> bool {
    #[derive(Deserialize)]
    struct Err {
        code: String,
    }
    serde_json::from_str::<Err>(body)
        .is_ok_and(|e| matches!(e.code.as_str(), "NotNewerThanLatest" | "TooOld"))
}

/// True if an attestation for `slot` is too old to send when the newest
/// finalized slot is `tip`: [`SIDECAR_EXPIRY_SLOTS`] slots behind it (the
/// coordinator stops accepting and opening it by then, as `open` needs the
/// slot in the cluster's 512-slot SlotHashes).
pub fn expired(slot: u64, tip: u64) -> bool {
    tip >= slot.saturating_add(SIDECAR_EXPIRY_SLOTS)
}

/// POSTs attestations to `<coordinator>/v1/attestations`, one background task per
/// checkpoint. 2xx and 409 (already stored) are success; other 4xx except
/// 408/425/429 are permanent rejections and are not retried. Transport
/// errors and [`retryable`] statuses are retried with exponential backoff
/// until the coordinator accepts or the attestation's slot is [`SIDECAR_EXPIRY_SLOTS`] old.
///
/// Every post is kept until its slot expires, in memory and (with
/// [`Poster::with_store`]) on disk beside the slot record. The coordinator
/// holds its candidates in memory only, so when an answer carries a
/// `boot_id` never seen before (it restarted), every kept post not already
/// being delivered is sent again. Answers come only after a new post, a
/// window later, by when the next checkpoint competes with the re-posted
/// one, so [`Poster::probe_boot_id`] also asks `GET /v1/boot` on every poll
/// while posts are kept. That is bounded however answers' boot ids
/// alternate (two coordinators behind one balancer): at most one round of
/// re-posts per distinct boot id, and never two deliveries of one slot at a
/// time. Re-posting an existing signature is not re-signing: nothing here
/// touches the double-sign guard.
pub struct Poster {
    ctx: Ctx,
    /// Checkpoint slots that have (or had) a post task, kept until expiry so
    /// a checkpoint is never signed or sent twice.
    tasks: BTreeMap<u64, JoinHandle<PostOutcome>>,
}

/// What every delivery task shares.
#[derive(Clone)]
struct Ctx {
    client: reqwest::Client,
    url: String,
    /// `<coordinator>/v1/boot`.
    boot_url: String,
    /// A boot id probe is running.
    probing: Arc<AtomicBool>,
    tip: watch::Receiver<u64>,
    metrics: Arc<Metrics>,
    min_backoff: Duration,
    max_backoff: Duration,
    shared: Arc<Mutex<Shared>>,
    /// The command the lock hint tells the operator to run.
    lock_command: Arc<str>,
    /// Woken when the coordinator restarts (a new boot id after another).
    on_restart: Option<Arc<tokio::sync::Notify>>,
}

/// How long a boot id probe may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Boot ids remembered, so answers alternating between known ones re-post
/// nothing.
const BOOT_IDS_KEPT: usize = 16;

#[derive(Default)]
struct Shared {
    /// Every post made, by slot, until the slot expires.
    kept: BTreeMap<u64, AttestationPost>,
    /// The coordinator's boot id in the last answer that carried one.
    boot_id: Option<String>,
    /// Boot ids seen (newest last), at most [`BOOT_IDS_KEPT`].
    seen_boot_ids: VecDeque<String>,
    /// Slots with a delivery running.
    in_flight: HashSet<u64>,
    /// Times the lock hint was logged (at most once per process).
    lock_hints: u32,
    /// Where `kept` and `boot_id` are saved.
    store: Option<PathBuf>,
}

/// The on-disk form of what a restart must not lose.
#[derive(Default, Serialize, Deserialize)]
struct Saved {
    boot_id: Option<String>,
    posts: Vec<AttestationPost>,
}

/// The posts a running (or stopped) sidecar keeps in `path` (its
/// `<vote>.posts.json`); empty if the file is missing or unreadable.
pub fn load_posts(path: &std::path::Path) -> Vec<AttestationPost> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Saved>(&b).ok())
        .map(|s| s.posts)
        .unwrap_or_default()
}

impl Shared {
    /// Writes `kept` and `boot_id` to the store (temp file, then rename). A
    /// failure is logged and never blocks signing.
    fn save(&self) {
        let Some(path) = &self.store else {
            return;
        };
        let saved = Saved {
            boot_id: self.boot_id.clone(),
            posts: self.kept.values().cloned().collect(),
        };
        let tmp = path.with_extension("tmp");
        let r = serde_json::to_vec(&saved)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|_| std::fs::rename(&tmp, path));
        if let Err(e) = r {
            tracing::warn!("saving posted attestations to {}: {e}", path.display());
        }
    }

    fn remember_boot_id(&mut self, id: &str) {
        self.seen_boot_ids.push_back(id.to_owned());
        while self.seen_boot_ids.len() > BOOT_IDS_KEPT {
            self.seen_boot_ids.pop_front();
        }
    }
}

/// Clears a slot's in-flight mark when its delivery ends (or is dropped).
struct InFlight(Arc<Mutex<Shared>>, u64);

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            g.in_flight.remove(&self.1);
        }
    }
}

impl Poster {
    pub fn new(coordinator: &str, tip: watch::Receiver<u64>, metrics: Arc<Metrics>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        Poster {
            ctx: Ctx {
                client,
                url: format!("{}/v1/attestations", coordinator.trim_end_matches('/')),
                boot_url: format!("{}/v1/boot", coordinator.trim_end_matches('/')),
                probing: Arc::default(),
                tip,
                metrics,
                min_backoff: Duration::from_millis(250),
                max_backoff: Duration::from_secs(10),
                shared: Arc::default(),
                lock_command: "afterglow-sidecar disable-bls-recovery".into(),
                on_restart: None,
            },
            tasks: BTreeMap::new(),
        }
    }

    /// The command the lock hint names (with this sidecar's key and vote).
    pub fn with_lock_command(mut self, command: String) -> Self {
        self.ctx.lock_command = command.into();
        self
    }

    /// Wake `notify` whenever the coordinator restarts: a redeploy is when a
    /// changed cadence takes effect, so the cadence watcher refetches then.
    pub fn with_restart_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.ctx.on_restart = Some(notify);
        self
    }

    /// Keep posts in `path` too (beside the slot record), and load the ones
    /// a previous run saved. A missing or unreadable file starts empty.
    pub fn with_store(self, path: PathBuf) -> Self {
        let saved = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice::<Saved>(&b).unwrap_or_else(|e| {
                tracing::warn!(
                    "{}: unreadable ({e}); starting with no saved posts",
                    path.display()
                );
                Saved::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(e) => {
                tracing::warn!(
                    "reading {}: {e}; starting with no saved posts",
                    path.display()
                );
                Saved::default()
            }
        };
        {
            let mut g = self.ctx.shared.lock().unwrap();
            if !saved.posts.is_empty() {
                tracing::info!(posts = saved.posts.len(), "loaded posted attestations");
            }
            g.kept = saved.posts.into_iter().map(|p| (p.slot, p)).collect();
            if let Some(b) = &saved.boot_id {
                g.remember_boot_id(b);
            }
            g.boot_id = saved.boot_id;
            g.store = Some(path);
        }
        self
    }

    #[cfg(test)]
    pub fn with_backoff(mut self, min: Duration, max: Duration) -> Self {
        self.ctx.min_backoff = min;
        self.ctx.max_backoff = max;
        self
    }

    #[cfg(test)]
    fn lock_hint_logged(&self) -> bool {
        self.ctx.shared.lock().unwrap().lock_hints > 0
    }

    /// Ask the coordinator for its boot id, in the background, while any post
    /// is kept: a restart is then noticed within a poll, not at the next
    /// post's answer. The answer goes through the same path as a post's
    /// (seen boot ids, in-flight slots), so it re-posts at most once per new
    /// boot id. At most one probe runs at a time; a failed one is ignored.
    /// Never blocks.
    pub fn probe_boot_id(&self) {
        let tip = *self.ctx.tip.borrow();
        if !self
            .ctx
            .shared
            .lock()
            .unwrap()
            .kept
            .keys()
            .any(|&s| !expired(s, tip))
        {
            return;
        }
        if self.ctx.probing.swap(true, Relaxed) {
            return;
        }
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            // Cleared however the probe ends, a panic included.
            struct Probing(Arc<AtomicBool>);
            impl Drop for Probing {
                fn drop(&mut self) {
                    self.0.store(false, Relaxed);
                }
            }
            let _probing = Probing(ctx.probing.clone());
            let r = ctx
                .client
                .get(&ctx.boot_url)
                .timeout(PROBE_TIMEOUT)
                .send()
                .await
                .and_then(|r| r.error_for_status());
            match r {
                Ok(r) => match r.json::<BootId>().await {
                    Ok(b) => ctx.boot_id_seen(&b.boot_id, None),
                    Err(e) => tracing::debug!("boot id probe: {e}"),
                },
                Err(e) => tracing::debug!("boot id probe: {e}"),
            }
        });
    }

    /// Deliver every unexpired kept post once, as `post` would. Call once at
    /// startup, after [`Poster::with_store`]: a post loaded from disk may
    /// still have been retrying when the previous run ended, and a
    /// coordinator that kept its boot id would never be sent it otherwise.
    /// Re-sends stored bytes; signs nothing and never touches the high-water
    /// record.
    pub fn redeliver_kept(&mut self) {
        let tip = *self.ctx.tip.borrow();
        let again: Vec<(AttestationPost, InFlight)> = {
            let mut g = self.ctx.shared.lock().unwrap();
            g.kept.retain(|&s, _| !expired(s, tip));
            g.save();
            let posts: Vec<AttestationPost> = g.kept.values().cloned().collect();
            posts
                .into_iter()
                .filter(|p| g.in_flight.insert(p.slot))
                .map(|p| {
                    let guard = InFlight(self.ctx.shared.clone(), p.slot);
                    (p, guard)
                })
                .collect()
        };
        if !again.is_empty() {
            tracing::info!(
                posts = again.len(),
                "delivering the posts kept from the last run"
            );
        }
        for (p, guard) in again {
            let slot = p.slot;
            let task = spawn_delivery(self.ctx.clone(), p, guard);
            self.tasks.insert(slot, task);
        }
    }

    /// Start delivering `p`. Returns `None` (and does nothing) if `p.slot`
    /// already has a task. The handle resolves when delivery ends.
    pub fn post(&mut self, p: AttestationPost) -> Option<&JoinHandle<PostOutcome>> {
        let tip = *self.ctx.tip.borrow();
        self.tasks.retain(|&s, _| !expired(s, tip));
        if self.tasks.contains_key(&p.slot) {
            return None;
        }
        let slot = p.slot;
        let guard = {
            let mut g = self.ctx.shared.lock().unwrap();
            g.kept.retain(|&s, _| !expired(s, tip));
            g.kept.insert(slot, p.clone());
            g.save();
            if !g.in_flight.insert(slot) {
                return None;
            }
            InFlight(self.ctx.shared.clone(), slot)
        };
        let task = spawn_delivery(self.ctx.clone(), p, guard);
        Some(self.tasks.entry(slot).or_insert(task))
    }
}

/// `guard` marks `p.slot` in flight until the delivery ends.
fn spawn_delivery(ctx: Ctx, p: AttestationPost, guard: InFlight) -> JoinHandle<PostOutcome> {
    tokio::spawn(async move {
        let _guard = guard;
        deliver(ctx, p).await
    })
}

impl Ctx {
    /// Learn from an answer to the post for `slot`: log the lock hint the
    /// first time, and re-post every other kept post when the boot id
    /// changed.
    fn answered(&self, a: &AttestationAccepted, slot: u64) {
        {
            let mut g = self.shared.lock().unwrap();
            if a.lock_recommended && g.lock_hints == 0 {
                g.lock_hints += 1;
                tracing::warn!(
                    "Falcon key proven onchain; lock it against BLS takeover: {}",
                    self.lock_command
                );
            }
        }
        self.boot_id_seen(&a.boot_id, Some(slot));
    }

    /// The coordinator answers under `boot_id` (to the post for `except`, or
    /// to a probe): re-post every other kept post if it is new.
    fn boot_id_seen(&self, boot_id: &str, except: Option<u64>) {
        let mut g = self.shared.lock().unwrap();
        if g.boot_id.as_deref() == Some(boot_id) {
            return;
        }
        let old = g.boot_id.replace(boot_id.to_owned());
        if old.is_some() {
            if let Some(n) = &self.on_restart {
                n.notify_one();
            }
        }
        let known = g.seen_boot_ids.iter().any(|b| b == boot_id);
        if !known {
            g.remember_boot_id(boot_id);
        }
        g.save();
        // First answer of this run with nothing saved, or a boot id already
        // re-posted to (answers alternating between coordinators).
        let Some(old) = old.filter(|_| !known) else {
            return;
        };
        let tip = *self.tip.borrow();
        g.kept.retain(|&s, _| !expired(s, tip));
        let again: Vec<AttestationPost> = g
            .kept
            .values()
            .filter(|p| Some(p.slot) != except)
            .cloned()
            .collect();
        // Not a slot whose delivery is still running: it reaches the new
        // coordinator anyway.
        let again: Vec<(AttestationPost, InFlight)> = again
            .into_iter()
            .filter(|p| g.in_flight.insert(p.slot))
            .map(|p| {
                let guard = InFlight(self.shared.clone(), p.slot);
                (p, guard)
            })
            .collect();
        drop(g);
        tracing::info!(
            old,
            new = %boot_id,
            reposts = again.len(),
            "the coordinator restarted; re-posting the signatures it lost"
        );
        self.metrics.reposts.fetch_add(again.len() as u64, Relaxed);
        for (p, guard) in again {
            spawn_delivery(self.clone(), p, guard);
        }
    }
}

async fn deliver(ctx: Ctx, p: AttestationPost) -> PostOutcome {
    let mut tip = ctx.tip.clone();
    let metrics = &ctx.metrics;
    let mut backoff = ctx.min_backoff;
    loop {
        if expired(p.slot, *tip.borrow()) {
            break;
        }
        match ctx.client.post(&ctx.url).json(&p).send().await {
            // 409: the coordinator already has this attestation.
            Ok(r) if r.status().is_success() || r.status() == reqwest::StatusCode::CONFLICT => {
                metrics.posts_ok.fetch_add(1, Relaxed);
                tracing::info!(slot = p.slot, "attestation accepted");
                // An older coordinator's body has no boot id: nothing to learn.
                if let Ok(a) = r.json::<AttestationAccepted>().await {
                    ctx.answered(&a, p.slot);
                }
                return PostOutcome::Accepted;
            }
            Ok(r) if !retryable(r.status()) => {
                let status = r.status();
                let body = r.text().await.unwrap_or_default();
                if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY && is_stale(&body) {
                    metrics.posts_stale.fetch_add(1, Relaxed);
                    tracing::info!(
                        slot = p.slot,
                        "attestation is stale at the coordinator; done"
                    );
                    return PostOutcome::Stale;
                }
                metrics.posts_rejected.fetch_add(1, Relaxed);
                tracing::error!(slot = p.slot, %status, body = %body.chars().take(500).collect::<String>(), "attestation rejected by the coordinator; not retrying");
                return PostOutcome::Rejected;
            }
            Ok(r) => {
                let status = r.status();
                let body = r.text().await.unwrap_or_default();
                metrics.posts_failed.fetch_add(1, Relaxed);
                tracing::warn!(slot = p.slot, %status, body = %body.chars().take(200).collect::<String>(), "attestation rejected; retrying");
            }
            Err(e) => {
                metrics.posts_failed.fetch_add(1, Relaxed);
                tracing::warn!(slot = p.slot, "posting attestation failed: {e}; retrying");
            }
        }
        let slot = p.slot;
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            // Wake as soon as the slot expires; give up if the run loop
            // has exited (the sender is gone).
            r = tip.wait_for(|&t| expired(slot, t)) => {
                if r.is_err() {
                    tracing::debug!(slot, "shutting down; attestation not delivered");
                    return PostOutcome::Abandoned;
                }
            }
        }
        backoff = (backoff * 2).min(ctx.max_backoff);
    }
    metrics.posts_expired.fetch_add(1, Relaxed);
    tracing::warn!(
        slot = p.slot,
        "attestation expired before the coordinator accepted it; dropped"
    );
    PostOutcome::Expired
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{serve, wait_until};
    use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
    use std::sync::atomic::AtomicUsize;

    fn sample(slot: u64) -> AttestationPost {
        AttestationPost {
            vote: "v".into(),
            slot,
            message: "00".into(),
            signature: "11".into(),
        }
    }

    /// A server that answers 503 to the first `fail_first` posts, then 200.
    async fn flaky_server(fail_first: usize) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(_p): Json<AttestationPost>| {
                let n = h.fetch_add(1, Relaxed);
                async move {
                    if n < fail_first {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        (serve(app).await, hits)
    }

    fn poster(url: &str, tip: watch::Receiver<u64>) -> (Poster, Arc<Metrics>) {
        let m = Arc::new(Metrics::default());
        let p = Poster::new(url, tip, m.clone())
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20));
        (p, m)
    }

    #[tokio::test]
    async fn poster_gives_up_after_candidate_lifetime() {
        let (url, hits) = flaky_server(usize::MAX).await;
        let (tip_tx, tip) = watch::channel(1_000);
        let (mut p, m) = poster(&url, tip);
        let slot = 1_000 - 64;
        p.post(sample(slot)).unwrap();
        wait_until("retries", || async { hits.load(Relaxed) >= 3 }).await;
        // Still retrying one slot short of expiry.
        tip_tx.send(slot + SIDECAR_EXPIRY_SLOTS - 1).unwrap();
        let before = hits.load(Relaxed);
        wait_until("retry near expiry", || async {
            hits.load(Relaxed) > before
        })
        .await;

        tip_tx.send(slot + SIDECAR_EXPIRY_SLOTS).unwrap();
        let task = p.tasks.remove(&slot).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, PostOutcome::Expired);
        let after = hits.load(Relaxed);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(hits.load(Relaxed), after, "no posts after expiry");
        assert_eq!(m.posts_expired.load(Relaxed), 1);
        assert_eq!(m.posts_ok.load(Relaxed), 0);
        assert_eq!(m.posts_failed.load(Relaxed) as usize, after);
    }

    #[tokio::test]
    async fn poster_retries_until_accepted_once_per_slot() {
        let (url, hits) = flaky_server(2).await;
        let (_tip_tx, tip) = watch::channel(100);
        let (mut p, m) = poster(&url, tip);
        p.post(sample(63)).unwrap();
        assert!(
            p.post(sample(63)).is_none(),
            "second task for the same slot"
        );
        let task = p.tasks.remove(&63).unwrap();
        assert_eq!(task.await.unwrap(), PostOutcome::Accepted);
        assert_eq!(hits.load(Relaxed), 3);
        assert_eq!(m.posts_ok.load(Relaxed), 1);
        assert_eq!(m.posts_failed.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn already_expired_attestation_is_never_sent() {
        let (url, hits) = flaky_server(0).await;
        let (_tip_tx, tip) = watch::channel(10_000);
        let (mut p, m) = poster(&url, tip);
        p.post(sample(63)).unwrap();
        let task = p.tasks.remove(&63).unwrap();
        assert_eq!(task.await.unwrap(), PostOutcome::Expired);
        assert_eq!(hits.load(Relaxed), 0);
        assert_eq!(m.posts_expired.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn retries_stop_when_run_loop_exits() {
        let (url, hits) = flaky_server(usize::MAX).await;
        let (tip_tx, tip) = watch::channel(100);
        let (mut p, m) = poster(&url, tip);
        p.post(sample(63)).unwrap();
        wait_until("a failed attempt", || async { hits.load(Relaxed) >= 1 }).await;
        drop(tip_tx);
        let task = p.tasks.remove(&63).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap();
        assert_eq!(out.unwrap(), PostOutcome::Abandoned);
        assert_eq!(m.posts_expired.load(Relaxed), 0);
    }

    /// A server answering every post with `status`.
    async fn status_server(status: StatusCode) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(_p): Json<AttestationPost>| {
                h.fetch_add(1, Relaxed);
                async move { (status, "reason") }
            }),
        );
        (serve(app).await, hits)
    }

    async fn outcome(status: StatusCode) -> (PostOutcome, usize, Arc<Metrics>) {
        let (url, hits) = status_server(status).await;
        let (_tip_tx, tip) = watch::channel(100);
        let (mut p, m) = poster(&url, tip);
        p.post(sample(63)).unwrap();
        let task = p.tasks.remove(&63).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("delivery should end")
            .unwrap();
        (out, hits.load(Relaxed), m)
    }

    #[tokio::test]
    async fn permanent_rejection_is_not_retried() {
        for status in [400, 401, 403, 404, 422] {
            let (out, hits, m) = outcome(StatusCode::from_u16(status).unwrap()).await;
            assert_eq!(out, PostOutcome::Rejected, "{status}");
            assert_eq!(hits, 1, "{status}: exactly one request");
            assert_eq!(m.posts_rejected.load(Relaxed), 1);
            assert_eq!(m.posts_ok.load(Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn stale_reposts_are_not_rejections() {
        for (code, stale) in [
            ("NotNewerThanLatest", true),
            ("TooOld", true),
            ("BadSignature", false),
        ] {
            let hits = Arc::new(AtomicUsize::new(0));
            let h = hits.clone();
            let app = Router::new().route(
                "/v1/attestations",
                post(move |Json(_p): Json<AttestationPost>| {
                    h.fetch_add(1, Relaxed);
                    async move {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(serde_json::json!({"code": code, "message": "m"})),
                        )
                    }
                }),
            );
            let url = serve(app).await;
            let (_tip_tx, tip) = watch::channel(100);
            let (mut p, m) = poster(&url, tip);
            p.post(sample(63)).unwrap();
            let out = p.tasks.remove(&63).unwrap().await.unwrap();
            assert_eq!(hits.load(Relaxed), 1, "{code}: not retried");
            let want = if stale {
                PostOutcome::Stale
            } else {
                PostOutcome::Rejected
            };
            assert_eq!(out, want, "{code}");
            assert_eq!(m.posts_stale.load(Relaxed), stale as u64, "{code}");
            assert_eq!(m.posts_rejected.load(Relaxed), !stale as u64, "{code}");
        }
    }

    #[tokio::test]
    async fn accepted_and_duplicate_count_as_accepted() {
        for status in [200, 202, 409] {
            let (out, hits, m) = outcome(StatusCode::from_u16(status).unwrap()).await;
            assert_eq!(out, PostOutcome::Accepted, "{status}");
            assert_eq!(hits, 1);
            assert_eq!(m.posts_ok.load(Relaxed), 1);
        }
    }

    /// A coordinator answering 202 with `AttestationAccepted` under the boot
    /// id in `boot`, recording the slot of every post.
    async fn booting_server(
        boot: &str,
    ) -> (
        String,
        Arc<std::sync::Mutex<String>>,
        Arc<std::sync::Mutex<Vec<u64>>>,
    ) {
        let boot = Arc::new(std::sync::Mutex::new(boot.to_string()));
        let slots: Arc<std::sync::Mutex<Vec<u64>>> = Default::default();
        let (b, s) = (boot.clone(), slots.clone());
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(p): Json<AttestationPost>| {
                s.lock().unwrap().push(p.slot);
                let body = AttestationAccepted {
                    signed_stake: 1,
                    total_stake: 2,
                    boot_id: b.lock().unwrap().clone(),
                    lock_recommended: false,
                };
                async move { (StatusCode::ACCEPTED, Json(body)) }
            }),
        );
        (serve(app).await, boot, slots)
    }

    fn count(slots: &std::sync::Mutex<Vec<u64>>, slot: u64) -> usize {
        slots.lock().unwrap().iter().filter(|&&s| s == slot).count()
    }

    async fn delivered(p: &mut Poster, slot: u64) {
        let task = p.tasks.remove(&slot).unwrap();
        assert_eq!(task.await.unwrap(), PostOutcome::Accepted);
    }

    /// A coordinator restart is when a new cadence takes effect: the
    /// poster wakes the cadence watcher then, not at its next timer.
    #[tokio::test]
    async fn restart_wakes_the_cadence_refresh() {
        let (url, boot, _) = booting_server("a").await;
        let (_tip_tx, tip) = watch::channel(300);
        let (p, _) = poster(&url, tip);
        let refresh = Arc::new(tokio::sync::Notify::new());
        let mut p = p.with_restart_notify(refresh.clone());
        p.post(sample(63)).unwrap();
        delivered(&mut p, 63).await;
        // The first boot id of a run is no restart.
        let woken = tokio::time::timeout(Duration::from_millis(100), refresh.notified()).await;
        assert!(woken.is_err(), "woken by the first boot id");
        *boot.lock().unwrap() = "b".into();
        p.post(sample(127)).unwrap();
        delivered(&mut p, 127).await;
        tokio::time::timeout(Duration::from_secs(5), refresh.notified())
            .await
            .expect("not woken by the restart");
    }

    #[tokio::test]
    async fn reposts_after_boot_id_changes() {
        let (url, boot, slots) = booting_server("a").await;
        let (_tip_tx, tip) = watch::channel(300);
        let (mut p, m) = poster(&url, tip);
        for slot in [63, 127, 191] {
            p.post(sample(slot)).unwrap();
            delivered(&mut p, slot).await;
        }
        // The coordinator restarted: the next answer carries another boot id.
        *boot.lock().unwrap() = "b".into();
        p.post(sample(255)).unwrap();
        delivered(&mut p, 255).await;
        wait_until("re-posts", || async { slots.lock().unwrap().len() >= 7 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        for slot in [63, 127, 191] {
            assert_eq!(count(&slots, slot), 2, "slot {slot} re-posted once");
        }
        assert_eq!(count(&slots, 255), 1);
        assert_eq!(m.reposts.load(Relaxed), 3);
        // Answers under "b" from then on change nothing.
        p.post(sample(319)).unwrap();
        delivered(&mut p, 319).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(slots.lock().unwrap().len(), 8);
    }

    #[tokio::test]
    async fn boot_probe_needs_kept_posts_and_ignores_failures() {
        let probes = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let slots: Arc<std::sync::Mutex<Vec<u64>>> = Default::default();
        let (pr, f, s2) = (probes.clone(), fail.clone(), slots.clone());
        let app = Router::new()
            .route(
                "/v1/attestations",
                post(move |Json(p): Json<AttestationPost>| {
                    s2.lock().unwrap().push(p.slot);
                    let body = AttestationAccepted {
                        signed_stake: 1,
                        total_stake: 2,
                        boot_id: "a".into(),
                        lock_recommended: false,
                    };
                    async move { (StatusCode::ACCEPTED, Json(body)) }
                }),
            )
            .route(
                "/v1/boot",
                axum::routing::get(move || {
                    pr.fetch_add(1, Relaxed);
                    let failing = f.load(Relaxed);
                    async move {
                        if failing {
                            StatusCode::SERVICE_UNAVAILABLE.into_response()
                        } else {
                            Json(BootId {
                                boot_id: "b".into(),
                            })
                            .into_response()
                        }
                    }
                }),
            );
        let url = serve(app).await;
        let (_tip_tx, tip) = watch::channel(300);
        let (mut p, m) = poster(&url, tip);
        // Nothing kept: no probe at all.
        p.probe_boot_id();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(probes.load(Relaxed), 0);
        p.post(sample(255)).unwrap();
        delivered(&mut p, 255).await;
        // A failing probe changes nothing.
        p.probe_boot_id();
        wait_until("probe", || async { probes.load(Relaxed) == 1 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(m.reposts.load(Relaxed), 0);
        // A new boot id from the probe re-posts the kept post, once.
        fail.store(false, Relaxed);
        p.probe_boot_id();
        wait_until("re-post", || async { count(&slots, 255) == 2 }).await;
        p.probe_boot_id();
        wait_until("probe", || async { probes.load(Relaxed) == 3 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count(&slots, 255), 2);
        assert_eq!(m.reposts.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn expired_posts_are_not_reposted() {
        let (url, boot, slots) = booting_server("a").await;
        let (tip_tx, tip) = watch::channel(100);
        let (mut p, _m) = poster(&url, tip);
        for slot in [63, 127] {
            p.post(sample(slot)).unwrap();
            delivered(&mut p, slot).await;
        }
        // 63 is SIDECAR_EXPIRY_SLOTS slots old by now, 127 is not.
        tip_tx.send(63 + SIDECAR_EXPIRY_SLOTS).unwrap();
        *boot.lock().unwrap() = "b".into();
        p.post(sample(700)).unwrap();
        delivered(&mut p, 700).await;
        wait_until("re-post", || async { count(&slots, 127) == 2 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count(&slots, 63), 1, "expired: not re-posted");
        assert_eq!(count(&slots, 700), 1);
    }

    #[tokio::test]
    async fn alternating_boot_ids_do_not_multiply_reposts() {
        // Two coordinators behind one load balancer: answers alternate.
        let n = Arc::new(AtomicUsize::new(0));
        let slots: Arc<std::sync::Mutex<Vec<u64>>> = Default::default();
        let (n2, s2) = (n.clone(), slots.clone());
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(p): Json<AttestationPost>| {
                s2.lock().unwrap().push(p.slot);
                let boot = if n2.fetch_add(1, Relaxed) % 2 == 0 {
                    "a"
                } else {
                    "b"
                };
                let body = AttestationAccepted {
                    signed_stake: 1,
                    total_stake: 2,
                    boot_id: boot.into(),
                    lock_recommended: false,
                };
                async move { (StatusCode::ACCEPTED, Json(body)) }
            }),
        );
        let url = serve(app).await;
        // None of the posted slots (63..=511) expires (63 would at 479).
        let (_tip_tx, tip) = watch::channel(400);
        let (mut p, _m) = poster(&url, tip);
        let posted: Vec<u64> = (0..8).map(|i| 63 + 64 * i).collect();
        for &slot in &posted {
            p.post(sample(slot)).unwrap();
            delivered(&mut p, slot).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Each slot: its own post, plus at most one re-post per new boot id.
        for &slot in &posted {
            assert!(
                count(&slots, slot) <= 3,
                "slot {slot}: {}",
                count(&slots, slot)
            );
        }
        let total = slots.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(slots.lock().unwrap().len(), total, "settled");
    }

    #[tokio::test]
    async fn kept_posts_survive_sidecar_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("vote.posts.json");
        let bodies: Arc<std::sync::Mutex<Vec<AttestationPost>>> = Default::default();
        let boot = Arc::new(std::sync::Mutex::new("a".to_string()));
        let (b2, bo2) = (bodies.clone(), boot.clone());
        let app = Router::new().route(
            "/v1/attestations",
            post(move |Json(p): Json<AttestationPost>| {
                b2.lock().unwrap().push(p);
                let body = AttestationAccepted {
                    signed_stake: 1,
                    total_stake: 2,
                    boot_id: bo2.lock().unwrap().clone(),
                    lock_recommended: false,
                };
                async move { (StatusCode::ACCEPTED, Json(body)) }
            }),
        );
        let url = serve(app).await;
        let signed = AttestationPost {
            vote: "v".into(),
            slot: 63,
            message: "ab".repeat(40),
            signature: "cd".repeat(666),
        };
        {
            let (_tip_tx, tip) = watch::channel(100);
            let (p, _m) = poster(&url, tip);
            let mut p = p.with_store(store.clone());
            p.post(signed.clone()).unwrap();
            delivered(&mut p, 63).await;
        }
        // Restarted sidecar; then the coordinator restarts too.
        let (_tip_tx, tip) = watch::channel(200);
        let (p, m) = poster(&url, tip);
        let mut p = p.with_store(store.clone());
        *boot.lock().unwrap() = "b".into();
        p.post(sample(127)).unwrap();
        delivered(&mut p, 127).await;
        wait_until("re-post", || async {
            bodies
                .lock()
                .unwrap()
                .iter()
                .filter(|b| b.slot == 63)
                .count()
                == 2
        })
        .await;
        let again: Vec<_> = bodies
            .lock()
            .unwrap()
            .iter()
            .filter(|b| b.slot == 63)
            .cloned()
            .collect();
        assert_eq!(again[1], signed, "byte-identical");
        assert_eq!(m.reposts.load(Relaxed), 1);

        // A corrupt store starts empty.
        std::fs::write(&store, b"{nope").unwrap();
        let (_tip_tx, tip) = watch::channel(200);
        let (p, _m) = poster(&url, tip);
        let p = p.with_store(store.clone());
        assert!(p.ctx.shared.lock().unwrap().kept.is_empty());
    }

    #[tokio::test]
    async fn kept_posts_redelivered_once_at_startup() {
        // The coordinator keeps its boot id across the sidecar's restart, so
        // only the start-up re-delivery can send what was still retrying.
        let (url, _boot, slots) = booting_server("a").await;
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("v.posts.json");
        let saved = Saved {
            boot_id: Some("a".into()),
            posts: [1, 63, 127].map(sample).to_vec(),
        };
        std::fs::write(&store, serde_json::to_vec(&saved).unwrap()).unwrap();
        // Slot 1 is expired at this tip.
        let (_tip_tx, tip) = watch::channel(1 + SIDECAR_EXPIRY_SLOTS);
        let (p, m) = poster(&url, tip);
        let mut p = p.with_store(store);
        p.redeliver_kept();
        wait_until("delivery", || async {
            count(&slots, 63) == 1 && count(&slots, 127) == 1
        })
        .await;
        // Deliveries share the normal path: no second task for a slot.
        assert!(p.post(sample(63)).is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count(&slots, 63), 1);
        assert_eq!(count(&slots, 127), 1);
        assert_eq!(count(&slots, 1), 0, "expired: not sent");
        assert_eq!(m.posts_ok.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn lock_hint_is_logged_once() {
        // Answered with `lock_recommended: true` every time: one warning.
        let app = Router::new().route(
            "/v1/attestations",
            post(|Json(_p): Json<AttestationPost>| async {
                let body = AttestationAccepted {
                    signed_stake: 1,
                    total_stake: 2,
                    boot_id: "a".into(),
                    lock_recommended: true,
                };
                (StatusCode::CONFLICT, Json(body))
            }),
        );
        let url = serve(app).await;
        let (_tip_tx, tip) = watch::channel(300);
        let (mut p, _m) = poster(&url, tip);
        assert!(!p.lock_hint_logged());
        for slot in [63, 127] {
            p.post(sample(slot)).unwrap();
            delivered(&mut p, slot).await;
        }
        assert!(p.lock_hint_logged());
        assert_eq!(p.ctx.shared.lock().unwrap().lock_hints, 1);
    }

    #[test]
    fn retryable_statuses() {
        for s in [408, 425, 429, 500, 502, 503, 504] {
            assert!(retryable(StatusCode::from_u16(s).unwrap()), "{s}");
        }
        for s in [400, 401, 403, 404, 410, 422] {
            assert!(!retryable(StatusCode::from_u16(s).unwrap()), "{s}");
        }
    }

    #[test]
    fn expiry_boundary() {
        assert!(!expired(100, 100 + SIDECAR_EXPIRY_SLOTS - 1));
        assert!(expired(100, 100 + SIDECAR_EXPIRY_SLOTS));
    }
}
