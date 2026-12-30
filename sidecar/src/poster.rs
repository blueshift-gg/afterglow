//! Delivery of signed attestations to the Afterglow server.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use afterglow_core::api::{AttestationAccepted, AttestationPost};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::run::Metrics;

/// An attestation is useless once its slot is this many slots behind the
/// newest finalized slot (the coordinator keeps candidates for 640 slots).
pub const EXPIRY_SLOTS: u64 = 640;

/// How one attestation's delivery ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostOutcome {
    Accepted,
    /// Gave up: the slot became [`EXPIRY_SLOTS`] old before the coordinator
    /// accepted it.
    Expired,
    /// The coordinator permanently rejected it (4xx other than 408/409/425/429).
    Rejected,
    /// The run loop exited (shutdown) before delivery finished.
    Abandoned,
}

/// Whether a non-success status is worth retrying.
/// Retried: 408, 425, 429 and 5xx (the coordinator answers 503 while an epoch's
/// stake set is not published yet). Any other 4xx is permanent.
pub fn retryable(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429)
}

/// True if an attestation for `slot` is too old to send when the newest
/// finalized slot is `tip`.
pub fn expired(slot: u64, tip: u64) -> bool {
    tip >= slot.saturating_add(EXPIRY_SLOTS)
}

/// POSTs attestations to `<server>/v1/attestations`, one background task per
/// checkpoint. 2xx and 409 (already stored) are success; other 4xx except
/// 408/425/429 are permanent rejections and are not retried. Transport
/// errors and [`retryable`] statuses are retried with exponential backoff
/// until the coordinator accepts or the attestation's slot is [`EXPIRY_SLOTS`] old.
///
/// Every post is kept until its slot expires. The coordinator holds its
/// candidates in memory only, so when an answer carries another `boot_id`
/// than the last one seen (it restarted), every kept post is sent again.
/// Re-posting an existing signature is not re-signing: nothing here touches
/// the double-sign guard.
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
    tip: watch::Receiver<u64>,
    metrics: Arc<Metrics>,
    min_backoff: Duration,
    max_backoff: Duration,
    shared: Arc<Mutex<Shared>>,
    /// The command the lock hint tells the operator to run.
    lock_command: Arc<str>,
}

#[derive(Default)]
struct Shared {
    /// Every post made, by slot, until the slot expires.
    kept: BTreeMap<u64, AttestationPost>,
    /// The coordinator's boot id in the last answer that carried one.
    boot_id: Option<String>,
    /// Times the lock hint was logged (at most once per process).
    lock_hints: u32,
}

impl Poster {
    pub fn new(server: &str, tip: watch::Receiver<u64>, metrics: Arc<Metrics>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        Poster {
            ctx: Ctx {
                client,
                url: format!("{}/v1/attestations", server.trim_end_matches('/')),
                tip,
                metrics,
                min_backoff: Duration::from_millis(250),
                max_backoff: Duration::from_secs(10),
                shared: Arc::default(),
                lock_command: "afterglow-sidecar disable-bls-recovery".into(),
            },
            tasks: BTreeMap::new(),
        }
    }

    /// The command the lock hint names (with this sidecar's key and vote).
    pub fn with_lock_command(mut self, command: String) -> Self {
        self.ctx.lock_command = command.into();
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

    /// Start delivering `p`. Returns `None` (and does nothing) if `p.slot`
    /// already has a task. The handle resolves when delivery ends.
    pub fn post(&mut self, p: AttestationPost) -> Option<&JoinHandle<PostOutcome>> {
        let tip = *self.ctx.tip.borrow();
        self.tasks.retain(|&s, _| !expired(s, tip));
        if self.tasks.contains_key(&p.slot) {
            return None;
        }
        let slot = p.slot;
        {
            let mut g = self.ctx.shared.lock().unwrap();
            g.kept.retain(|&s, _| !expired(s, tip));
            g.kept.insert(slot, p.clone());
        }
        let task = spawn_delivery(self.ctx.clone(), p);
        Some(self.tasks.entry(slot).or_insert(task))
    }
}

fn spawn_delivery(ctx: Ctx, p: AttestationPost) -> JoinHandle<PostOutcome> {
    tokio::spawn(deliver(ctx, p))
}

impl Ctx {
    /// Learn from an answer to the post for `slot`: log the lock hint the
    /// first time, and re-post every other kept post when the boot id
    /// changed.
    fn answered(&self, a: &AttestationAccepted, slot: u64) {
        let mut g = self.shared.lock().unwrap();
        if a.lock_recommended && g.lock_hints == 0 {
            g.lock_hints += 1;
            tracing::warn!(
                "Falcon key proven onchain; lock it against BLS takeover: {}",
                self.lock_command
            );
        }
        if g.boot_id.as_deref() == Some(a.boot_id.as_str()) {
            return;
        }
        let Some(old) = g.boot_id.replace(a.boot_id.clone()) else {
            return;
        };
        let tip = *self.tip.borrow();
        g.kept.retain(|&s, _| !expired(s, tip));
        let again: Vec<AttestationPost> = g
            .kept
            .values()
            .filter(|p| p.slot != slot)
            .cloned()
            .collect();
        drop(g);
        tracing::info!(
            old,
            new = %a.boot_id,
            reposts = again.len(),
            "the coordinator restarted; re-posting the signatures it lost"
        );
        self.metrics.reposts.fetch_add(again.len() as u64, Relaxed);
        for p in again {
            spawn_delivery(self.clone(), p);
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
    use axum::{http::StatusCode, routing::post, Json, Router};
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
    async fn poster_gives_up_after_640_slots() {
        let (url, hits) = flaky_server(usize::MAX).await;
        let (tip_tx, tip) = watch::channel(1_000);
        let (mut p, m) = poster(&url, tip);
        let slot = 1_000 - 64;
        p.post(sample(slot)).unwrap();
        wait_until("retries", || async { hits.load(Relaxed) >= 3 }).await;
        // Still retrying one slot short of expiry.
        tip_tx.send(slot + 639).unwrap();
        let before = hits.load(Relaxed);
        wait_until("retry near expiry", || async {
            hits.load(Relaxed) > before
        })
        .await;

        tip_tx.send(slot + 640).unwrap();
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
    async fn expired_posts_are_not_reposted() {
        let (url, boot, slots) = booting_server("a").await;
        let (tip_tx, tip) = watch::channel(100);
        let (mut p, _m) = poster(&url, tip);
        for slot in [63, 127] {
            p.post(sample(slot)).unwrap();
            delivered(&mut p, slot).await;
        }
        // 63 is 640 slots old by now, 127 is not.
        tip_tx.send(63 + EXPIRY_SLOTS).unwrap();
        *boot.lock().unwrap() = "b".into();
        p.post(sample(700)).unwrap();
        delivered(&mut p, 700).await;
        wait_until("re-post", || async { count(&slots, 127) == 2 }).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count(&slots, 63), 1, "expired: not re-posted");
        assert_eq!(count(&slots, 700), 1);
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
        assert!(!expired(100, 739));
        assert!(expired(100, 740));
    }
}
