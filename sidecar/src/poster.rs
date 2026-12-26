//! Delivery of signed attestations to the Afterglow server.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use afterglow_core::api::AttestationPost;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::run::Metrics;

/// An attestation is useless once its slot is this many slots behind the
/// newest finalized footer (the server keeps candidates for 640 slots).
pub const EXPIRY_SLOTS: u64 = 640;

/// How one attestation's delivery ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostOutcome {
    Accepted,
    /// Gave up: the slot became [`EXPIRY_SLOTS`] old before the server
    /// accepted it.
    Expired,
    /// The run loop exited (shutdown) before delivery finished.
    Abandoned,
}

/// True if an attestation for `slot` is too old to send when the newest
/// finalized slot is `tip`.
pub fn expired(slot: u64, tip: u64) -> bool {
    tip >= slot.saturating_add(EXPIRY_SLOTS)
}

/// POSTs attestations to `<server>/v1/attestations`, one background task per
/// checkpoint. Each task retries any failure (transport error or non-2xx;
/// the server may reject transiently, e.g. before an epoch's stake set is
/// available) with exponential backoff until the server accepts or the
/// attestation's slot is [`EXPIRY_SLOTS`] old.
pub struct Poster {
    client: reqwest::Client,
    url: String,
    tip: watch::Receiver<u64>,
    metrics: Arc<Metrics>,
    min_backoff: Duration,
    max_backoff: Duration,
    /// Checkpoint slots that have (or had) a post task, kept until expiry so
    /// a checkpoint is never signed or sent twice.
    tasks: BTreeMap<u64, JoinHandle<PostOutcome>>,
}

impl Poster {
    pub fn new(server: &str, tip: watch::Receiver<u64>, metrics: Arc<Metrics>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        Poster {
            client,
            url: format!("{}/v1/attestations", server.trim_end_matches('/')),
            tip,
            metrics,
            min_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(10),
            tasks: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub fn with_backoff(mut self, min: Duration, max: Duration) -> Self {
        self.min_backoff = min;
        self.max_backoff = max;
        self
    }

    /// Whether a post task for checkpoint `slot` exists or existed.
    pub fn is_tracked(&self, slot: u64) -> bool {
        self.tasks.contains_key(&slot)
    }

    /// Start delivering `p`. Returns `None` (and does nothing) if `p.slot`
    /// already has a task. The handle resolves when delivery ends.
    pub fn post(&mut self, p: AttestationPost) -> Option<&JoinHandle<PostOutcome>> {
        let tip = *self.tip.borrow();
        self.tasks.retain(|&s, _| !expired(s, tip));
        if self.tasks.contains_key(&p.slot) {
            return None;
        }
        let slot = p.slot;
        let task = tokio::spawn(deliver(
            self.client.clone(),
            self.url.clone(),
            p,
            self.tip.clone(),
            self.metrics.clone(),
            self.min_backoff,
            self.max_backoff,
        ));
        Some(self.tasks.entry(slot).or_insert(task))
    }
}

async fn deliver(
    client: reqwest::Client,
    url: String,
    p: AttestationPost,
    mut tip: watch::Receiver<u64>,
    metrics: Arc<Metrics>,
    min_backoff: Duration,
    max_backoff: Duration,
) -> PostOutcome {
    let mut backoff = min_backoff;
    loop {
        if expired(p.slot, *tip.borrow()) {
            break;
        }
        match client.post(&url).json(&p).send().await {
            Ok(r) if r.status().is_success() => {
                metrics.posts_ok.fetch_add(1, Relaxed);
                tracing::info!(slot = p.slot, "attestation accepted");
                return PostOutcome::Accepted;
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
        backoff = (backoff * 2).min(max_backoff);
    }
    metrics.posts_expired.fetch_add(1, Relaxed);
    tracing::warn!(
        slot = p.slot,
        "attestation expired before the server accepted it; dropped"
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

    #[test]
    fn expiry_boundary() {
        assert!(!expired(100, 739));
        assert!(expired(100, 740));
    }
}
