//! Background sender: batches attestations and POSTs them to the aggregator.
//!
//! `submit` never blocks the caller (validator thread). A dedicated thread owns
//! delivery. Items stay in the queue while their batch is in flight or being
//! retried, so they count toward `max_queued` and are subject to drop-oldest.

use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex, MutexGuard, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use afterglow_core::{
    api::{AttestationBatch, AttestationWire, PATH_ATTESTATIONS},
    token::ApiToken,
};

#[derive(Clone, Debug)]
pub struct SenderConfig {
    pub aggregator_url: String,
    pub identity: [u8; 32],
    /// Sent as `Authorization: Bearer ...`. Its `Debug` is redacted.
    pub api_token: ApiToken,
    /// Default 64.
    pub max_batch: usize,
    /// Default 400ms.
    pub flush_interval: Duration,
    /// Default 10_000.
    pub max_queued: usize,
    /// Default 250ms.
    pub backoff_min: Duration,
    /// Default 30s.
    pub backoff_max: Duration,
    /// Default 4s.
    pub request_timeout: Duration,
    /// Default 2s.
    pub connect_timeout: Duration,
}

impl SenderConfig {
    pub fn new(aggregator_url: String, identity: [u8; 32], api_token: ApiToken) -> Self {
        Self {
            aggregator_url,
            identity,
            api_token,
            max_batch: 64,
            flush_interval: Duration::from_millis(400),
            max_queued: 10_000,
            backoff_min: Duration::from_millis(250),
            backoff_max: Duration::from_secs(30),
            request_timeout: Duration::from_secs(4),
            connect_timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SenderStats {
    pub sent: u64,
    pub dropped_overflow: u64,
    pub dropped_rejected: u64,
    pub retries: u64,
}

#[derive(Default)]
struct State {
    queue: VecDeque<(u64, AttestationWire)>,
    next_seq: u64,
    stats: SenderStats,
    shutdown: bool,
    worker_dead: bool,
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct Sender {
    shared: Arc<Shared>,
    max_queued: usize,
    handle: Option<JoinHandle<()>>,
    done: mpsc::Receiver<()>,
}

enum Outcome {
    Delivered,
    Rejected,
    Retry,
}

impl Sender {
    pub fn spawn(cfg: SenderConfig) -> std::io::Result<Sender> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
        });
        let (done_tx, done) = mpsc::channel();
        let max_queued = cfg.max_queued.max(1);
        let worker_shared = shared.clone();
        let handle = thread::Builder::new()
            .name("afterglow-sender".into())
            .spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run(&worker_shared, &cfg)
                }));
                if let Err(p) = r {
                    let msg = p
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| p.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "non-string panic payload".into());
                    log::error!("afterglow sender: worker thread panicked: {msg}");
                }
                worker_shared.lock().worker_dead = true;
                let _ = done_tx.send(());
            })?;
        Ok(Sender {
            shared,
            max_queued,
            handle: Some(handle),
            done,
        })
    }

    /// False once the worker thread has exited (panic or client build failure).
    pub fn is_alive(&self) -> bool {
        !self.shared.lock().worker_dead
    }

    /// Enqueue an attestation. Never blocks on I/O; if the queue is full the
    /// oldest queued item is dropped.
    pub fn submit(&self, w: AttestationWire) {
        let mut st = self.shared.lock();
        let seq = st.next_seq;
        st.next_seq += 1;
        st.queue.push_back((seq, w));
        let first_overflow = st.stats.dropped_overflow == 0;
        let mut overflowed = false;
        while st.queue.len() > self.max_queued {
            st.queue.pop_front();
            st.stats.dropped_overflow += 1;
            overflowed = true;
        }
        drop(st);
        self.shared.cv.notify_all();
        if first_overflow && overflowed {
            log::warn!(
                "afterglow sender: queue full ({} attestations), dropping oldest; \
                 the aggregator is unreachable or too slow (further drops are counted, not logged)",
                self.max_queued
            );
        }
    }

    pub fn stats(&self) -> SenderStats {
        self.shared.lock().stats
    }

    /// Stop the worker and join it. Undelivered items are discarded.
    ///
    /// The thread is always joined before this returns: a geyser plugin's
    /// threads must not outlive `on_unload`. In-flight requests are bounded by
    /// the request timeout (DNS included, via the async hickory resolver), so
    /// the join is bounded too. If the worker has not exited by `deadline`
    /// an error is logged and the join continues. Returns false in that case.
    pub fn shutdown(mut self, deadline: Duration) -> bool {
        self.stop(Some(deadline))
    }

    fn stop(&mut self, deadline: Option<Duration>) -> bool {
        let Some(handle) = self.handle.take() else {
            return true;
        };
        self.shared.lock().shutdown = true;
        self.shared.cv.notify_all();
        let mut prompt = true;
        if let Some(deadline) = deadline
            && let Err(mpsc::RecvTimeoutError::Timeout) = self.done.recv_timeout(deadline)
        {
            prompt = false;
            log::error!(
                "afterglow sender: worker did not stop within {deadline:?}; \
                 waiting for its in-flight request to time out"
            );
        }
        let _ = handle.join();
        prompt
    }
}

impl Drop for Sender {
    /// Joins the worker if `shutdown` was not called, so no path leaks it.
    fn drop(&mut self) {
        self.stop(None);
    }
}

fn run(shared: &Shared, cfg: &SenderConfig) {
    let client = match reqwest::blocking::Client::builder()
        // Async DNS: resolution is cancelled by the request timeout instead of
        // blocking in an uncancellable getaddrinfo call.
        .hickory_dns(true)
        .timeout(cfg.request_timeout)
        .connect_timeout(cfg.connect_timeout)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::error!("afterglow sender: failed to build http client: {e}");
            return;
        }
    };
    let url = format!(
        "{}{}",
        cfg.aggregator_url.trim_end_matches('/'),
        PATH_ATTESTATIONS
    );
    let auth = cfg.api_token.bearer();
    let max_batch = cfg.max_batch.max(1);
    let mut backoff = cfg.backoff_min.min(cfg.backoff_max);
    let mut retrying = false;

    loop {
        let mut st = shared.lock();
        while st.queue.is_empty() && !st.shutdown {
            st = shared.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if st.shutdown {
            return;
        }
        if !retrying {
            let flush_at = Instant::now()
                .checked_add(cfg.flush_interval)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));
            while st.queue.len() < max_batch && !st.shutdown {
                let now = Instant::now();
                if now >= flush_at {
                    break;
                }
                st = shared
                    .cv
                    .wait_timeout(st, flush_at - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            if st.shutdown {
                return;
            }
        }
        let n = st.queue.len().min(max_batch);
        if n == 0 {
            continue; // everything was dropped by overflow meanwhile
        }
        let last_seq = st.queue[n - 1].0;
        let batch = AttestationBatch {
            identity: cfg.identity,
            attestations: st.queue.iter().take(n).map(|(_, w)| w.clone()).collect(),
        };
        drop(st);

        let outcome = post(&client, &url, &auth, &batch);

        let mut st = shared.lock();
        match outcome {
            Outcome::Delivered | Outcome::Rejected => {
                // Remove this batch's items still at the front (some may have
                // been dropped by overflow while in flight).
                while st.queue.front().is_some_and(|(s, _)| *s <= last_seq) {
                    st.queue.pop_front();
                }
                let n = n as u64;
                if matches!(outcome, Outcome::Delivered) {
                    st.stats.sent += n;
                } else {
                    st.stats.dropped_rejected += n;
                }
                backoff = cfg.backoff_min.min(cfg.backoff_max);
                retrying = false;
            }
            Outcome::Retry => {
                st.stats.retries += 1;
                retrying = true;
                let until = Instant::now()
                    .checked_add(backoff)
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));
                while !st.shutdown {
                    let now = Instant::now();
                    if now >= until {
                        break;
                    }
                    st = shared
                        .cv
                        .wait_timeout(st, until - now)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                backoff = backoff.saturating_mul(2).min(cfg.backoff_max);
                if st.shutdown {
                    return;
                }
            }
        }
    }
}

/// Longest aggregator error body that is logged.
const MAX_LOGGED_BODY: usize = 512;

/// At most `max` bytes of `s`, cut at a char boundary.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn post(
    client: &reqwest::blocking::Client,
    url: &str,
    auth: &str,
    batch: &AttestationBatch,
) -> Outcome {
    let body = match serde_json::to_vec(batch) {
        Ok(b) => b,
        Err(e) => {
            log::error!("afterglow sender: serialize failed, dropping batch: {e}");
            return Outcome::Rejected;
        }
    };
    match client
        .post(url)
        .header("content-type", "application/json")
        .header("authorization", auth)
        .body(body)
        .send()
    {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                Outcome::Delivered
            } else if status.as_u16() == 429 || status.is_server_error() {
                log::warn!("afterglow sender: aggregator returned {status}, will retry");
                Outcome::Retry
            } else {
                if status.as_u16() == 401 {
                    log::error!(
                        "afterglow sender: aggregator returned 401: the API token does not \
                         match the current registration; re-register with this key file"
                    );
                }
                let text = resp.text().unwrap_or_default();
                log::error!(
                    "afterglow sender: batch rejected with {status}, dropped (not retried): {}",
                    truncate_utf8(&text, MAX_LOGGED_BODY)
                );
                Outcome::Rejected
            }
        }
        Err(e) => {
            // without_url: the URL may carry credentials (userinfo).
            log::warn!(
                "afterglow sender: transport error, will retry: {}",
                e.without_url()
            );
            Outcome::Retry
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_bounds_and_char_boundary() {
        assert_eq!(truncate_utf8("abc", 512), "abc");
        let long = "x".repeat(2000);
        assert_eq!(truncate_utf8(&long, 512).len(), 512);
        // 'é' is 2 bytes: cutting at 3 must back off to 2.
        assert_eq!(truncate_utf8("ééé", 3), "é");
    }
}
