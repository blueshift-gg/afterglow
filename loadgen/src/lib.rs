//! Load generator for the Afterglow coordinator's attestation ingest.
//!
//! Synthesizes validators with Falcon keys, posts one attestation per
//! validator per window to `POST /v1/attestations`, and reports ingest
//! latency, accepted/rejected counts, the time until the posted stake
//! crosses the threshold (ingest) and, when the coordinator finalizes, until
//! `GET /v1/latest` reaches the window's slot (finalized).

pub mod mock;
pub mod prom;
pub mod stats;

use std::sync::Arc;
use std::time::{Duration, Instant};

use afterglow::THRESHOLD_BPS;
use afterglow_client::registration::falcon_sign;
use afterglow_core::api::{AttestationPost, LatestResponse};
use afterglow_core::{Attestation, Cadence};
use anyhow::{bail, Context, Result};
use pqcrypto_falcon::falcon512::{self, SecretKey};
use pqcrypto_traits::sign::PublicKey as _;
use serde::Deserialize;
use solana_pubkey::Pubkey;
use tokio::sync::Semaphore;

pub use mock::{run_mock, Mock};
use stats::Percentiles;

pub struct Validator {
    pub vote: Pubkey,
    pub sk: SecretKey,
    /// Prepared Falcon public key, as stored in the `FalconKey` account.
    pub prepared: [u8; afterglow::PREPARED_LEN],
}

impl Validator {
    pub fn generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        let prepared = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(pk.as_bytes())
            .expect("falcon pubkey")
            .try_prepare_pubkey()
            .expect("prepares");
        Self {
            vote: Pubkey::new_unique(),
            sk,
            prepared: *prepared.as_bytes(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Params {
    pub validators: usize,
    pub windows: usize,
    /// Cluster genesis hash the messages are for.
    pub genesis: [u8; 32],
    /// Slot of the first window; later windows are `window` slots apart.
    pub base_slot: u64,
    /// Slots per window: the coordinator's cadence at `base_slot`.
    pub window: u64,
    /// Posts in flight at once.
    pub concurrency: usize,
    /// How long to wait for `Latest` to reach a window's slot (0: don't).
    pub latest_timeout: Duration,
}

impl Params {
    pub fn new(validators: usize, windows: usize) -> Self {
        Self {
            validators,
            windows,
            genesis: mock::GENESIS,
            base_slot: mock::BASE_SLOT,
            window: Cadence::DEFAULT.window,
            concurrency: 64,
            latest_timeout: Duration::from_secs(60),
        }
    }

    pub fn window_slot(&self, w: usize) -> u64 {
        self.base_slot + w as u64 * self.window
    }
}

#[derive(Debug, Clone, Default)]
pub struct WindowReport {
    pub slot: u64,
    pub accepted: u64,
    pub rejected: u64,
    /// Refused because the window had already finalized (not counted as
    /// rejected).
    pub late: u64,
    /// From the start of the window's posts until a response showed the
    /// signed stake at the threshold.
    pub time_to_threshold: Option<Duration>,
    /// From the same start until `GET /v1/latest` reached the slot.
    pub time_to_latest: Option<Duration>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub windows: Vec<WindowReport>,
    pub accepted: u64,
    pub duplicates: u64,
    pub rejected: u64,
    pub late: u64,
    /// Rejections and failures by HTTP status (0: transport error).
    pub by_status: Vec<(u16, u64)>,
    /// Latency of every post, ms.
    pub ingest: Percentiles,
    pub time_to_threshold: Percentiles,
    pub time_to_latest: Percentiles,
    pub elapsed: Duration,
}

#[derive(Deserialize)]
struct AcceptedBody {
    signed_stake: u64,
    total_stake: u64,
}

struct PostResult {
    status: u16,
    latency: Duration,
    /// When the response arrived, since the window started.
    at: Duration,
    threshold: bool,
    /// Refused only because `Latest` had already reached the window: the
    /// coordinator finalized before this post arrived (not an error).
    late: bool,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
}

/// Posts one window's attestations and waits for `Latest`.
async fn window(
    http: &reqwest::Client,
    coordinator: &str,
    p: &Params,
    vals: &Arc<Vec<Validator>>,
    w: usize,
) -> (WindowReport, Vec<PostResult>) {
    let slot = p.window_slot(w);
    let att = Attestation {
        slot,
        bank_hash: [w as u8 + 1; 32],
    };
    let message = att.message_bytes(&p.genesis);
    let sem = Arc::new(Semaphore::new(p.concurrency));
    let start = Instant::now();
    let mut tasks = Vec::with_capacity(vals.len());
    for i in 0..vals.len() {
        let (http, vals, sem) = (http.clone(), vals.clone(), sem.clone());
        let url = format!("{coordinator}/v1/attestations");
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore");
            let v = &vals[i];
            let post = AttestationPost {
                vote: v.vote.to_string(),
                slot,
                message: hex::encode(message),
                signature: hex::encode(falcon_sign(&v.sk, &message)),
            };
            let t = Instant::now();
            let r = http.post(url).json(&post).send().await;
            let latency = t.elapsed();
            let at = start.elapsed();
            match r {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let (mut threshold, mut late) = (false, false);
                    if status == 202 {
                        threshold = r.json::<AcceptedBody>().await.is_ok_and(|b| {
                            b.signed_stake as u128 * 10_000
                                >= b.total_stake as u128 * THRESHOLD_BPS as u128
                        });
                    } else if status == 422 {
                        late = r
                            .json::<ErrorBody>()
                            .await
                            .is_ok_and(|b| b.code == "NotNewerThanLatest");
                    }
                    PostResult {
                        status,
                        latency,
                        at,
                        threshold,
                        late,
                    }
                }
                Err(_) => PostResult {
                    status: 0,
                    latency,
                    at,
                    threshold: false,
                    late: false,
                },
            }
        }));
    }
    let mut results = Vec::with_capacity(tasks.len());
    for t in tasks {
        results.push(t.await.expect("post task"));
    }
    let mut rep = WindowReport {
        slot,
        ..Default::default()
    };
    for r in &results {
        match r.status {
            202 => rep.accepted += 1,
            409 => {}
            _ if r.late => rep.late += 1,
            _ => rep.rejected += 1,
        }
    }
    rep.time_to_threshold = results.iter().filter(|r| r.threshold).map(|r| r.at).min();
    if !p.latest_timeout.is_zero() {
        while start.elapsed() < p.latest_timeout {
            let latest = async {
                http.get(format!("{coordinator}/v1/latest"))
                    .send()
                    .await
                    .ok()?
                    .json::<LatestResponse>()
                    .await
                    .ok()
            }
            .await;
            if latest.is_some_and(|l| l.slot >= slot) {
                rep.time_to_latest = Some(start.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    (rep, results)
}

/// `GET <coordinator>/v1/cadence`; a 404 is a coordinator from before the
/// cadence was configurable, on [`Cadence::DEFAULT`].
pub async fn fetch_cadence(coordinator: &str) -> Result<Cadence> {
    let resp = reqwest::get(format!("{coordinator}/v1/cadence"))
        .await
        .context("GET /v1/cadence")?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Cadence::DEFAULT);
    }
    let c: Cadence = resp
        .error_for_status()
        .context("GET /v1/cadence")?
        .json()
        .await
        .context("GET /v1/cadence: not a cadence")?;
    c.validate().context("GET /v1/cadence")?;
    Ok(c)
}

/// Runs `p.windows` windows against `coordinator` (a base URL). `before_window`
/// runs first for each window, e.g. to advance a mock chain's slot.
pub async fn run(
    coordinator: &str,
    p: &Params,
    vals: Vec<Validator>,
    mut before_window: impl FnMut(u64),
) -> Result<Report> {
    if vals.is_empty() || p.windows == 0 {
        bail!("need at least one validator and one window");
    }
    let coordinator = coordinator.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(p.concurrency)
        .timeout(Duration::from_secs(30))
        .build()?;
    let vals = Arc::new(vals);
    let start = Instant::now();
    let mut report = Report::default();
    let (mut lat, mut ttt, mut ttl) = (vec![], vec![], vec![]);
    let mut by_status = std::collections::BTreeMap::<u16, u64>::new();
    for w in 0..p.windows {
        before_window(p.window_slot(w));
        let (rep, results) = window(&http, coordinator, p, &vals, w).await;
        for r in &results {
            lat.push(r.latency.as_secs_f64() * 1e3);
            if r.status == 409 {
                report.duplicates += 1;
            }
            if r.status != 202 && !r.late {
                *by_status.entry(r.status).or_default() += 1;
            }
        }
        report.accepted += rep.accepted;
        report.rejected += rep.rejected;
        report.late += rep.late;
        ttt.extend(rep.time_to_threshold.map(|d| d.as_secs_f64() * 1e3));
        ttl.extend(rep.time_to_latest.map(|d| d.as_secs_f64() * 1e3));
        report.windows.push(rep);
    }
    report.by_status = by_status.into_iter().collect();
    report.ingest = Percentiles::of(&lat);
    report.time_to_threshold = Percentiles::of(&ttt);
    report.time_to_latest = Percentiles::of(&ttl);
    report.elapsed = start.elapsed();
    Ok(report)
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "accepted={} late={} duplicates={} rejected={} elapsed={:.2}s",
            self.accepted,
            self.late,
            self.duplicates,
            self.rejected,
            self.elapsed.as_secs_f64()
        )?;
        for (s, n) in &self.by_status {
            writeln!(f, "  status {s}: {n}")?;
        }
        writeln!(f, "ingest latency      {}", self.ingest)?;
        writeln!(f, "time to threshold   {}", self.time_to_threshold)?;
        write!(f, "time to Latest      {}", self.time_to_latest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_follow_params_window() {
        let p = Params {
            window: 128,
            base_slot: 6400,
            ..Params::new(1, 3)
        };
        let slots: Vec<_> = (0..3).map(|w| p.window_slot(w)).collect();
        assert_eq!(slots, [6400, 6528, 6656]);
        assert_eq!(Params::new(1, 1).window, 64);
    }
}
