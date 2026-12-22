//! The load run: register every simulated validator, produce a slot every
//! `slot_ms`, sign it on a small rayon pool, submit through one real plugin
//! `Sender` per validator, and measure what the aggregator makes of it.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use afterglow_core::api::{
    AttestationWire, FinalizedPage, PATH_REGISTRATIONS, RegistrationRequest, RegistryResponse,
};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::message::Attestation;
use afterglow_core::registration::Registration;
use afterglow_core::token::ApiToken;
use afterglow_plugin::sender::{Sender, SenderConfig, SenderStats};
use anyhow::{Context, anyhow, bail};
use futures_util::{StreamExt, stream};
use rayon::prelude::*;
use serde::Serialize;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::ids::{World, first_slot, slot_message};
use crate::mockrpc::Chain;
use crate::prom::{self, Metrics};
use crate::stats::{Percentiles, process_cpu_secs};

/// Signatures per signing job on the pool.
const SIGN_CHUNK: usize = 64;
/// How far back the periodic `/v1/finalized` rescan looks, in slots. Slots
/// that finalize later than this are still counted by the final full scan.
const RESCAN_WINDOW: u64 = 600;
const LATENCY_POLL: Duration = Duration::from_millis(200);
const LATENCY_CONCURRENCY: usize = 16;
const REGISTER_CONCURRENCY: usize = 16;

#[derive(Debug, Clone)]
pub struct RunConfig {
    /// Aggregator base URL, e.g. `http://127.0.0.1:18080`.
    pub aggregator: String,
    /// Defaults to `{aggregator}/metrics`.
    pub metrics_url: Option<String>,
    pub slot_ms: u64,
    pub duration: Duration,
    pub participation: f64,
    pub epoch: u64,
    pub report_every: Duration,
    /// Measure finalization latency of every n-th slot.
    pub sample_every: u64,
    pub max_sign_delay_ms: u64,
    /// The aggregator's `threshold_bps`, to count slots expected to finalize.
    pub threshold_bps: u16,
    pub sign_threads: usize,
    pub wait_aggregator: Duration,
    pub registry_timeout: Duration,
    pub drain_timeout: Duration,
    pub finalize_timeout: Duration,
}

impl RunConfig {
    pub fn new(aggregator: String) -> RunConfig {
        RunConfig {
            aggregator,
            metrics_url: None,
            slot_ms: 400,
            duration: Duration::from_secs(600),
            participation: 0.97,
            epoch: 100,
            report_every: Duration::from_secs(10),
            sample_every: 10,
            max_sign_delay_ms: 300,
            threshold_bps: 6000,
            sign_threads: 4,
            wait_aggregator: Duration::from_secs(300),
            registry_timeout: Duration::from_secs(120),
            drain_timeout: Duration::from_secs(30),
            finalize_timeout: Duration::from_secs(30),
        }
    }

    fn base(&self) -> &str {
        self.aggregator.trim_end_matches('/')
    }

    fn metrics_url(&self) -> String {
        self.metrics_url
            .clone()
            .unwrap_or_else(|| format!("{}/metrics", self.base()))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub duration_secs: f64,
    pub validators: usize,
    pub slot_ms: u64,
    pub participation: f64,
    pub slots_produced: u64,
    /// Produced slots whose participants hold at least `threshold_bps`.
    pub slots_expected: u64,
    /// Produced slots the aggregator lists as finalized.
    pub slots_finalized: u64,
    pub pct_finalized: f64,
    /// Of the expected slots, the share finalized.
    pub pct_expected_finalized: f64,
    pub signatures_submitted: u64,
    pub signatures_sent: u64,
    /// `afterglow_attestations_enqueued_total` gained during the run.
    pub accepted: Option<f64>,
    /// `afterglow_attestations_rejected_total` gained during the run, by reason.
    pub rejected: BTreeMap<String, f64>,
    /// Accepted (else submitted) signatures per second of load.
    pub sustained_sig_rate: f64,
    pub latency: Percentiles,
    pub max_lag_slots: u64,
    pub sender_retries: u64,
    pub dropped_overflow: u64,
    pub dropped_rejected: u64,
    /// Items still queued when the senders were shut down.
    pub undelivered: u64,
    pub dead_senders: u64,
    pub max_outbox_rows: Option<f64>,
    pub max_pending_rows: Option<f64>,
    pub loadgen_cpu_secs: f64,
    /// Wall time the signing pool spent signing.
    pub signer_busy_secs: f64,
    pub sign_threads: usize,
    /// Signatures ready more than one slot after they were due.
    pub signatures_late: u64,
    pub passed: bool,
    pub failures: Vec<String>,
}

impl Summary {
    pub fn finish(&mut self) {
        self.failures.clear();
        if self.slots_expected > 0 && self.pct_expected_finalized < 99.0 {
            self.failures.push(format!(
                "{:.2}% of {} finalizable slots finalized (< 99%)",
                self.pct_expected_finalized, self.slots_expected
            ));
        }
        if self.dropped_overflow + self.dropped_rejected > 0 {
            self.failures.push(format!(
                "senders dropped {} attestations ({} queue overflow, {} rejected)",
                self.dropped_overflow + self.dropped_rejected,
                self.dropped_overflow,
                self.dropped_rejected
            ));
        }
        if self.undelivered > 0 {
            self.failures.push(format!(
                "{} attestations still queued at shutdown",
                self.undelivered
            ));
        }
        if self.dead_senders > 0 {
            self.failures
                .push(format!("{} sender threads died", self.dead_senders));
        }
        self.passed = self.failures.is_empty();
    }
}

#[derive(Default)]
struct Counters {
    submitted: AtomicU64,
    signer_nanos: AtomicU64,
    late: AtomicU64,
}

struct SlotRec {
    slot: u64,
    expected: bool,
}

/// Shared by the driver, the latency poller and the reporter.
struct Probe {
    http: reqwest::Client,
    base: String,
    metrics_url: String,
    first: u64,
    counters: Counters,
    slots: Mutex<Vec<SlotRec>>,
    /// Sampled slots not yet seen finalized: slot -> produced at.
    pending: Mutex<BTreeMap<u64, Instant>>,
    latencies: Mutex<Vec<f64>>,
    agg: Mutex<AggView>,
    senders: Vec<Mutex<Sender>>,
}

#[derive(Default)]
struct AggView {
    finalized: BTreeSet<u64>,
    baseline: Option<Metrics>,
    last: Option<Metrics>,
    max_lag: u64,
    max_outbox: Option<f64>,
    max_pending: Option<f64>,
}

fn max_opt(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    }
}

impl Probe {
    fn sender_totals(&self) -> (SenderStats, u64) {
        let mut t = SenderStats::default();
        let mut dead = 0;
        for s in &self.senders {
            let s = s.lock().unwrap();
            let st = s.stats();
            t.sent += st.sent;
            t.retries += st.retries;
            t.dropped_overflow += st.dropped_overflow;
            t.dropped_rejected += st.dropped_rejected;
            if !s.is_alive() {
                dead += 1;
            }
        }
        (t, dead)
    }

    async fn scrape(&self) -> Option<Metrics> {
        let r = self.http.get(&self.metrics_url).send().await.ok()?;
        if !r.status().is_success() {
            return None;
        }
        Some(prom::parse(&r.text().await.ok()?))
    }

    /// Finalized slots in `from..=to`, following `next` pages.
    async fn finalized_between(&self, from: u64, to: u64) -> anyhow::Result<Vec<u64>> {
        let mut out = Vec::new();
        let mut cursor = from;
        loop {
            let page: FinalizedPage = self
                .http
                .get(format!(
                    "{}/v1/finalized?from={cursor}&limit=1000",
                    self.base
                ))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let mut past = false;
            for s in &page.slots {
                if s.slot > to {
                    past = true;
                    break;
                }
                out.push(s.slot);
            }
            match page.next {
                Some(n) if !past => cursor = n,
                _ => return Ok(out),
            }
        }
    }

    fn produced(&self) -> (u64, Option<u64>) {
        let s = self.slots.lock().unwrap();
        (s.len() as u64, s.last().map(|r| r.slot))
    }

    /// Refresh the aggregator view: finalized slots (from `from`) and metrics.
    async fn refresh(&self, from: u64) {
        let (_, newest) = self.produced();
        let to = newest.unwrap_or(self.first);
        let fin = self.finalized_between(from, to).await;
        let m = self.scrape().await;
        let mut agg = self.agg.lock().unwrap();
        match fin {
            Ok(f) => agg.finalized.extend(f),
            Err(e) => tracing::warn!("reading /v1/finalized failed: {e}"),
        }
        if let Some(newest) = newest {
            let fin = agg
                .finalized
                .last()
                .copied()
                .unwrap_or(self.first.saturating_sub(1));
            agg.max_lag = agg.max_lag.max(newest.saturating_sub(fin));
        }
        if let Some(m) = m {
            agg.max_outbox = max_opt(agg.max_outbox, m.get("afterglow_bundle_outbox_rows", &[]));
            agg.max_pending = max_opt(agg.max_pending, m.get("afterglow_pending_rows", &[]));
            if agg.baseline.is_none() {
                agg.baseline = Some(m.clone());
            }
            agg.last = Some(m);
        }
    }

    /// `name` gained since the baseline scrape.
    fn delta(agg: &AggView, name: &str) -> Option<f64> {
        let last = agg.last.as_ref()?.get(name, &[])?;
        let base = agg
            .baseline
            .as_ref()
            .and_then(|b| b.get(name, &[]))
            .unwrap_or(0.0);
        Some(last - base)
    }

    fn rejected_delta(agg: &AggView) -> BTreeMap<String, f64> {
        const NAME: &str = "afterglow_attestations_rejected_total";
        let Some(last) = &agg.last else {
            return BTreeMap::new();
        };
        let base = agg
            .baseline
            .as_ref()
            .map(|b| b.by_label(NAME, "reason"))
            .unwrap_or_default();
        last.by_label(NAME, "reason")
            .into_iter()
            .map(|(k, v)| {
                let d = v - base.get(&k).copied().unwrap_or(0.0);
                (k, d)
            })
            .filter(|(_, d)| *d > 0.0)
            .collect()
    }

    fn latency(&self) -> Percentiles {
        Percentiles::of(&self.latencies.lock().unwrap())
    }

    /// Poll each pending sampled slot until it is finalized.
    async fn poll_latency(&self) {
        let pending: Vec<(u64, Instant)> = self
            .pending
            .lock()
            .unwrap()
            .iter()
            .map(|(s, t)| (*s, *t))
            .collect();
        let done: Vec<(u64, f64)> = stream::iter(pending)
            .map(|(slot, produced)| async move {
                let r = self
                    .http
                    .get(format!("{}/v1/slots/{slot}", self.base))
                    .send()
                    .await
                    .ok()?;
                if !r.status().is_success() {
                    return None;
                }
                let v: serde_json::Value = r.json().await.ok()?;
                (v["status"] == "finalized")
                    .then(|| (slot, produced.elapsed().as_secs_f64() * 1000.0))
            })
            .buffer_unordered(LATENCY_CONCURRENCY)
            .filter_map(|x| async move { x })
            .collect()
            .await;
        if done.is_empty() {
            return;
        }
        let mut p = self.pending.lock().unwrap();
        let mut l = self.latencies.lock().unwrap();
        for (slot, ms) in done {
            p.remove(&slot);
            l.push(ms);
        }
    }

    fn report_line(&self, t0: Instant, last_submitted: &mut (Instant, u64)) -> String {
        let (produced, newest) = self.produced();
        let submitted = self.counters.submitted.load(Ordering::Relaxed);
        let now = Instant::now();
        let dt = now.duration_since(last_submitted.0).as_secs_f64().max(1e-9);
        let rate = (submitted - last_submitted.1) as f64 / dt;
        *last_submitted = (now, submitted);
        let (st, dead) = self.sender_totals();
        let agg = self.agg.lock().unwrap();
        let fin_newest = agg.finalized.last().copied();
        let lag = match (newest, fin_newest) {
            (Some(n), Some(f)) => (n.saturating_sub(f)).to_string(),
            (Some(n), None) => format!(">{}", n - self.first),
            _ => "-".into(),
        };
        let f = |v: Option<f64>| v.map_or("-".to_string(), |v| format!("{v:.0}"));
        let last = agg.last.as_ref();
        let rej = Self::rejected_delta(&agg)
            .iter()
            .map(|(k, v)| format!("{k}:{v:.0}"))
            .collect::<Vec<_>>()
            .join(",");
        let busy = self.counters.signer_nanos.load(Ordering::Relaxed) as f64 / 1e9;
        format!(
            "t={:>4.0}s slots={produced} sigs={submitted} (+{rate:.0}/s) | sender sent={} retries={} drop_ovf={} drop_rej={}{} | agg fin={} newest={} lag={lag} pending={} outbox={} enq={} rej=[{rej}] | {} | sign_busy={busy:.1}s late={}",
            t0.elapsed().as_secs_f64(),
            st.sent,
            st.retries,
            st.dropped_overflow,
            st.dropped_rejected,
            if dead > 0 {
                format!(" DEAD={dead}")
            } else {
                String::new()
            },
            agg.finalized.len(),
            fin_newest.map_or("-".into(), |s| s.to_string()),
            f(last.and_then(|m| m.get("afterglow_pending_rows", &[]))),
            f(last.and_then(|m| m.get("afterglow_bundle_outbox_rows", &[]))),
            f(Self::delta(&agg, "afterglow_attestations_enqueued_total")),
            self.latency(),
            self.counters.late.load(Ordering::Relaxed),
        )
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn wait_healthy(http: &reqwest::Client, base: &str, timeout: Duration) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut said = false;
    loop {
        if let Ok(r) = http.get(format!("{base}/healthz")).send().await
            && r.status().is_success()
        {
            return Ok(());
        }
        if !said {
            println!("waiting for the aggregator at {base}/healthz ...");
            said = true;
        }
        if Instant::now() >= deadline {
            bail!("aggregator at {base} did not answer /healthz within {timeout:?}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Register one validator. An existing registration of the same key (409
/// `stale_registration` or 429 `rotation_too_soon` on a re-run) counts as done.
async fn register_one(
    http: &reqwest::Client,
    base: &str,
    world: &World,
    i: usize,
    public_key: Vec<u8>,
) -> anyhow::Result<bool> {
    let v = &world.validators[i];
    let reg = Registration {
        genesis_hash: world.genesis,
        identity: v.identity,
        mldsa44_public_key: public_key.clone(),
        api_token_sha256: ApiToken::from_seed(&v.mldsa_seed).sha256(),
        timestamp: now_secs(),
    };
    let message = reg.to_message();
    let om = solana_offchain_message::OffchainMessage::new(0, message.as_bytes())
        .map_err(|e| anyhow!("offchain message: {e}"))?;
    let sig: [u8; 64] = om
        .sign(&v.keypair)
        .map_err(|e| anyhow!("signing registration: {e}"))?
        .into();
    let body = RegistrationRequest {
        message,
        identity_signature: sig,
        mldsa44_public_key: public_key,
    };
    let r = http
        .post(format!("{base}{PATH_REGISTRATIONS}"))
        .json(&body)
        .send()
        .await
        .with_context(|| format!("registering validator {i}"))?;
    let status = r.status();
    if status.is_success() {
        return Ok(true);
    }
    let text = r.text().await.unwrap_or_default();
    if (status == 409 && text.contains("stale_registration"))
        || (status == 429 && text.contains("rotation_too_soon"))
    {
        return Ok(false);
    }
    bail!("registering validator {i}: {status}: {text}")
}

async fn wait_registry(
    http: &reqwest::Client,
    base: &str,
    world: &World,
    epoch: u64,
    timeout: Duration,
) -> anyhow::Result<()> {
    let want: HashSet<[u8; 32]> = world.validators.iter().map(|v| v.identity).collect();
    let deadline = Instant::now() + timeout;
    let mut seen = 0;
    loop {
        let r = http
            .get(format!("{base}/v1/epochs/{epoch}/registry"))
            .send()
            .await?;
        if r.status().is_success() {
            let reg: RegistryResponse = r.json().await?;
            let have: HashSet<[u8; 32]> = reg.entries.iter().map(|e| e.identity).collect();
            seen = want.iter().filter(|id| have.contains(*id)).count();
            if seen == want.len() {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "epoch {epoch} registry lists {seen} of {} validators after {timeout:?}; \
                 was the aggregator started against this loadgen's RPC with a fresh database \
                 (or one from a run with the same --seed and --epoch)?",
                want.len()
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Drive the aggregator. The mock RPC serving `chain` must already be up and
/// the aggregator configured against it.
pub async fn run(cfg: RunConfig, world: Arc<World>, chain: Arc<Chain>) -> anyhow::Result<Summary> {
    let base = cfg.base().to_string();
    let first = first_slot(cfg.epoch);
    chain.set_slot(first);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    println!("{}", world.summary());
    println!(
        "genesis {}  epoch {}  first slot {first}",
        bs58::encode(world.genesis).into_string(),
        cfg.epoch
    );

    let w = world.clone();
    let signers: Arc<Vec<AttestationSigner>> = Arc::new(
        tokio::task::spawn_blocking(move || {
            w.validators
                .par_iter()
                .map(|v| AttestationSigner::from_seed(v.mldsa_seed))
                .collect()
        })
        .await?,
    );

    wait_healthy(&http, &base, cfg.wait_aggregator).await?;
    let t = Instant::now();
    let results: Vec<anyhow::Result<bool>> = stream::iter(0..world.validators.len())
        .map(|i| {
            let (http, base, world, pk) = (&http, &base, &world, signers[i].public_key());
            async move { register_one(http, base, world, i, pk).await }
        })
        .buffer_unordered(REGISTER_CONCURRENCY)
        .collect()
        .await;
    let mut new = 0;
    for r in results {
        new += usize::from(r?);
    }
    println!(
        "registered {} validators ({new} new) in {:.1}s",
        world.validators.len(),
        t.elapsed().as_secs_f64()
    );
    wait_registry(&http, &base, &world, cfg.epoch, cfg.registry_timeout).await?;
    println!("epoch {} registry lists every validator", cfg.epoch);

    let mut senders = Vec::with_capacity(world.validators.len());
    for v in &world.validators {
        let sc = SenderConfig::new(base.clone(), v.identity, ApiToken::from_seed(&v.mldsa_seed));
        senders.push(Mutex::new(
            Sender::spawn(sc).context("spawning sender thread")?,
        ));
    }

    let probe = Arc::new(Probe {
        http: http.clone(),
        base: base.clone(),
        metrics_url: cfg.metrics_url(),
        first,
        counters: Counters::default(),
        slots: Mutex::new(Vec::new()),
        pending: Mutex::new(BTreeMap::new()),
        latencies: Mutex::new(Vec::new()),
        agg: Mutex::new(AggView::default()),
        senders,
    });
    // Slots of an earlier run would be counted as finalized (and their
    // signatures as duplicates): refuse to measure on top of them.
    let old = probe.finalized_between(first, u64::MAX).await?;
    if let Some(s) = old.first() {
        bail!(
            "the aggregator already has finalized slot {s} (from slot {first} on) from an \
             earlier run; use a fresh database, or another --epoch"
        );
    }
    // Baseline metrics before any load.
    probe.refresh(first).await;

    let pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(cfg.sign_threads.max(1))
            .thread_name(|i| format!("loadgen-sign-{i}"))
            .build()?,
    );
    let stop = CancellationToken::new();
    let t0 = Instant::now();

    let latency_task = {
        let (probe, stop) = (probe.clone(), stop.clone());
        tokio::spawn(async move {
            while !stop.is_cancelled() {
                probe.poll_latency().await;
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = tokio::time::sleep(LATENCY_POLL) => {}
                }
            }
        })
    };
    let report_task = {
        let (probe, stop) = (probe.clone(), stop.clone());
        let every = cfg.report_every;
        tokio::spawn(async move {
            let mut last = (Instant::now(), 0u64);
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tick.tick() => {}
                }
                let newest = probe.produced().1.unwrap_or(first);
                probe
                    .refresh(newest.saturating_sub(RESCAN_WINDOW).max(first))
                    .await;
                println!("{}", probe.report_line(t0, &mut last));
            }
        })
    };

    // The slot clock.
    let slot_dur = Duration::from_millis(cfg.slot_ms);
    let mut ticker = tokio::time::interval(slot_dur);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Burst);
    let end = t0 + cfg.duration;
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut slot = first;
    loop {
        ticker.tick().await;
        if Instant::now() >= end {
            break;
        }
        chain.set_slot(slot);
        let mut parts = world.participants(slot, cfg.participation, cfg.max_sign_delay_ms);
        let expected = world.meets_threshold(&parts, cfg.threshold_bps);
        let produced = Instant::now();
        probe.slots.lock().unwrap().push(SlotRec { slot, expected });
        if expected && (slot - first).is_multiple_of(cfg.sample_every.max(1)) {
            probe.pending.lock().unwrap().insert(slot, produced);
        }
        let (block_id, bank_hash) = slot_message(world.seed, slot);
        let att = Attestation {
            slot,
            block_id,
            bank_hash,
        };
        parts.sort_unstable_by_key(|p| p.1);
        for chunk in parts.chunks(SIGN_CHUNK) {
            let chunk = chunk.to_vec();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (signers, probe2, genesis) = (signers.clone(), probe.clone(), world.genesis);
            pool.spawn(move || {
                let t = Instant::now();
                let out: Vec<(u32, u64, AttestationWire)> = chunk
                    .iter()
                    .map(|&(i, d)| {
                        let sig = signers[i as usize].sign(&att, &genesis);
                        (i, d, AttestationWire::new(&att, &sig))
                    })
                    .collect();
                probe2
                    .counters
                    .signer_nanos
                    .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
                let _ = tx.send(out);
            });
            let probe = probe.clone();
            tasks.spawn(async move {
                let Ok(out) = rx.await else { return };
                let ready = Instant::now();
                for (i, d, w) in out {
                    let due = produced + Duration::from_millis(d);
                    if ready > due + slot_dur {
                        probe.counters.late.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::time::sleep_until(due.into()).await;
                    probe.senders[i as usize].lock().unwrap().submit(w);
                    probe.counters.submitted.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        while tasks.try_join_next().is_some() {}
        slot += 1;
    }
    let load_secs = t0.elapsed().as_secs_f64();
    while tasks.join_next().await.is_some() {}
    let late = probe.counters.late.load(Ordering::Relaxed);
    if late > 0 {
        eprintln!(
            "WARNING: {late} signatures were ready more than one slot after they were due: \
             the load generator could not keep up (raise --sign-threads)"
        );
    }
    println!("load stopped after {load_secs:.1}s; draining senders");

    // Drain: every submitted item delivered or dropped.
    let submitted = probe.counters.submitted.load(Ordering::Relaxed);
    let drain_deadline = Instant::now() + cfg.drain_timeout;
    loop {
        let (st, _) = probe.sender_totals();
        if st.sent + st.dropped_overflow + st.dropped_rejected >= submitted
            || Instant::now() >= drain_deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Wait for the aggregator to finalize the remaining expected slots.
    let expected: Vec<u64> = probe
        .slots
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.expected)
        .map(|r| r.slot)
        .collect();
    let fin_deadline = Instant::now() + cfg.finalize_timeout;
    loop {
        probe.refresh(first).await;
        let done = {
            let agg = probe.agg.lock().unwrap();
            expected.iter().all(|s| agg.finalized.contains(s))
        };
        if done || Instant::now() >= fin_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // One last latency poll for slots that finalized during the wait.
    probe.poll_latency().await;
    stop.cancel();
    let _ = latency_task.await;
    let _ = report_task.await;

    let (st, dead) = probe.sender_totals();
    let undelivered = submitted.saturating_sub(st.sent + st.dropped_overflow + st.dropped_rejected);
    let probe = Arc::into_inner(probe).ok_or_else(|| anyhow!("probe still shared"))?;
    let senders: Vec<Sender> = probe
        .senders
        .into_iter()
        .map(|m| m.into_inner().unwrap())
        .collect();
    tokio::task::spawn_blocking(move || {
        senders.into_par_iter().for_each(|s| {
            s.shutdown(Duration::from_secs(5));
        });
    })
    .await?;

    let slots = probe.slots.into_inner().unwrap();
    let agg = probe.agg.into_inner().unwrap();
    let produced = slots.len() as u64;
    let finalized = slots
        .iter()
        .filter(|r| agg.finalized.contains(&r.slot))
        .count() as u64;
    let n_expected = expected.len() as u64;
    let fin_expected = expected
        .iter()
        .filter(|s| agg.finalized.contains(s))
        .count() as u64;
    let pct = |a: u64, b: u64| {
        if b == 0 {
            100.0
        } else {
            a as f64 * 100.0 / b as f64
        }
    };
    let accepted = Probe::delta(&agg, "afterglow_attestations_enqueued_total");
    let mut summary = Summary {
        duration_secs: load_secs,
        validators: world.validators.len(),
        slot_ms: cfg.slot_ms,
        participation: cfg.participation,
        slots_produced: produced,
        slots_expected: n_expected,
        slots_finalized: finalized,
        pct_finalized: pct(finalized, produced),
        pct_expected_finalized: pct(fin_expected, n_expected),
        signatures_submitted: submitted,
        signatures_sent: st.sent,
        accepted,
        rejected: Probe::rejected_delta(&agg),
        sustained_sig_rate: accepted.unwrap_or(submitted as f64) / load_secs.max(1e-9),
        latency: Percentiles::of(&probe.latencies.into_inner().unwrap()),
        max_lag_slots: agg.max_lag,
        sender_retries: st.retries,
        dropped_overflow: st.dropped_overflow,
        dropped_rejected: st.dropped_rejected,
        undelivered,
        dead_senders: dead,
        max_outbox_rows: agg.max_outbox,
        max_pending_rows: agg.max_pending,
        loadgen_cpu_secs: process_cpu_secs(),
        signer_busy_secs: probe.counters.signer_nanos.load(Ordering::Relaxed) as f64 / 1e9,
        sign_threads: cfg.sign_threads,
        signatures_late: late,
        passed: false,
        failures: vec![],
    };
    summary.finish();
    Ok(summary)
}

/// Human-readable final report.
pub fn print_summary(s: &Summary) {
    println!("==== afterglow-loadgen summary ====");
    println!(
        "load: {:.1}s, {} validators, slot {} ms, participation {}",
        s.duration_secs, s.validators, s.slot_ms, s.participation
    );
    println!(
        "slots: produced {}, finalized {} ({:.2}%), finalizable {} of which finalized {:.2}%, max lag {} slots",
        s.slots_produced,
        s.slots_finalized,
        s.pct_finalized,
        s.slots_expected,
        s.pct_expected_finalized,
        s.max_lag_slots
    );
    println!(
        "signatures: submitted {}, sent {}, accepted {}, sustained {:.0}/s, rejected {:?}",
        s.signatures_submitted,
        s.signatures_sent,
        s.accepted.map_or("-".into(), |a| format!("{a:.0}")),
        s.sustained_sig_rate,
        s.rejected
    );
    println!("latency (produce -> finalized, sampled): {}", s.latency);
    println!(
        "senders: retries {}, dropped overflow {}, dropped rejected {}, undelivered {}, dead {}",
        s.sender_retries, s.dropped_overflow, s.dropped_rejected, s.undelivered, s.dead_senders
    );
    println!(
        "aggregator: max outbox rows {}, max pending rows {}",
        s.max_outbox_rows.map_or("-".into(), |v| format!("{v:.0}")),
        s.max_pending_rows.map_or("-".into(), |v| format!("{v:.0}"))
    );
    println!(
        "loadgen: cpu {:.1}s, signer busy {:.1}s on {} threads ({:.0}%), late signatures {}",
        s.loadgen_cpu_secs,
        s.signer_busy_secs,
        s.sign_threads,
        s.signer_busy_secs * 100.0 / (s.duration_secs * s.sign_threads as f64).max(1e-9),
        s.signatures_late
    );
    if s.passed {
        println!("PASS");
    } else {
        for f in &s.failures {
            println!("FAIL: {f}");
        }
    }
    println!("{}", serde_json::to_string(s).expect("summary serializes"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> Summary {
        Summary {
            duration_secs: 10.0,
            validators: 3,
            slot_ms: 400,
            participation: 1.0,
            slots_produced: 25,
            slots_expected: 25,
            slots_finalized: 25,
            pct_finalized: 100.0,
            pct_expected_finalized: 100.0,
            signatures_submitted: 75,
            signatures_sent: 75,
            accepted: Some(75.0),
            rejected: BTreeMap::new(),
            sustained_sig_rate: 7.5,
            latency: Percentiles::default(),
            max_lag_slots: 2,
            sender_retries: 0,
            dropped_overflow: 0,
            dropped_rejected: 0,
            undelivered: 0,
            dead_senders: 0,
            max_outbox_rows: None,
            max_pending_rows: None,
            loadgen_cpu_secs: 1.0,
            signer_busy_secs: 0.1,
            sign_threads: 4,
            signatures_late: 0,
            passed: false,
            failures: vec![],
        }
    }

    #[test]
    fn pass_criteria() {
        let mut s = summary();
        s.finish();
        assert!(s.passed, "{:?}", s.failures);
        s.pct_expected_finalized = 98.9;
        s.finish();
        assert!(!s.passed);
        s.pct_expected_finalized = 99.0;
        s.dropped_rejected = 1;
        s.finish();
        assert!(!s.passed);
        assert_eq!(s.failures.len(), 1);
        s.dropped_rejected = 0;
        s.undelivered = 3;
        s.finish();
        assert!(!s.passed);
        s.undelivered = 0;
        s.slots_expected = 0;
        s.pct_expected_finalized = 0.0;
        s.finish();
        assert!(s.passed);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["passed"], true);
        assert_eq!(v["latency"]["n"], 0);
    }

    #[test]
    fn rejected_delta_subtracts_baseline() {
        let agg = AggView {
            baseline: Some(prom::parse(
                "afterglow_attestations_rejected_total{reason=\"busy\"} 2\nafterglow_attestations_enqueued_total 10\n",
            )),
            last: Some(prom::parse(
                "afterglow_attestations_rejected_total{reason=\"busy\"} 5\nafterglow_attestations_rejected_total{reason=\"unstaked\"} 1\nafterglow_attestations_enqueued_total 110\n",
            )),
            ..AggView::default()
        };
        let r = Probe::rejected_delta(&agg);
        assert_eq!(r.get("busy"), Some(&3.0));
        assert_eq!(r.get("unstaked"), Some(&1.0));
        assert_eq!(
            Probe::delta(&agg, "afterglow_attestations_enqueued_total"),
            Some(100.0)
        );
        assert_eq!(Probe::delta(&agg, "missing"), None);
    }
}
