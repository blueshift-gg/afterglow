//! Agave geyser plugin: forwards footers and roots to a worker thread that
//! pairs them, signs attestations, and hands them to the `Sender`.
//!
//! Validator callbacks never block: they `try_send` onto a bounded channel
//! and count drops.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use afterglow_core::{
    api::AttestationWire, crypto::AttestationSigner, encoding::decode_b58_32, keyfile,
    token::ApiToken,
};
use agave_geyser_plugin_interface::{
    block_footer::VersionedBlockFooter,
    geyser_plugin_interface::{
        GeyserPlugin, GeyserPluginError, ReplicaBlockFooterInfoVersions, Result, SlotStatus,
    },
};

use crate::{
    config::{self, DEFAULT_EVENT_CHANNEL_CAPACITY, PluginConfig},
    pairing::{Event, Outcome, Pairer, PairingConfig},
    sender::{Sender, SenderConfig, SenderStats},
};

/// How long the worker waits for an event before ticking the pairer.
const TICK: Duration = Duration::from_secs(1);
/// How long the sender gets to stop on unload before an error is logged (its
/// request timeout is 4 s). It is joined regardless: no thread outlives unload.
const SENDER_SHUTDOWN: Duration = Duration::from_secs(5);
/// Certificates seen but no root for this long: warn about `--rpc-port`.
pub const MISSING_ROOTS_WARN_AFTER: Duration = Duration::from_secs(60);
/// How often the worker logs a stats summary (only if something changed).
pub const STATS_INTERVAL: Duration = Duration::from_secs(60);

struct Loaded {
    events: SyncSender<Event>,
    worker: JoinHandle<Sender>,
}

#[derive(Default)]
pub struct AfterglowPlugin {
    loaded: Option<Loaded>,
    /// Shared with the worker for its periodic stats summary.
    dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for AfterglowPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AfterglowPlugin")
            .field("loaded", &self.loaded.is_some())
            .field("dropped", &self.dropped_events())
            .finish()
    }
}

impl AfterglowPlugin {
    /// Events dropped because the worker channel was full or closed.
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn send(&self, ev: Event) {
        let Some(loaded) = &self.loaded else {
            return;
        };
        match loaded.events.try_send(ev) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn read_err(msg: String) -> GeyserPluginError {
    GeyserPluginError::ConfigFileReadError { msg }
}

impl GeyserPlugin for AfterglowPlugin {
    /// The plugin is a `cdylib` with its own copy of the `log` statics, so
    /// without this every log line would be discarded. Agave calls this
    /// before `on_load`. A reload into a library that was not unmapped sees
    /// the logger already set; that `SetLoggerError` is ignored so the reload
    /// does not fail.
    fn setup_logger(&self, logger: &'static dyn log::Log, level: log::LevelFilter) -> Result<()> {
        log::set_max_level(level);
        let _ = log::set_logger(logger);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "afterglow"
    }

    fn on_load(&mut self, config_file: &str, _is_reload: bool) -> Result<()> {
        // A second load without an unload must not leak the first worker.
        self.on_unload();

        let cfg = config::load(Path::new(config_file))?;
        let genesis = decode_b58_32(&cfg.genesis_hash).ok_or_else(|| {
            read_err(format!(
                "genesis_hash is not base58 32 bytes: {}",
                cfg.genesis_hash
            ))
        })?;
        let identity = decode_b58_32(&cfg.identity).ok_or_else(|| {
            read_err(format!("identity is not base58 32 bytes: {}", cfg.identity))
        })?;
        let seed = keyfile::load(&cfg.key_file)
            .map_err(|e| read_err(format!("key_file {}: {e}", cfg.key_file.display())))?;
        let api_token = ApiToken::from_seed(&seed);
        let signer = AttestationSigner::from_seed(seed);

        let sender = Sender::spawn(sender_config(&cfg, identity, api_token))?;
        let capacity = cfg
            .event_channel_capacity
            .unwrap_or(DEFAULT_EVENT_CHANNEL_CAPACITY)
            .max(1);
        let (tx, rx) = mpsc::sync_channel(capacity);
        let pairer = Pairer::new(pairing_config(&cfg));
        let dropped = self.dropped.clone();

        let worker = match thread::Builder::new()
            .name("afterglow-worker".into())
            .spawn(move || {
                let r = catch_unwind(AssertUnwindSafe(|| {
                    run_worker(&rx, pairer, &signer, &genesis, &sender, &dropped)
                }));
                if let Err(p) = r {
                    log::error!("afterglow: worker thread panicked: {}", panic_msg(&*p));
                }
                sender
            }) {
            Ok(h) => h,
            Err(e) => return Err(GeyserPluginError::Custom(Box::new(e))),
        };

        self.loaded = Some(Loaded { events: tx, worker });
        if cleartext_remote(&cfg.aggregator_url) {
            log::warn!(
                "afterglow: aggregator_url {} is plain http to a non-loopback host: the API token is sent in cleartext; use https",
                redact_userinfo(&cfg.aggregator_url)
            );
        }
        log::info!(
            "afterglow: loaded (aggregator {}, identity {})",
            redact_userinfo(&cfg.aggregator_url),
            cfg.identity
        );
        Ok(())
    }

    fn on_unload(&mut self) {
        let Some(Loaded { events, worker }) = self.loaded.take() else {
            return;
        };
        // Closing the channel stops the worker within one tick.
        drop(events);
        match worker.join() {
            Ok(sender) => {
                let stats = sender.stats();
                sender.shutdown(SENDER_SHUTDOWN);
                log::info!(
                    "afterglow: unloaded (sent {}, dropped overflow {}, rejected {}, retries {}, dropped events {})",
                    stats.sent,
                    stats.dropped_overflow,
                    stats.dropped_rejected,
                    stats.retries,
                    self.dropped_events()
                );
            }
            // Unreachable: the worker body is wrapped in catch_unwind.
            Err(_) => log::error!("afterglow: worker thread could not be joined"),
        }
    }

    fn update_bank_status(
        &self,
        slot: u64,
        _parent: Option<u64>,
        status: &SlotStatus,
        bank_id: u64,
    ) -> Result<()> {
        if *status == SlotStatus::Rooted {
            self.send(Event::Rooted { slot, bank_id });
        }
        Ok(())
    }

    fn notify_block_footer(
        &self,
        block_footer: ReplicaBlockFooterInfoVersions,
        bank_id: u64,
    ) -> Result<()> {
        if self.loaded.is_none() {
            return Ok(());
        }
        let ReplicaBlockFooterInfoVersions::V0_0_2(info) = block_footer;
        let VersionedBlockFooter::V1(f) = info.block_footer;
        self.send(Event::Footer {
            slot: info.slot,
            bank_id,
            bank_hash: f.bank_hash.to_bytes(),
            cert: f.block_final_cert.map(|c| (c.slot, c.block_id.to_bytes())),
        });
        Ok(())
    }

    fn account_data_notifications_enabled(&self) -> bool {
        false
    }

    fn account_data_snapshot_notifications_enabled(&self) -> bool {
        false
    }

    fn transaction_notifications_enabled(&self) -> bool {
        false
    }

    fn entry_notifications_enabled(&self) -> bool {
        false
    }

    fn block_footer_notifications_enabled(&self) -> bool {
        true
    }
}

impl Drop for AfterglowPlugin {
    fn drop(&mut self) {
        self.on_unload();
    }
}

fn pairing_config(cfg: &PluginConfig) -> PairingConfig {
    let mut p = PairingConfig::default();
    if let Some(ms) = cfg.pair_timeout_ms {
        p.pair_timeout = Duration::from_millis(ms);
    }
    if let Some(n) = cfg.max_tracked_slots {
        p.max_tracked_slots = n;
    }
    p
}

fn sender_config(cfg: &PluginConfig, identity: [u8; 32], api_token: ApiToken) -> SenderConfig {
    let mut s = SenderConfig::new(cfg.aggregator_url.clone(), identity, api_token);
    if let Some(n) = cfg.max_batch {
        s.max_batch = n;
    }
    if let Some(ms) = cfg.flush_interval_ms {
        s.flush_interval = Duration::from_millis(ms);
    }
    if let Some(n) = cfg.max_queued_attestations {
        s.max_queued = n;
    }
    s
}

fn panic_msg(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".into())
}

fn run_worker(
    rx: &Receiver<Event>,
    mut pairer: Pairer,
    signer: &AttestationSigner,
    genesis: &[u8; 32],
    sender: &Sender,
    dropped_events: &AtomicU64,
) {
    let mut roots = RootWatch::default();
    let mut sender_dead_logged = false;
    let mut skipped = 0u64;
    let mut reporter = StatsReporter::new(Instant::now());
    loop {
        let outcomes = match rx.recv_timeout(TICK) {
            Ok(ev) => {
                let now = Instant::now();
                roots.observe(&ev, now);
                pairer.on_event(ev, now)
            }
            Err(RecvTimeoutError::Timeout) => pairer.on_tick(Instant::now()),
            Err(RecvTimeoutError::Disconnected) => return,
        };
        for o in outcomes {
            match o {
                Outcome::Ready(a) => {
                    let sig = signer.sign(&a, genesis);
                    sender.submit(AttestationWire::new(&a, &sig));
                }
                Outcome::Skipped {
                    slot,
                    block_id,
                    reason,
                } => {
                    skipped += 1;
                    // Once the --rpc-port warning has fired it explains the
                    // skips; logging each one at warn would only be noise.
                    log::log!(
                        skipped_log_level(roots.warned),
                        "afterglow: skipped slot {slot} block {}: {reason:?}",
                        hex32(&block_id)
                    );
                }
            }
        }
        if roots.should_warn(Instant::now()) {
            log::warn!(
                "afterglow: saw finalization certificates but no rooted slots for {}s; \
                 the validator delivers root notifications to geyser plugins only when \
                 started with --rpc-port, so attestations cannot be produced",
                MISSING_ROOTS_WARN_AFTER.as_secs()
            );
        }
        let summary = StatsSummary {
            sender: sender.stats(),
            dropped_events: dropped_events.load(Ordering::Relaxed),
            skipped,
        };
        if let Some(line) = reporter.poll(Instant::now(), summary) {
            log::info!("{line}");
        }
        if !sender_dead_logged && !sender.is_alive() {
            sender_dead_logged = true;
            log::error!("afterglow: sender thread has exited; attestations are not delivered");
        }
    }
}

/// Skips log at warn until the `--rpc-port` warning has fired, then at debug.
pub fn skipped_log_level(root_warning_fired: bool) -> log::Level {
    if root_warning_fired {
        log::Level::Debug
    } else {
        log::Level::Warn
    }
}

/// Counters reported in the periodic summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSummary {
    pub sender: SenderStats,
    pub dropped_events: u64,
    pub skipped: u64,
}

impl std::fmt::Display for StatsSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "afterglow: stats: sent {}, dropped overflow {}, dropped rejected {}, retries {}, \
             dropped events {}, skipped {}",
            self.sender.sent,
            self.sender.dropped_overflow,
            self.sender.dropped_rejected,
            self.sender.retries,
            self.dropped_events,
            self.skipped
        )
    }
}

/// Emits a summary line every `STATS_INTERVAL`, only if a counter changed
/// since the last summary (all-zero counts as unchanged from start).
pub struct StatsReporter {
    next_at: Instant,
    last: StatsSummary,
}

impl StatsReporter {
    pub fn new(now: Instant) -> Self {
        Self {
            next_at: now + STATS_INTERVAL,
            last: StatsSummary::default(),
        }
    }

    pub fn poll(&mut self, now: Instant, current: StatsSummary) -> Option<String> {
        if now < self.next_at {
            return None;
        }
        self.next_at = now + STATS_INTERVAL;
        if current == self.last {
            return None;
        }
        self.last = current;
        Some(current.to_string())
    }
}

/// Strips `user:pass@` from a URL's authority so credentials are not logged.
pub fn redact_userinfo(url: &str) -> String {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    match url[start..end].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &url[start + at + 1..]),
        None => url.to_string(),
    }
}

/// Pure decision: would the API token cross the network unencrypted? True for
/// an `http://` URL whose host is not loopback (127.0.0.0/8, ::1, localhost).
pub fn cleartext_remote(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = u.host_str().filter(|_| u.scheme() == "http") else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => !bare.eq_ignore_ascii_case("localhost"),
    }
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Pure decision: warn about missing root notifications?
pub fn missing_roots(cert_footers: u64, rooted: u64, since_first_cert: Duration) -> bool {
    cert_footers > 0 && rooted == 0 && since_first_cert >= MISSING_ROOTS_WARN_AFTER
}

/// Tracks footer certificates vs root notifications; fires a warning once.
#[derive(Default)]
struct RootWatch {
    cert_footers: u64,
    rooted: u64,
    first_cert_at: Option<Instant>,
    warned: bool,
}

impl RootWatch {
    fn observe(&mut self, ev: &Event, now: Instant) {
        match ev {
            Event::Footer { cert: Some(_), .. } => {
                self.cert_footers += 1;
                self.first_cert_at.get_or_insert(now);
            }
            Event::Footer { cert: None, .. } => {}
            Event::Rooted { .. } => self.rooted += 1,
        }
    }

    fn should_warn(&mut self, now: Instant) -> bool {
        if self.warned {
            return false;
        }
        let since = self
            .first_cert_at
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if missing_roots(self.cert_footers, self.rooted, since) {
            self.warned = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: Duration = MISSING_ROOTS_WARN_AFTER;

    #[test]
    fn redact_userinfo_strips_credentials() {
        assert_eq!(
            redact_userinfo("https://user:pa@ss@agg.example:8443/p?q=a@b"),
            "https://agg.example:8443/p?q=a@b"
        );
        assert_eq!(redact_userinfo("http://u@h/"), "http://h/");
        assert_eq!(redact_userinfo("http://h:1/a@b"), "http://h:1/a@b");
        assert_eq!(redact_userinfo("http://127.0.0.1:1"), "http://127.0.0.1:1");
    }

    #[test]
    fn cleartext_remote_only_for_http_to_non_loopback() {
        for url in [
            "http://agg.example.com",
            "http://10.0.0.5:8080/",
            "http://[2001:db8::1]:80",
            "http://user:pw@agg.example.com",
        ] {
            assert!(cleartext_remote(url), "{url}");
        }
        for url in [
            "https://agg.example.com",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://LOCALHOST",
            "http://[::1]:8080",
            "not a url",
        ] {
            assert!(!cleartext_remote(url), "{url}");
        }
    }

    #[test]
    fn skipped_level_drops_to_debug_after_root_warning() {
        assert_eq!(skipped_log_level(false), log::Level::Warn);
        assert_eq!(skipped_log_level(true), log::Level::Debug);
    }

    #[test]
    fn stats_reporter_only_on_interval_and_change() {
        let t0 = Instant::now();
        let mut r = StatsReporter::new(t0);
        let mut s = StatsSummary::default();
        assert_eq!(r.poll(t0 + STATS_INTERVAL, s), None, "nothing happened");
        s.sender.sent = 3;
        assert_eq!(r.poll(t0 + STATS_INTERVAL, s), None, "interval not elapsed");
        let line = r.poll(t0 + STATS_INTERVAL * 2, s).unwrap();
        assert!(line.contains("sent 3"), "{line}");
        assert_eq!(r.poll(t0 + STATS_INTERVAL * 3, s), None, "unchanged");
        s.skipped = 1;
        s.dropped_events = 2;
        let line = r.poll(t0 + STATS_INTERVAL * 4, s).unwrap();
        assert!(line.contains("skipped 1"), "{line}");
        assert!(line.contains("dropped events 2"), "{line}");
    }

    #[test]
    fn missing_roots_decision() {
        assert!(!missing_roots(0, 0, W * 2), "no certs seen");
        assert!(!missing_roots(5, 1, W * 2), "roots arrive");
        assert!(
            !missing_roots(5, 0, W - Duration::from_millis(1)),
            "too early"
        );
        assert!(missing_roots(1, 0, W));
    }

    fn cert_footer() -> Event {
        Event::Footer {
            slot: 1,
            bank_id: 1,
            bank_hash: [0; 32],
            cert: Some((0, [0; 32])),
        }
    }

    #[test]
    fn root_watch_warns_once() {
        let t0 = Instant::now();
        let mut w = RootWatch::default();
        assert!(!w.should_warn(t0 + W * 2), "nothing observed");
        w.observe(&cert_footer(), t0);
        assert!(!w.should_warn(t0 + W / 2));
        assert!(w.should_warn(t0 + W));
        assert!(!w.should_warn(t0 + W * 3), "only once");
    }

    #[test]
    fn root_watch_silent_when_roots_seen() {
        let t0 = Instant::now();
        let mut w = RootWatch::default();
        w.observe(&cert_footer(), t0);
        w.observe(
            &Event::Rooted {
                slot: 1,
                bank_id: 1,
            },
            t0,
        );
        assert!(!w.should_warn(t0 + W * 2));
    }

    #[test]
    fn footer_without_cert_does_not_start_clock() {
        let t0 = Instant::now();
        let mut w = RootWatch::default();
        w.observe(
            &Event::Footer {
                slot: 1,
                bank_id: 1,
                bank_hash: [0; 32],
                cert: None,
            },
            t0,
        );
        assert!(!w.should_warn(t0 + W * 2));
    }
}
