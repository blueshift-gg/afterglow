//! Agave geyser plugin: footers and roots go onto a bounded channel; a worker
//! thread pairs them ([`Pairer`]) and hands each finalized footer to the
//! [`FrameSender`], which writes it to the sidecar's Unix socket.
//!
//! Validator callbacks never block: they `try_send` and count drops.

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use agave_geyser_plugin_interface::{
    block_footer::VersionedBlockFooter,
    geyser_plugin_interface::{
        GeyserPlugin, GeyserPluginError, ReplicaBlockFooterInfoVersions, Result, SlotStatus,
    },
};

use crate::{
    config,
    pairing::{Event, Outcome, Pairer, PairingConfig},
    sender::{FrameSender, SenderStats},
};

/// How long the worker waits for an event before ticking the pairer.
const TICK: Duration = Duration::from_secs(1);
/// Footers seen but no root for this long: warn about `--rpc-port`.
pub const MISSING_ROOTS_WARN_AFTER: Duration = Duration::from_secs(60);
/// How often the worker logs a stats summary (only if something changed).
pub const STATS_INTERVAL: Duration = Duration::from_secs(60);

struct Loaded {
    events: SyncSender<Event>,
    worker: JoinHandle<FrameSender>,
}

#[derive(Default)]
pub struct AfterglowPlugin {
    loaded: Option<Loaded>,
    /// Events dropped because the worker channel was full; shared with the
    /// worker for its stats summary.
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

impl GeyserPlugin for AfterglowPlugin {
    /// The plugin is a `cdylib` with its own copy of the `log` statics, so
    /// without this every log line would be discarded. A reload into a
    /// library that was not unmapped sees the logger already set; that error
    /// is ignored.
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
        let sender = FrameSender::spawn(cfg.socket.clone(), cfg.max_queue)
            .map_err(|e| GeyserPluginError::Custom(Box::new(e)))?;
        let (tx, rx) = mpsc::sync_channel(cfg.max_queue);
        let pairer = Pairer::new(PairingConfig::default());
        let dropped = self.dropped.clone();

        let worker = thread::Builder::new()
            .name("afterglowWorker".into())
            .spawn(move || {
                let r = catch_unwind(AssertUnwindSafe(|| {
                    run_worker(&rx, pairer, &sender, &dropped)
                }));
                if let Err(p) = r {
                    log::error!("afterglow: worker thread panicked: {}", panic_msg(&*p));
                }
                sender
            })
            .map_err(|e| GeyserPluginError::Custom(Box::new(e)))?;

        self.loaded = Some(Loaded { events: tx, worker });
        log::info!(
            "afterglow: loaded v{} (agave-geyser-plugin-interface {}, Agave {}.x; socket {}, max_queue {})",
            env!("CARGO_PKG_VERSION"),
            crate::GEYSER_INTERFACE_VERSION,
            crate::AGAVE_RELEASE,
            cfg.socket.display(),
            cfg.max_queue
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
                let s = sender.stats();
                sender.shutdown();
                log::info!(
                    "afterglow: unloaded (sent {}, dropped frames {}, failed writes {}, dropped events {})",
                    s.sent,
                    s.dropped,
                    s.failed_writes,
                    self.dropped_events()
                );
            }
            // Unreachable: the worker body is wrapped in catch_unwind.
            Err(_) => log::error!("afterglow: worker thread could not be joined"),
        }
    }

    /// `parent` for `Rooted` is the bank's parent slot, which on the
    /// finalized chain is the previously rooted block (see `pairing`).
    fn update_bank_status(
        &self,
        slot: u64,
        parent: Option<u64>,
        status: &SlotStatus,
        bank_id: u64,
    ) -> Result<()> {
        if *status == SlotStatus::Rooted {
            self.send(Event::Rooted {
                slot,
                parent,
                bank_id,
            });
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
            cert: f
                .block_final_cert
                .as_ref()
                .map(|c| (c.slot, c.block_id.to_bytes())),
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

fn panic_msg(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".into())
}

fn run_worker(
    rx: &Receiver<Event>,
    mut pairer: Pairer,
    sender: &FrameSender,
    dropped_events: &AtomicU64,
) {
    let mut roots = RootWatch::default();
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
                Outcome::Ready(f) => {
                    sender.send(&f);
                }
                Outcome::Skipped { slot, reason } => {
                    skipped += 1;
                    log::log!(
                        if roots.warned {
                            log::Level::Debug
                        } else {
                            log::Level::Warn
                        },
                        "afterglow: skipped rooted slot {slot}: {reason:?}"
                    );
                }
            }
        }
        if roots.should_warn(Instant::now()) {
            log::warn!(
                "afterglow: saw block footers but no rooted slots for {}s; the validator \
                 delivers root notifications to geyser plugins only when started with \
                 --rpc-port, so no finalized footers can be forwarded",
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
            "afterglow: stats: sent {}, dropped frames {}, failed writes {}, connects {}, \
             dropped events {}, skipped {}",
            self.sender.sent,
            self.sender.dropped,
            self.sender.failed_writes,
            self.sender.connects,
            self.dropped_events,
            self.skipped
        )
    }
}

/// Emits a summary line every `STATS_INTERVAL`, only if a counter changed.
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

/// Tracks footers vs root notifications; fires the `--rpc-port` warning once.
#[derive(Default)]
struct RootWatch {
    footers: u64,
    rooted: u64,
    first_footer_at: Option<Instant>,
    warned: bool,
}

impl RootWatch {
    fn observe(&mut self, ev: &Event, now: Instant) {
        match ev {
            Event::Footer { .. } => {
                self.footers += 1;
                self.first_footer_at.get_or_insert(now);
            }
            Event::Rooted { .. } => self.rooted += 1,
        }
    }

    fn should_warn(&mut self, now: Instant) -> bool {
        if self.warned || self.footers == 0 || self.rooted > 0 {
            return false;
        }
        let since = self
            .first_footer_at
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if since >= MISSING_ROOTS_WARN_AFTER {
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

    fn footer() -> Event {
        Event::Footer {
            slot: 1,
            bank_id: 1,
            bank_hash: [0; 32],
            cert: None,
        }
    }

    #[test]
    fn root_watch_warns_once_without_roots() {
        let t0 = Instant::now();
        let mut w = RootWatch::default();
        assert!(!w.should_warn(t0 + W * 2), "nothing observed");
        w.observe(&footer(), t0);
        assert!(!w.should_warn(t0 + W / 2));
        assert!(w.should_warn(t0 + W));
        assert!(!w.should_warn(t0 + W * 3), "only once");
    }

    #[test]
    fn root_watch_silent_when_roots_seen() {
        let t0 = Instant::now();
        let mut w = RootWatch::default();
        w.observe(&footer(), t0);
        w.observe(
            &Event::Rooted {
                slot: 1,
                parent: Some(0),
                bank_id: 1,
            },
            t0,
        );
        assert!(!w.should_warn(t0 + W * 2));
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
    }

    #[test]
    fn callbacks_without_load_are_noops() {
        let p = AfterglowPlugin::default();
        p.update_bank_status(5, Some(4), &SlotStatus::Rooted, 5)
            .unwrap();
        assert_eq!(p.dropped_events(), 0);
    }

    /// End to end through the real callbacks: load from a config file, feed
    /// footer + root, read the frame from a Unix socket.
    #[test]
    fn forwards_rooted_footer_to_socket() {
        use afterglow_core::checkpoint::{decode_frame, FinalizedFooter, FRAME_LEN};
        use agave_geyser_plugin_interface::{
            block_footer::{BlockFinalizationCert, BlockFooterV1, VotesAggregate},
            geyser_plugin_interface::ReplicaBlockFooterInfo,
        };
        use std::io::Read;
        use std::os::unix::net::UnixListener;

        let pid = std::process::id();
        let sock = std::path::PathBuf::from(format!("/tmp/agp-{pid}-e2e.sock"));
        let cfg = std::env::temp_dir().join(format!("afterglow-plugin-{pid}.json"));
        let _ = std::fs::remove_file(&sock);
        std::fs::write(
            &cfg,
            format!(
                r#"{{"libpath":"x","socket":"{}","max_queue":8}}"#,
                sock.display()
            ),
        )
        .unwrap();
        let l = UnixListener::bind(&sock).unwrap();

        let mut p = AfterglowPlugin::default();
        p.on_load(cfg.to_str().unwrap(), false).unwrap();

        let block_id = solana_hash_bytes([0xB1; 32]);
        let footer = VersionedBlockFooter::V1(BlockFooterV1 {
            bank_hash: solana_hash_bytes([0x42; 32]),
            block_producer_time_nanos: 0,
            block_user_agent: b"",
            block_final_cert: Some(BlockFinalizationCert {
                slot: 99,
                block_id,
                final_aggregate: VotesAggregate {
                    signature: solana_bls_signatures::SignatureCompressed([0; 96]),
                    bitmap: &[],
                },
                notar_aggregate: None,
            }),
            skip_reward_cert: None,
            notar_reward_cert: None,
        });
        let info = ReplicaBlockFooterInfo {
            slot: 100,
            block_footer: &footer,
        };
        p.notify_block_footer(ReplicaBlockFooterInfoVersions::V0_0_2(&info), 7)
            .unwrap();
        p.update_bank_status(100, Some(98), &SlotStatus::Processed, 7)
            .unwrap();
        p.update_bank_status(100, Some(98), &SlotStatus::Rooted, 7)
            .unwrap();

        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; FRAME_LEN];
        c.read_exact(&mut b).unwrap();
        assert_eq!(
            decode_frame(&b).unwrap(),
            FinalizedFooter {
                slot: 100,
                parent_slot: 98,
                bank_hash: [0x42; 32],
                cert: Some((99, [0xB1; 32])),
            }
        );
        p.on_unload();
        assert_eq!(p.dropped_events(), 0);
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_file(&cfg);
    }

    fn solana_hash_bytes(b: [u8; 32]) -> solana_hash::Hash {
        solana_hash::Hash::new_from_array(b)
    }
}
