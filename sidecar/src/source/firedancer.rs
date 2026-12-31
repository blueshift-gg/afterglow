//! The `firedancer` adapter: rooted links from `afterglow-fd-tap`, which reads
//! the replay tile's `replay_out` link from Firedancer's shared memory,
//! read-only (spec 6.1).
//!
//! Firedancer's replay tile publishes `root_advanced` only from root advance,
//! and `try_advance_root` roots a block only if it is finalized and every bank
//! back to the previous root was replayed by this node and frozen
//! (`src/discof/replay/fd_replay_tile.c`). It publishes one `slot_completed`
//! per replayed block, with its block id, parent block id and bank hash.
//!
//! So on each `root_advanced` to R, the links from R back to the previous
//! root, followed by block id through `parent_block_id`, are blocks this node
//! replayed and rooted. Only blocks whose `slot_completed` the tap delivered
//! are used: a walk that reaches a block seen before the tap attached stops
//! there, and those links are below the session's baseline anyway. Two
//! blocks of one slot (equivocation) are told apart by block id.
//!
//! Anything unexpected ends the session (the tap is restarted and `run.rs`
//! sets a new baseline): a `gap` (the tap was overrun), the tap exiting, an
//! unparseable record, an unknown format version, a root that does not
//! descend from the previous one, or a `root_advanced` bank hash that differs
//! from the `slot_completed` bank hash of the same block.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use afterglow_core::{Attestation, Cadence};
use anyhow::{anyhow, bail, ensure, Context, Result};
use tokio::process::Child;
use tokio::sync::mpsc;

use super::tap::{read_record, Hash, Record, FORMAT_VERSION};
use super::{Checkpoint, CheckpointSource, Waiting};
use crate::run::Metrics;

/// Blocks and links older than this many slots below the newest root are
/// forgotten. A checkpoint this old has expired anyway (416 slots).
const KEEP_SLOTS: u64 = 2048;
/// Blocks more than this many slots below the newest `slot_completed` are
/// forgotten even without a root (a finality stall). A walk that reaches a
/// forgotten block stops there, which only leaves windows unsigned.
const BLOCK_WINDOW: u64 = 4096;
/// A failed tap is restarted after this delay, doubling per failure up to
/// `BACKOFF_MAX`; a tap that says hello and delivers a root resets it.
pub const BACKOFF_MIN: Duration = Duration::from_secs(3);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
struct Block {
    slot: u64,
    parent_slot: u64,
    parent_block_id: Hash,
    bank_hash: Hash,
}

/// A rooted parent/child pair: the parent block's slot and bank hash, and the
/// child's slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    parent_slot: u64,
    parent_hash: Hash,
    child: u64,
}

/// Why a stream was abandoned, for logs and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    Gap,
    TapExited,
    BadRecord,
    BankHashMismatch,
}

/// How a tap stream ended, or why the adapter abandoned it.
#[derive(Debug)]
pub struct Failure(pub Reset, pub anyhow::Error);

/// A string from the tap made safe to log: control characters (newlines,
/// escape sequences, C1 controls, NUL) removed and at most 128 characters,
/// so the tap cannot forge log lines or drive a terminal.
fn sanitize(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(128).collect()
}

/// What one tap stream has told us so far.
#[derive(Default)]
struct Chain {
    hello: bool,
    /// The tap's Firedancer version, sanitized.
    fd_version: String,
    genesis: Option<Hash>,
    blocks: HashMap<Hash, Block>,
    /// The newest root: (slot, block id).
    root: Option<(u64, Hash)>,
    links: VecDeque<Link>,
    /// The newest `slot_completed` slot.
    newest: u64,
    /// Log each replayed and rooted event (`--dry-run`).
    verbose: bool,
}

impl Chain {
    fn apply(&mut self, r: Record) -> Result<(), Failure> {
        let bad = |e: anyhow::Error| Failure(Reset::BadRecord, e);
        match r {
            Record::Hello {
                format_version,
                genesis_hash,
                fd_version,
            } => {
                if self.hello {
                    return Err(bad(anyhow!("second hello")));
                }
                if format_version != FORMAT_VERSION {
                    return Err(bad(anyhow!(
                        "tap format version {format_version}, this sidecar reads {FORMAT_VERSION}"
                    )));
                }
                self.fd_version = sanitize(&fd_version);
                tracing::info!(fd_version = %self.fd_version, genesis_hash = ?genesis_hash.map(|g| bs58::encode(g).into_string()), "tap attached");
                self.hello = true;
                self.genesis = genesis_hash;
            }
            _ if !self.hello => return Err(bad(anyhow!("record before hello"))),
            Record::Gap {
                expected_seq,
                found_seq,
            } => {
                return Err(Failure(
                    Reset::Gap,
                    anyhow!("tap overrun: expected seq {expected_seq}, found {found_seq}"),
                ))
            }
            Record::SlotCompleted {
                slot,
                parent_slot,
                block_id,
                parent_block_id,
                bank_hash,
            } => {
                if parent_slot >= slot {
                    return Err(bad(anyhow!("slot {slot} has parent slot {parent_slot}")));
                }
                if self.verbose {
                    tracing::info!(
                        slot,
                        parent_slot,
                        block_id = %bs58::encode(block_id).into_string(),
                        parent_block_id = %bs58::encode(parent_block_id).into_string(),
                        bank_hash = %bs58::encode(bank_hash).into_string(),
                        "tap event: slot_completed"
                    );
                }
                // A block id names one block; a second report of it must agree.
                let b = Block {
                    slot,
                    parent_slot,
                    parent_block_id,
                    bank_hash,
                };
                if let Some(old) = self.blocks.insert(block_id, b) {
                    if (old.slot, old.parent_block_id, old.bank_hash)
                        != (slot, parent_block_id, bank_hash)
                    {
                        return Err(bad(anyhow!(
                            "block of slot {slot} reported twice, differently"
                        )));
                    }
                }
                self.newest = self.newest.max(slot);
                if self.blocks.len() as u64 > BLOCK_WINDOW + 1 {
                    // Some slack, so this runs once per 256 slots, not per block.
                    let floor = self.newest.saturating_sub(BLOCK_WINDOW - 256);
                    self.blocks.retain(|_, b| b.slot >= floor);
                    // At most two blocks per slot (Firedancer replays at most
                    // two versions of a slot).
                    if self.blocks.len() as u64 > 2 * (BLOCK_WINDOW + 1) {
                        return Err(bad(anyhow!(
                            "{} blocks within {BLOCK_WINDOW} slots",
                            self.blocks.len()
                        )));
                    }
                }
            }
            Record::RootAdvanced {
                slot,
                block_id,
                bank_hash,
            } => self.advance(slot, block_id, bank_hash)?,
        }
        Ok(())
    }

    fn advance(&mut self, slot: u64, block_id: Hash, bank_hash: Hash) -> Result<(), Failure> {
        let bad = |e: anyhow::Error| Failure(Reset::BadRecord, e);
        if let Some((prev, prev_id)) = self.root {
            if (slot, block_id) == (prev, prev_id) {
                return Ok(());
            }
            if slot <= prev {
                return Err(bad(anyhow!("root moved back from {prev} to {slot}")));
            }
        }
        if let Some(b) = self.blocks.get(&block_id) {
            if b.slot != slot {
                return Err(bad(anyhow!("root {slot} names a block of slot {}", b.slot)));
            }
            if b.bank_hash != bank_hash {
                return Err(Failure(
                    Reset::BankHashMismatch,
                    anyhow!("root {slot}: root_advanced bank hash differs from slot_completed"),
                ));
            }
        }
        // Walk from the new root to the previous one by block id.
        let mut ids = vec![block_id];
        let mut cur = block_id;
        while let Some(b) = self.blocks.get(&cur) {
            if let Some((prev, prev_id)) = self.root {
                if cur == prev_id {
                    break;
                }
                if b.slot <= prev {
                    return Err(bad(anyhow!(
                        "root {slot} does not descend from the previous root {prev}"
                    )));
                }
            }
            // Each step must go to the slot the block names as its parent,
            // so slots strictly decrease and the walk ends; the cap is a
            // second guard.
            if let Some(p) = self.blocks.get(&b.parent_block_id) {
                if p.slot != b.parent_slot || p.slot >= b.slot {
                    return Err(bad(anyhow!(
                        "slot {} names parent slot {}, but its parent block is of slot {}",
                        b.slot,
                        b.parent_slot,
                        p.slot
                    )));
                }
            }
            if ids.len() > self.blocks.len() {
                return Err(bad(anyhow!("walk from root {slot} does not end")));
            }
            cur = b.parent_block_id;
            ids.push(cur);
        }
        let mut new = Vec::new();
        for pair in ids.windows(2) {
            let (Some(child), Some(parent)) =
                (self.blocks.get(&pair[0]), self.blocks.get(&pair[1]))
            else {
                break; // reached a block seen before the tap attached
            };
            if child.parent_slot != parent.slot {
                return Err(bad(anyhow!(
                    "slot {} names parent slot {}, but its parent block is of slot {}",
                    child.slot,
                    child.parent_slot,
                    parent.slot
                )));
            }
            new.push(Link {
                parent_slot: parent.slot,
                parent_hash: parent.bank_hash,
                child: child.slot,
            });
        }
        new.reverse();
        if let (Some(last), Some(first)) = (self.links.back(), new.first()) {
            if first.child <= last.child {
                return Err(bad(anyhow!("links out of order at slot {}", first.child)));
            }
        }
        self.links.extend(new);
        self.root = Some((slot, block_id));
        if self.verbose {
            tracing::info!(
                slot,
                block_id = %bs58::encode(block_id).into_string(),
                bank_hash = %bs58::encode(bank_hash).into_string(),
                "tap event: root_advanced"
            );
        }
        let floor = slot.saturating_sub(KEEP_SLOTS);
        self.blocks.retain(|_, b| b.slot >= floor);
        while self.links.front().is_some_and(|l| l.child < floor) {
            self.links.pop_front();
        }
        Ok(())
    }

    fn checkpoints(
        &self,
        cursor: Option<u64>,
        baseline: u64,
        cadence: &Cadence,
    ) -> Vec<Checkpoint> {
        self.links
            .iter()
            .filter(|l| cursor.is_none_or(|c| l.child > c) && l.parent_slot > baseline)
            .filter(|l| cadence.is_checkpoint(l.parent_slot))
            .map(|l| Checkpoint {
                attestation: Attestation {
                    slot: l.parent_slot,
                    bank_hash: l.parent_hash,
                },
                child: l.child,
            })
            .collect()
    }
}

/// Checks that `afterglow-fd-tap` can be trusted before the sidecar runs it.
/// The sidecar signs whatever the tap reports, so anyone who can replace the
/// binary can make it sign. After resolving symlinks, the file must be a
/// regular file owned by root and not writable by group or others, and so
/// must every directory from it up to `/` (a directory that others can write
/// lets them swap the file). A root-owned sticky directory such as `/tmp` is
/// allowed: there nobody can rename or replace an entry they do not own.
/// Only root: `afterglow-firedancer` runs as the validator's user, so a tap
/// that user owns is one the validator's user (or whoever takes it over)
/// could replace. Returns the resolved path, which is what gets run.
pub fn trusted_tap(path: &Path) -> Result<PathBuf> {
    trusted_tap_as(path, 0)
}

/// [`trusted_tap`], also trusting files owned by `uid` (the tests' seam:
/// they cannot chown to root).
fn trusted_tap_as(path: &Path, uid: u32) -> Result<PathBuf> {
    trusted_file(
        path,
        "afterglow-fd-tap",
        "run the tap",
        uid,
        &format!(
            "install it root-owned and read-only: `scripts/install.sh firedancer`, or \
         `install -o root -g root -m 0755 afterglow-fd-tap {}`",
            super::FD_TAP_PATH
        ),
    )
}

/// Checks the validator's Firedancer config before the tap is pointed at
/// it: it names the workspace and `genesis.bin` the tap reads, so whoever
/// can write it could point the tap at a forged workspace and get its
/// records signed. The same rules as for the tap, except that the file may
/// also be owned by this process's user (the validator's). Returns the
/// resolved path, which is what the tap gets.
pub fn trusted_fd_config(path: &Path) -> Result<PathBuf> {
    trusted_fd_config_as(path, unsafe { libc::geteuid() })
}

fn trusted_fd_config_as(path: &Path, uid: u32) -> Result<PathBuf> {
    trusted_file(
        path,
        "fd_config_path",
        "use the Firedancer config",
        uid,
        "make it and every directory above it owned by root (or the validator's user) and \
         writable by the owner only, e.g. `chmod go-w`",
    )
}

/// The metadata of `p`, or an error that names it.
fn metadata(p: &Path) -> Result<std::fs::Metadata> {
    std::fs::metadata(p).with_context(|| format!("reading {}", p.display()))
}

/// `path` resolved, if it and every directory up to `/` are owned by root or
/// `uid` and writable by their owner only (a root-owned sticky directory
/// excepted).
fn trusted_file(path: &Path, key: &str, act: &str, uid: u32, fix: &str) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let real = path
        .canonicalize()
        .with_context(|| format!("{key} {}", path.display()))?;
    let refuse = |what: &Path, why: String| {
        anyhow!(
            "refusing to {act} {} ({key}): {} {why}; {fix}",
            real.display(),
            what.display()
        )
    };
    let meta = metadata(&real)?;
    if !meta.is_file() {
        return Err(refuse(&real, "is not a regular file".into()));
    }
    let owners = if uid == 0 {
        "root".to_string()
    } else {
        format!("root or {uid}")
    };
    let mut at = Some(real.as_path());
    while let Some(p) = at {
        let m = if p == real {
            meta.clone()
        } else {
            metadata(p)?
        };
        if m.uid() != 0 && m.uid() != uid {
            return Err(refuse(
                p,
                format!("is owned by uid {}, not {owners}", m.uid()),
            ));
        }
        let sticky_root_dir = m.is_dir() && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if m.mode() & 0o022 != 0 && !sticky_root_dir {
            return Err(refuse(
                p,
                format!(
                    "is writable by group or others (mode {:o})",
                    m.mode() & 0o7777
                ),
            ));
        }
        at = p.parent();
    }
    Ok(real)
}

/// One running tap: its records, then how it ended.
pub type Stream = mpsc::Receiver<Result<Record, Failure>>;
/// Starts a tap: its stream, and its process if it is one (to kill and reap).
pub type Spawn = Box<dyn FnMut() -> Result<(Stream, Option<Child>)> + Send>;

pub struct Firedancer {
    spawn: Spawn,
    stream: Option<Stream>,
    child: Option<Child>,
    chain: Chain,
    verbose: bool,
    metrics: Arc<Metrics>,
    /// Restart delays: (first, cap), the next one, and when the next tap
    /// may start.
    backoff: (Duration, Duration),
    delay: Duration,
    next_spawn: Option<tokio::time::Instant>,
}

impl Firedancer {
    pub fn new(spawn: Spawn, metrics: Arc<Metrics>) -> Self {
        metrics.source_down.store(1, Relaxed);
        Firedancer {
            spawn,
            stream: None,
            child: None,
            chain: Chain::default(),
            verbose: false,
            metrics,
            backoff: (BACKOFF_MIN, BACKOFF_MAX),
            delay: BACKOFF_MIN,
            next_spawn: None,
        }
    }

    /// Log every `slot_completed` and `root_advanced` record (`--dry-run`).
    pub fn with_verbose(mut self, verbose: bool) -> Self {
        self.verbose = verbose;
        self.chain.verbose = verbose;
        self
    }

    /// Restart delays other than the default 3 s doubling to 60 s.
    #[cfg(test)]
    pub fn with_backoff(mut self, first: Duration, cap: Duration) -> Self {
        self.backoff = (first, cap);
        self.delay = first;
        self
    }

    /// Spawns `afterglow-fd-tap --config <fd_config> tap` each time a stream
    /// is needed.
    pub fn process(tap: PathBuf, fd_config: PathBuf, metrics: Arc<Metrics>) -> Self {
        let spawn = move || -> Result<(Stream, Option<Child>)> {
            let mut child = tokio::process::Command::new(&tap)
                .arg("--config")
                .arg(&fd_config)
                .arg("tap")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true) // a backstop: fail() kills and reaps it
                .spawn()
                .with_context(|| format!("starting {}", tap.display()))?;
            let stdout = child.stdout.take().context("tap stdout")?;
            let (tx, rx) = mpsc::channel(65_536);
            tokio::spawn(async move {
                let mut out = tokio::io::BufReader::new(stdout);
                loop {
                    let next = match read_record(&mut out).await {
                        Ok(Some(r)) => Ok(r),
                        Ok(None) => {
                            Err(Failure(Reset::TapExited, anyhow!("tap closed its output")))
                        }
                        Err(e) => Err(Failure(Reset::BadRecord, e)),
                    };
                    let end = next.is_err();
                    if tx.send(next).await.is_err() || end {
                        break;
                    }
                }
            });
            Ok((rx, Some(child)))
        };
        Firedancer::new(Box::new(spawn), metrics)
    }

    /// Ends the session: the tap is killed and reaped before anything else,
    /// so two taps never run at once.
    async fn fail(&mut self, f: Failure) -> anyhow::Error {
        self.stream = None;
        let mut e = f.1;
        if let Some(mut child) = self.child.take() {
            // A tap that exited on its own has its status ready.
            let waited = if f.0 == Reset::TapExited {
                tokio::time::timeout(std::time::Duration::from_secs(1), child.wait())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            } else {
                None
            };
            match waited {
                Some(status) => e = e.context(format!("tap exited ({status})")),
                None => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
            }
        }
        self.chain = Chain {
            verbose: self.verbose,
            ..Chain::default()
        };
        self.back_off();
        self.metrics.fd_session_resets.fetch_add(1, Relaxed);
        if f.0 == Reset::BankHashMismatch {
            self.metrics.fd_bank_hash_mismatches.fetch_add(1, Relaxed);
        }
        tracing::warn!(reason = ?f.0, "firedancer tap session ended: {e:#}");
        e.context(format!("tap session ended ({:?})", f.0))
    }

    /// No tap before the current delay has passed; the next delay doubles,
    /// up to the cap. The wait is logged here, once: the polls it turns away
    /// are [`Waiting`] errors, which the loop does not log.
    fn back_off(&mut self) {
        self.next_spawn = Some(tokio::time::Instant::now() + self.delay);
        tracing::warn!(
            delay_s = self.delay.as_secs_f32(),
            "restarting the tap after a delay"
        );
        self.delay = (self.delay * 2).min(self.backoff.1);
        self.metrics.source_down.store(1, Relaxed);
    }

    /// `check`: starts a tap and waits up to `timeout` for its hello, then
    /// stops it (killed and reaped). The tap's Firedancer version and the
    /// genesis hash it read.
    pub async fn hello(&mut self, timeout: Duration) -> Result<(String, Option<Hash>)> {
        let deadline = tokio::time::Instant::now() + timeout;
        let r = loop {
            if let Err(e) = self.drain().await {
                break Err(e);
            }
            if self.chain.hello {
                break Ok((self.chain.fd_version.clone(), self.chain.genesis));
            }
            if tokio::time::Instant::now() >= deadline {
                break Err(anyhow!("no hello from the tap within {timeout:?}"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        self.stream = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        r
    }

    /// Apply every record the tap has delivered so far.
    async fn drain(&mut self) -> Result<()> {
        if self.stream.is_none() {
            if let Some(at) = self.next_spawn {
                let now = tokio::time::Instant::now();
                if now < at {
                    return Err(Waiting(format!(
                        "restarting the tap in {:.1} s (backoff after a failure)",
                        (at - now).as_secs_f32()
                    ))
                    .into());
                }
            }
            self.next_spawn = None;
            // A tap that cannot be started waits like one that failed.
            let (stream, child) = match (self.spawn)() {
                Ok(started) => started,
                Err(e) => {
                    self.back_off();
                    return Err(e.context("starting the tap"));
                }
            };
            self.metrics.fd_tap_starts.fetch_add(1, Relaxed);
            self.stream = Some(stream);
            self.child = child;
        }
        loop {
            let next = self.stream.as_mut().unwrap().try_recv();
            let r = match next {
                Ok(Ok(r)) => r,
                Err(mpsc::error::TryRecvError::Empty) => break,
                Ok(Err(f)) => return Err(self.fail(f).await),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    let f = Failure(Reset::TapExited, anyhow!("tap stream closed"));
                    return Err(self.fail(f).await);
                }
            };
            if let Err(f) = self.chain.apply(r) {
                return Err(self.fail(f).await);
            }
        }
        if self.chain.hello {
            self.metrics.source_down.store(0, Relaxed);
            if self.chain.root.is_some() {
                self.delay = self.backoff.0; // healthy: hello and a root
            }
        }
        Ok(())
    }
}

impl CheckpointSource for Firedancer {
    async fn finalized(
        &mut self,
        cursor: Option<u64>,
        baseline: u64,
        cadence: &Cadence,
    ) -> Result<(u64, Vec<Checkpoint>)> {
        self.drain().await?;
        ensure!(self.chain.hello, "waiting for the tap's hello");
        let Some((newest, _)) = self.chain.root else {
            bail!("no root advanced since the tap attached");
        };
        Ok((newest, self.chain.checkpoints(cursor, baseline, cadence)))
    }

    /// Every link came from a `root_advanced` walk: rooted by construction.
    async fn rooted(&mut self, _slots: &[u64]) -> Result<bool> {
        Ok(true)
    }

    async fn genesis_hash(&mut self) -> Result<[u8; 32]> {
        self.drain().await?;
        self.chain
            .genesis
            .context("the tap did not report a genesis hash (genesis.bin unreadable)")
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    pub const GENESIS: Hash = [0x6E; 32];

    pub fn hello() -> Record {
        Record::Hello {
            format_version: FORMAT_VERSION,
            genesis_hash: Some(GENESIS),
            fd_version: "test".into(),
        }
    }

    /// Block id and bank hash of a block, from its slot and fork tag.
    pub fn id(slot: u64, fork: u8) -> Hash {
        let mut h = [fork; 32];
        h[..8].copy_from_slice(&slot.to_le_bytes());
        h
    }
    pub fn bank(slot: u64, fork: u8) -> Hash {
        let mut h = id(slot, fork);
        h[31] ^= 0xFF;
        h
    }

    pub fn completed(slot: u64, parent: u64) -> Record {
        completed_on(slot, 0, parent, 0)
    }
    pub fn completed_on(slot: u64, fork: u8, parent: u64, parent_fork: u8) -> Record {
        Record::SlotCompleted {
            slot,
            parent_slot: parent,
            block_id: id(slot, fork),
            parent_block_id: id(parent, parent_fork),
            bank_hash: bank(slot, fork),
        }
    }
    pub fn root(slot: u64) -> Record {
        root_on(slot, 0)
    }
    pub fn root_on(slot: u64, fork: u8) -> Record {
        Record::RootAdvanced {
            slot,
            block_id: id(slot, fork),
            bank_hash: bank(slot, fork),
        }
    }
    /// `slot_completed` for every slot in `from..=to`, each the child of the
    /// one before.
    pub fn run_of(from: u64, to: u64) -> Vec<Record> {
        (from..=to).map(|s| completed(s, s - 1)).collect()
    }

    /// What a fake tap is fed from.
    pub type Feed = mpsc::Sender<Result<Record, Failure>>;

    /// Hands out taps whose records the test sends; `tx` is the newest.
    #[derive(Clone, Default)]
    pub struct Taps {
        pub txs: Arc<Mutex<Vec<Feed>>>,
    }

    impl Taps {
        pub fn source(&self, metrics: Arc<Metrics>) -> Firedancer {
            let txs = self.txs.clone();
            Firedancer::new(
                Box::new(move || {
                    let (tx, rx) = mpsc::channel(1 << 16);
                    txs.lock().unwrap().push(tx);
                    Ok((rx, None))
                }),
                metrics,
            )
            .with_backoff(Duration::ZERO, Duration::ZERO)
        }
        pub fn count(&self) -> usize {
            self.txs.lock().unwrap().len()
        }
        /// Send to the newest tap.
        pub fn send(&self, records: impl IntoIterator<Item = Record>) {
            let tx = self.txs.lock().unwrap().last().unwrap().clone();
            for r in records {
                tx.try_send(Ok(r)).unwrap();
            }
        }
        /// The newest tap sends something that does not parse.
        pub fn bad(&self, e: &str) {
            let tx = self.txs.lock().unwrap().last().unwrap().clone();
            tx.try_send(Err(Failure(Reset::BadRecord, anyhow!("{e}"))))
                .unwrap();
        }
        /// The newest tap fails or exits.
        pub fn end(&self, e: &str) {
            let tx = self.txs.lock().unwrap().last().unwrap().clone();
            tx.try_send(Err(Failure(Reset::TapExited, anyhow!("{e}"))))
                .unwrap();
        }
    }

    fn pairs(c: &[Checkpoint]) -> Vec<(u64, u64)> {
        c.iter().map(|c| (c.attestation.slot, c.child)).collect()
    }

    async fn started() -> (Taps, Firedancer, Arc<Metrics>) {
        let taps = Taps::default();
        let m = Arc::new(Metrics::default());
        let mut fd = taps.source(m.clone());
        // The first call starts the tap; nothing has arrived yet.
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), 1);
        (taps, fd, m)
    }

    #[tokio::test]
    async fn fd_root_advance_emits_rooted_links_in_order() {
        let (taps, mut fd, m) = started().await;
        taps.send([hello(), completed(10, 9)]);
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(e.to_string().contains("no root"), "{e:#}");
        assert_eq!(m.source_down.load(Relaxed), 0, "hello received");
        taps.send(run_of(11, 70));
        taps.send([root(70)]);
        let (newest, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 70);
        // The walk stopped at 10, the first block the tap saw.
        assert_eq!(pairs(&c), [(64, 65)]);
        assert_eq!(c[0].attestation.bank_hash, bank(64, 0));
        taps.send(run_of(71, 200));
        taps.send([root(130), root(200)]);
        let (newest, c) = fd.finalized(Some(70), 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 200);
        assert_eq!(pairs(&c), [(128, 129), (192, 193)]);
        // Cursor and baseline filter as for Agave.
        let (_, c) = fd.finalized(Some(129), 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(pairs(&c), [(192, 193)]);
        let (_, c) = fd.finalized(None, 128, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(pairs(&c), [(192, 193)]);
        assert_eq!(fd.genesis_hash().await.unwrap(), GENESIS);
        assert!(fd.rooted(&[192, 193]).await.unwrap());
    }

    /// The same chain and cadence as Agave's `finalized_follows_the_cadence`:
    /// the same checkpoints.
    #[tokio::test]
    async fn fd_follows_the_cadence() {
        use crate::testutil::{CADENCE_128, CHECKPOINTS_128};
        let (taps, mut fd, _) = started().await;
        taps.send([hello(), completed(5000, 4999), root(5000)]);
        taps.send(run_of(5001, 5179));
        taps.send([completed(5191, 5179)]);
        taps.send(run_of(5192, 5400));
        taps.send([root(5400)]);
        let (newest, c) = fd.finalized(None, 4999, &CADENCE_128).await.unwrap();
        assert_eq!(newest, 5400);
        let slots: Vec<_> = c.iter().map(|c| c.attestation.slot).collect();
        // 5000 opens the session's chain, so the walk starts after it.
        assert_eq!(slots, CHECKPOINTS_128);
    }

    #[tokio::test]
    async fn fd_root_jump_walks_parent_block_ids() {
        let (taps, mut fd, _) = started().await;
        // 62 → 64 → 70 → 128 → 131: skipped slots around the checkpoints
        // 64 (followed by 70) and 128 (followed by 131). Root jumps from 62
        // to 131.
        taps.send([hello(), completed(62, 61), root(62)]);
        taps.send([
            completed(64, 62),
            completed(70, 64),
            completed(128, 70),
            completed(131, 128),
        ]);
        taps.send([root(131)]);
        let (newest, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 131);
        assert_eq!(pairs(&c), [(64, 70), (128, 131)]);
        assert_eq!(c[1].attestation.bank_hash, bank(128, 0));
    }

    #[tokio::test]
    async fn fd_equivocating_slot_follows_rooted_block_id() {
        let (taps, mut fd, _) = started().await;
        taps.send([hello(), completed(120, 119), root(120)]);
        // Two blocks for 128 (forks 0 and 1); 129 builds on fork 1.
        taps.send(run_of(121, 127));
        taps.send([
            completed_on(128, 0, 127, 0),
            completed_on(128, 1, 127, 0),
            completed_on(129, 0, 128, 1),
            root(129),
        ]);
        let (_, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(pairs(&c), [(128, 129)]);
        assert_eq!(c[0].attestation.bank_hash, bank(128, 1));
        assert_ne!(bank(128, 0), bank(128, 1));
    }

    #[tokio::test]
    async fn fd_gap_ends_session() {
        let (taps, mut fd, m) = started().await;
        taps.send([hello()]);
        taps.send(run_of(1, 70));
        taps.send([root(70)]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_ok());
        taps.send([Record::Gap {
            expected_seq: 5,
            found_seq: 70_000,
        }]);
        let e = fd
            .finalized(Some(70), 0, &Cadence::DEFAULT)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("Gap"), "{e:#}");
        assert_eq!(m.fd_session_resets.load(Relaxed), 1);
        assert_eq!(m.source_down.load(Relaxed), 1);
        // The next call starts a new tap, which knows nothing yet.
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), 2);
        taps.send([hello(), completed(140, 139), root(140)]);
        let (newest, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!((newest, c.len()), (140, 0));
    }

    #[tokio::test]
    async fn fd_tap_exit_ends_session() {
        let (taps, mut fd, m) = started().await;
        taps.send([hello()]);
        taps.send(run_of(1, 70));
        taps.send([root(70)]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_ok());
        taps.end("tap exited (exit status: 1)");
        let e = fd
            .finalized(Some(70), 0, &Cadence::DEFAULT)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("TapExited"), "{e:#}");
        // A tap whose stream just closes, too.
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        taps.txs.lock().unwrap().clear();
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(format!("{e:#}").contains("closed"), "{e:#}");
        assert_eq!(m.fd_session_resets.load(Relaxed), 2);
        assert_eq!(m.fd_tap_starts.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn fd_unknown_format_version_ends_session() {
        let (taps, mut fd, m) = started().await;
        taps.send([Record::Hello {
            format_version: 2,
            genesis_hash: Some(GENESIS),
            fd_version: "future".into(),
        }]);
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(format!("{e:#}").contains("format version 2"), "{e:#}");
        assert_eq!(m.fd_session_resets.load(Relaxed), 1);
        // Records before hello, and a second hello, are errors too.
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        taps.send([root(5)]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        taps.send([hello(), hello()]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(m.fd_session_resets.load(Relaxed), 3);
    }

    #[tokio::test]
    async fn fd_root_bank_hash_mismatch_ends_session() {
        let (taps, mut fd, m) = started().await;
        taps.send([hello()]);
        taps.send(run_of(1, 70));
        taps.send([Record::RootAdvanced {
            slot: 70,
            block_id: id(70, 0),
            bank_hash: [9; 32],
        }]);
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(format!("{e:#}").contains("BankHashMismatch"), "{e:#}");
        assert_eq!(m.fd_bank_hash_mismatches.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn fd_inconsistent_roots_end_session() {
        // A root that moves back, a root on a block that does not descend
        // from the previous root, and a block id reported twice differently.
        for records in [
            vec![completed(70, 69), root(70), completed(60, 59), root(60)],
            vec![
                completed(70, 69),
                root(70),
                completed_on(71, 1, 65, 0),
                completed_on(65, 0, 64, 0),
                root_on(71, 1),
            ],
            vec![completed(70, 69), completed(70, 68)],
        ] {
            let (taps, mut fd, m) = started().await;
            taps.send([hello()]);
            taps.send(records);
            assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
            assert_eq!(m.fd_session_resets.load(Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn fd_old_blocks_and_links_are_forgotten() {
        let (taps, mut fd, _) = started().await;
        taps.send([hello()]);
        taps.send(run_of(1, 5000));
        taps.send([root(5000)]);
        let (_, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert!(
            c.iter().all(|c| c.child >= 5000 - KEEP_SLOTS),
            "{:?}",
            pairs(&c)
        );
        assert!(fd.chain.blocks.len() <= KEEP_SLOTS as usize + 1);
    }

    /// Runs `records` through a fresh chain on another thread; a chain that
    /// hangs fails the test instead of the test hanging.
    fn apply_all(records: Vec<Record>) -> (Chain, Result<(), Failure>) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chain = Chain::default();
            let mut r = chain.apply(hello());
            for rec in records {
                if r.is_err() {
                    break;
                }
                r = chain.apply(rec);
            }
            let _ = tx.send((chain, r));
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("the chain hung")
    }

    /// A failing tap is restarted after 3 s, then 6, 12, 24, 48 and at most
    /// 60 s; health stays red meanwhile; a tap that says hello and roots
    /// resets the delay.
    #[tokio::test(start_paused = true)]
    async fn fd_tap_respawn_backs_off() {
        use std::time::Duration;
        let taps = Taps::default();
        let m = Arc::new(Metrics::default());
        let mut fd = taps
            .source(m.clone())
            .with_backoff(BACKOFF_MIN, BACKOFF_MAX);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), 1);
        let mut n = 1;
        for delay in [3u64, 6, 12, 24, 48, 60, 60] {
            taps.end("tap exited (exit status: 1)");
            assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err()); // the session ends
            tokio::time::advance(Duration::from_millis(delay * 1000 - 100)).await;
            let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
            assert!(e.to_string().contains("restarting the tap in"), "{e:#}");
            assert_eq!(taps.count(), n, "respawned before {delay} s");
            assert_eq!(m.source_down.load(Relaxed), 1, "health stays red");
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err()); // spawned, no hello yet
            n += 1;
            assert_eq!(taps.count(), n, "not respawned after {delay} s");
        }
        // A healthy tap: hello and a root. Its failure waits 3 s again.
        taps.send([hello(), completed(10, 9), root(10)]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_ok());
        assert_eq!(m.source_down.load(Relaxed), 0);
        taps.end("tap exited");
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        tokio::time::advance(Duration::from_millis(2900)).await;
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), n);
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), n + 1);
        // A hello alone is not healthy yet: the delay keeps growing.
        taps.send([hello()]);
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        taps.end("tap exited");
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        tokio::time::advance(Duration::from_millis(5900)).await;
        assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
        assert_eq!(taps.count(), n + 1, "hello alone reset the backoff");
    }

    fn tap_file(mode: u32) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tap = dir.path().join("afterglow-fd-tap");
        std::fs::write(&tap, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&tap, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, tap)
    }

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    #[test]
    fn fd_tap_accepts_owned_readonly() {
        let (dir, tap) = tap_file(0o755);
        let ok = trusted_tap_as(&tap, me()).unwrap();
        assert_eq!(ok, tap.canonicalize().unwrap());
        // Through a symlink: the real file is checked and returned.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&tap, &link).unwrap();
        assert_eq!(
            trusted_tap_as(&link, me()).unwrap(),
            tap.canonicalize().unwrap()
        );
        // Root-owned system binaries are fine for any sidecar user.
        assert!(trusted_tap_as(Path::new("/bin/sh"), me()).is_ok());
    }

    #[test]
    fn fd_tap_rejects_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o757, 0o775, 0o777] {
            let (_dir, tap) = tap_file(mode);
            let e = trusted_tap_as(&tap, me()).unwrap_err();
            assert!(
                format!("{e:#}").contains("writable by group or others"),
                "{mode:o}: {e:#}"
            );
        }
        // A writable directory on the way: anyone could swap the file.
        let (dir, tap) = tap_file(0o755);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = trusted_tap_as(&tap, me()).unwrap_err();
        assert!(
            format!("{e:#}").contains(&dir.path().canonicalize().unwrap().display().to_string()),
            "{e:#}"
        );
        assert!(
            format!("{e:#}").contains("writable by group or others"),
            "{e:#}"
        );
        // Missing file.
        assert!(trusted_tap_as(&dir.path().join("nope"), me()).is_err());
        // A directory is not a tap.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(trusted_tap_as(dir.path(), me()).is_err());
    }

    /// Without root the test cannot chown a file to another user, so it asks
    /// the check to trust another uid instead: then the file (and the temp
    /// directories, owned by the test's user) are foreign-owned.
    #[test]
    fn fd_tap_rejects_foreign_owner() {
        let (_dir, tap) = tap_file(0o755);
        let other = me().wrapping_add(4242);
        let e = trusted_tap_as(&tap, other).unwrap_err();
        assert!(format!("{e:#}").contains("owned by uid"), "{e:#}");
        assert!(format!("{e:#}").contains("not root or"), "{e:#}");
    }

    /// The Firedancer service runs as the validator's user, so a tap that
    /// user owns is one the validator's user could replace: only root may
    /// own it.
    #[test]
    fn fd_tap_rejects_service_user_owned() {
        if me() == 0 {
            return; // as root, the file is root-owned
        }
        let (_dir, tap) = tap_file(0o755);
        let e = format!("{:#}", trusted_tap(&tap).unwrap_err());
        assert!(
            e.contains(&format!("is owned by uid {}, not root", me())),
            "{e}"
        );
        assert!(!e.contains("not root or"), "{e}");
        // Root-owned system binaries are what it takes.
        assert!(trusted_tap(Path::new("/bin/sh")).is_ok());
    }

    fn fd_config_file(mode: u32) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        std::fs::write(&cfg, "name = \"fd1\"\n").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, cfg)
    }

    /// The validator's config chooses the workspace and genesis the tap
    /// reads: one that others can write could point the tap at a forged
    /// workspace and get its records signed.
    #[test]
    fn fd_config_rejects_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, cfg) = fd_config_file(0o644);
        assert_eq!(
            trusted_fd_config_as(&cfg, me()).unwrap(),
            cfg.canonicalize().unwrap()
        );
        for mode in [0o646, 0o664, 0o666] {
            let (_dir, cfg) = fd_config_file(mode);
            let e = format!("{:#}", trusted_fd_config_as(&cfg, me()).unwrap_err());
            assert!(e.contains("writable by group or others"), "{mode:o}: {e}");
            assert!(e.contains("fd_config_path"), "{mode:o}: {e}");
        }
        // A writable directory on the way: anyone could swap the file.
        let (dir, cfg) = fd_config_file(0o644);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = format!("{:#}", trusted_fd_config_as(&cfg, me()).unwrap_err());
        assert!(
            e.contains(&dir.path().canonicalize().unwrap().display().to_string()),
            "{e}"
        );
        assert!(e.contains("writable by group or others"), "{e}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(trusted_fd_config_as(&dir.path().join("nope"), me()).is_err());
    }

    /// Same seam as `fd_tap_rejects_foreign_owner`: trusting another uid
    /// makes the test's own files foreign-owned.
    #[test]
    fn fd_config_rejects_foreign_owner() {
        let (_dir, cfg) = fd_config_file(0o644);
        let other = me().wrapping_add(4242);
        let e = format!("{:#}", trusted_fd_config_as(&cfg, other).unwrap_err());
        assert!(e.contains("owned by uid"), "{e}");
        assert!(e.contains(&format!("not root or {other}")), "{e}");
    }

    /// A directory on the way that cannot be read is named in the error.
    #[test]
    fn trust_check_metadata_errors_name_the_path() {
        let missing = Path::new("/afterglow-no-such-dir/sub");
        let e = format!("{:#}", metadata(missing).unwrap_err());
        assert!(e.contains("/afterglow-no-such-dir/sub"), "{e}");
    }

    /// A tap that cannot even be started waits 3 s, then 6, ... 60, like
    /// any other tap failure, and a failed start is not counted as a start.
    #[tokio::test(start_paused = true)]
    async fn tap_spawn_failure_backs_off() {
        use std::sync::atomic::AtomicUsize;
        let tries = Arc::new(AtomicUsize::new(0));
        let t = tries.clone();
        let m = Arc::new(Metrics::default());
        let mut fd = Firedancer::new(
            Box::new(move || {
                t.fetch_add(1, Relaxed);
                Err(anyhow!("No such file or directory (os error 2)"))
            }),
            m.clone(),
        );
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(format!("{e:#}").contains("No such file"), "{e:#}");
        assert_eq!(tries.load(Relaxed), 1);
        let mut n = 1;
        for delay in [3u64, 6, 12, 24, 48, 60, 60] {
            tokio::time::advance(Duration::from_millis(delay * 1000 - 100)).await;
            let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
            assert!(e.to_string().contains("restarting the tap in"), "{e:#}");
            assert_eq!(tries.load(Relaxed), n, "retried before {delay} s");
            assert_eq!(m.source_down.load(Relaxed), 1, "health stays red");
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(fd.finalized(None, 0, &Cadence::DEFAULT).await.is_err());
            n += 1;
            assert_eq!(tries.load(Relaxed), n, "not retried after {delay} s");
        }
        assert_eq!(m.fd_tap_starts.load(Relaxed), 0, "no tap ever started");
    }

    #[test]
    fn fd_tap_strings_are_sanitized_before_logging() {
        assert_eq!(sanitize("26.12.2 (afdbf90)"), "26.12.2 (afdbf90)");
        assert_eq!(
            sanitize("v1\x1b[2J\r\nFAKE LOG LINE\u{7}\u{9b}31m\0end"),
            "v1[2JFAKE LOG LINE31mend"
        );
        assert_eq!(sanitize(&"x".repeat(500)).len(), 128);
        let (chain, r) = apply_all(vec![]);
        assert!(r.is_ok());
        assert_eq!(chain.fd_version, "test");
        let mut chain = Chain::default();
        chain
            .apply(Record::Hello {
                format_version: FORMAT_VERSION,
                genesis_hash: None,
                fd_version: "ok\nINFO forged".into(),
            })
            .unwrap();
        assert_eq!(chain.fd_version, "okINFO forged");
    }

    #[test]
    fn fd_cyclic_parent_chain_ends_session() {
        // 10 names 9 as parent, and 9 names 10's block as its parent.
        let cycle = |root_first: bool| {
            let mut v = Vec::new();
            if root_first {
                v.extend([completed(3, 2), root(3)]);
            }
            v.extend([
                completed(10, 9),
                Record::SlotCompleted {
                    slot: 9,
                    parent_slot: 8,
                    block_id: id(9, 0),
                    parent_block_id: id(10, 0),
                    bank_hash: bank(9, 0),
                },
                root(10),
            ]);
            v
        };
        for root_first in [false, true] {
            let (_, r) = apply_all(cycle(root_first));
            let f = r.expect_err("a cycle must end the session");
            assert_eq!(f.0, Reset::BadRecord, "{:#}", f.1);
        }
        // A parent block of another slot than the child names.
        let (_, r) = apply_all(vec![
            completed(8, 7),
            Record::SlotCompleted {
                slot: 10,
                parent_slot: 9,
                block_id: id(10, 0),
                parent_block_id: id(8, 0),
                bank_hash: bank(10, 0),
            },
            root(10),
        ]);
        assert_eq!(r.expect_err("parent slot mismatch").0, Reset::BadRecord);
    }

    #[tokio::test]
    async fn fd_block_map_stays_bounded_without_roots() {
        let (taps, mut fd, _) = started().await;
        taps.send([hello()]);
        // A long finality stall: blocks keep coming, roots do not.
        for chunk in (1..=20_000u64).collect::<Vec<_>>().chunks(5000) {
            taps.send(run_of(chunk[0], *chunk.last().unwrap()));
            let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
            assert!(e.to_string().contains("no root"), "{e:#}");
        }
        assert!(
            fd.chain.blocks.len() as u64 <= BLOCK_WINDOW + 1,
            "{} blocks kept",
            fd.chain.blocks.len()
        );
        // Roots resume: the walk stops at the oldest block kept.
        taps.send([root(20_000)]);
        let (newest, c) = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 20_000);
        assert!(!c.is_empty());
        assert!(c
            .iter()
            .all(|c| c.attestation.slot >= 20_000 - BLOCK_WINDOW));
    }

    #[tokio::test]
    async fn fd_unparseable_tap_output_is_bad_record() {
        let (taps, mut fd, m) = started().await;
        taps.send([hello()]);
        taps.bad("unknown record type 9");
        let e = fd.finalized(None, 0, &Cadence::DEFAULT).await.unwrap_err();
        assert!(format!("{e:#}").contains("BadRecord"), "{e:#}");
        assert_eq!(m.fd_session_resets.load(Relaxed), 1);
    }

    fn script(dir: &std::path::Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let tap = dir.join("tap.sh");
        std::fs::write(&tap, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&tap, std::fs::Permissions::from_mode(0o755)).unwrap();
        tap
    }

    fn alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    async fn until_err(fd: &mut Firedancer) -> anyhow::Error {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Err(e) = fd.finalized(None, 0, &Cadence::DEFAULT).await {
                if !e.to_string().contains("hello") && !e.to_string().contains("no root") {
                    return e;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no error from the tap"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// A tap that sends garbage and then hangs is killed and reaped as soon
    /// as the session ends, before the next one starts: never two taps.
    #[tokio::test]
    async fn fd_failed_tap_is_reaped_before_respawn() {
        let dir = tempfile::tempdir().unwrap();
        let records = dir.path().join("records");
        let mut bytes = hello().encode();
        bytes.extend([1, 0, 0, 0, 9]); // unknown record type
        std::fs::write(&records, bytes).unwrap();
        let pids = dir.path().join("pids");
        let tap = script(
            dir.path(),
            &format!(
                "echo $$ >> {}\ncat {}\nexec sleep 60",
                pids.display(),
                records.display()
            ),
        );
        let m = Arc::new(Metrics::default());
        let mut fd = Firedancer::process(tap, "/etc/fd.toml".into(), m.clone())
            .with_backoff(std::time::Duration::ZERO, std::time::Duration::ZERO);
        let e = until_err(&mut fd).await;
        assert!(format!("{e:#}").contains("BadRecord"), "{e:#}");
        let first = std::fs::read_to_string(&pids).unwrap();
        let first = first.trim();
        assert!(
            !alive(first),
            "the failed tap {first} still runs (or is a zombie)"
        );
        // The next poll starts a new tap; it too is gone after it fails.
        let e = until_err(&mut fd).await;
        assert!(format!("{e:#}").contains("BadRecord"), "{e:#}");
        let all = std::fs::read_to_string(&pids).unwrap();
        let all: Vec<&str> = all.lines().collect();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all.iter().all(|p| !alive(p)), "{all:?}");
    }

    /// A real process: a script that prints records and exits.
    #[tokio::test]
    async fn fd_tap_process_records_then_exit() {
        let dir = tempfile::tempdir().unwrap();
        let records = dir.path().join("records");
        let mut bytes = hello().encode();
        for r in run_of(1, 70).into_iter().chain([root(70)]) {
            bytes.extend(r.encode());
        }
        std::fs::write(&records, bytes).unwrap();
        let tap = dir.path().join("tap.sh");
        // Expects exactly `--config <path> tap`, as the sidecar passes it.
        std::fs::write(
            &tap,
            format!(
                "#!/bin/sh\n[ \"$1 $3\" = \"--config tap\" ] || exit 9\ncat {}\nsleep 0.3\nexit 3\n",
                records.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tap, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = Arc::new(Metrics::default());
        let mut fd = Firedancer::process(tap, "/etc/fd.toml".into(), m.clone());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let (newest, c) = loop {
            if let Ok(r) = fd.finalized(None, 0, &Cadence::DEFAULT).await {
                break r;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no root from the tap"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        assert_eq!((newest, pairs(&c)), (70, vec![(64, 65)]));
        let e = loop {
            match fd.finalized(Some(70), 0, &Cadence::DEFAULT).await {
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                Err(e) => break e,
            }
            assert!(tokio::time::Instant::now() < deadline, "tap exit not seen");
        };
        assert!(format!("{e:#}").contains("exit status: 3"), "{e:#}");
    }
}
