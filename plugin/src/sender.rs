//! Frame writer: a bounded queue drained by one thread that connects (and
//! reconnects) to the sidecar's Unix socket and writes 89-byte frames.
//!
//! [`FrameSender::send`] never blocks: it `try_send`s and counts a drop when
//! the queue is full. While the sidecar is absent, frames queue up to the
//! capacity and newer ones are dropped; they are delivered oldest-first once
//! it comes back. A frame whose write fails is kept and written again on the
//! next connection (the sidecar discards the partial frame of a connection
//! that ended), so a sidecar restart loses nothing.

use std::{
    io,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use afterglow_core::checkpoint::{encode_frame, FinalizedFooter, FRAME_LEN};

pub type Frame = [u8; FRAME_LEN];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SenderStats {
    /// Frames written to the socket.
    pub sent: u64,
    /// Frames dropped because the queue was full (or the writer gone).
    pub dropped: u64,
    /// Writes that failed; the frame is written again after reconnecting.
    pub failed_writes: u64,
    /// Successful connections to the sidecar.
    pub connects: u64,
}

pub struct FrameSender {
    tx: Option<SyncSender<Frame>>,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    writer: Option<JoinHandle<()>>,
}

/// How long the writer waits for a frame before re-checking `stop`.
const TICK: Duration = Duration::from_millis(200);
/// A write stalled this long (sidecar hung) drops the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const BACKOFF_MIN: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(2);

impl FrameSender {
    pub fn spawn(socket: PathBuf, capacity: usize) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        let counters = Arc::new(Counters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (counters, stop) = (counters.clone(), stop.clone());
            thread::Builder::new()
                .name("afterglowWriter".into())
                .spawn(move || run_writer(&socket, &rx, &counters, &stop))?
        };
        Ok(Self {
            tx: Some(tx),
            counters,
            stop,
            writer: Some(writer),
        })
    }

    /// Enqueue a footer for the sidecar. Never blocks; returns `false` (and
    /// counts a drop) if the queue is full.
    pub fn send(&self, f: &FinalizedFooter) -> bool {
        let ok = self
            .tx
            .as_ref()
            .is_some_and(|tx| match tx.try_send(encode_frame(f)) {
                Ok(()) => true,
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
            });
        if !ok {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub fn stats(&self) -> SenderStats {
        let c = &self.counters;
        SenderStats {
            sent: c.sent.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            failed_writes: c.failed_writes.load(Ordering::Relaxed),
            connects: c.connects.load(Ordering::Relaxed),
        }
    }

    /// Stop the writer and join it. Queued frames are discarded.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        drop(self.tx.take());
        if let Some(h) = self.writer.take() {
            if h.join().is_err() {
                log::error!("afterglow: writer thread panicked");
            }
        }
    }
}

impl Drop for FrameSender {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[derive(Default)]
struct Counters {
    sent: AtomicU64,
    dropped: AtomicU64,
    failed_writes: AtomicU64,
    connects: AtomicU64,
}

fn run_writer(socket: &Path, rx: &Receiver<Frame>, c: &Counters, stop: &AtomicBool) {
    let mut conn: Option<UnixStream> = None;
    let mut backoff = BACKOFF_MIN;
    let mut warned = false;
    // The frame whose write failed, to write first on the next connection.
    let mut unsent: Option<Frame> = None;
    while !stop.load(Ordering::Relaxed) {
        let Some(stream) = conn.as_mut() else {
            match connect(socket) {
                Ok(s) => {
                    if !warned {
                        log::info!("afterglow: connected to sidecar at {}", socket.display());
                    }
                    c.connects.fetch_add(1, Ordering::Relaxed);
                    conn = Some(s);
                }
                Err(e) => {
                    // Warn once per outage; retries are silent.
                    if !warned {
                        log::warn!(
                            "afterglow: sidecar socket {} unavailable ({e}); retrying",
                            socket.display()
                        );
                        warned = true;
                    }
                    sleep_unless_stopped(backoff, stop);
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
            continue;
        };
        let frame = match unsent.take().map_or_else(|| rx.recv_timeout(TICK), Ok) {
            Ok(frame) => frame,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        match stream.write_frame(&frame) {
            // Only a write that went through ends the outage: a sidecar
            // that accepts and then hangs up must not be retried in a loop.
            Ok(()) => {
                c.sent.fetch_add(1, Ordering::Relaxed);
                backoff = BACKOFF_MIN;
                warned = false;
            }
            Err(e) => {
                if !warned {
                    log::warn!("afterglow: write to sidecar failed ({e}); reconnecting");
                    warned = true;
                }
                c.failed_writes.fetch_add(1, Ordering::Relaxed);
                unsent = Some(frame);
                conn = None;
                sleep_unless_stopped(backoff, stop);
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

fn connect(socket: &Path) -> io::Result<UnixStream> {
    let s = UnixStream::connect(socket)?;
    s.set_write_timeout(Some(WRITE_TIMEOUT))?;
    no_sigpipe(&s)?;
    Ok(s)
}

/// A write to a socket the sidecar closed must not raise SIGPIPE in the
/// validator process. Linux: writes go through `send(MSG_NOSIGNAL)` instead
/// (see `write_frame`); macOS/BSD: `SO_NOSIGPIPE` on the socket.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
fn no_sigpipe(s: &UnixStream) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let one: libc::c_int = 1;
    // SAFETY: valid fd owned by `s`; option value is a live c_int.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
fn no_sigpipe(_: &UnixStream) -> io::Result<()> {
    Ok(())
}

/// Write the whole frame without raising SIGPIPE.
trait WriteFrame {
    fn write_frame(&mut self, buf: &[u8]) -> io::Result<()>;
}

impl WriteFrame for UnixStream {
    #[cfg(target_os = "linux")]
    fn write_frame(&mut self, mut buf: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        while !buf.is_empty() {
            // SAFETY: valid fd owned by `self`; `buf` is a live slice.
            let n = unsafe {
                libc::send(
                    self.as_raw_fd(),
                    buf.as_ptr().cast(),
                    buf.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn write_frame(&mut self, buf: &[u8]) -> io::Result<()> {
        io::Write::write_all(self, buf)
    }
}

fn sleep_unless_stopped(d: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(50);
    let mut left = d;
    while !left.is_zero() && !stop.load(Ordering::Relaxed) {
        let s = left.min(step);
        thread::sleep(s);
        left -= s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterglow_core::checkpoint::decode_frame;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    fn ff(slot: u64) -> FinalizedFooter {
        FinalizedFooter {
            slot,
            parent_slot: slot - 1,
            bank_hash: [slot as u8; 32],
            cert: slot.is_multiple_of(2).then_some((slot - 1, [0xC; 32])),
        }
    }

    /// Short, unique socket path (macOS caps sun_path at 104 bytes).
    fn sock_path(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/agp-{}-{tag}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn read_frame(s: &mut impl Read) -> FinalizedFooter {
        let mut b = [0u8; FRAME_LEN];
        s.read_exact(&mut b).unwrap();
        decode_frame(&b).unwrap()
    }

    #[test]
    fn drops_frames_when_sidecar_absent() {
        let path = sock_path("absent");
        let s = FrameSender::spawn(path, 4).unwrap();
        let t = Instant::now();
        for slot in 1..=100 {
            s.send(&ff(slot));
        }
        assert!(t.elapsed() < Duration::from_millis(100), "send blocked");
        let st = s.stats();
        assert_eq!(st.sent, 0);
        assert_eq!(st.connects, 0);
        assert_eq!(st.dropped, 96, "queue is bounded at 4");
        let t = Instant::now();
        s.shutdown();
        assert!(t.elapsed() < Duration::from_secs(2), "shutdown hung");
    }

    /// Refuses a reconnect loop with no pause on a thread inside the
    /// validator, when the sidecar accepts and then hangs up.
    #[test]
    fn backs_off_when_sidecar_hangs_up_after_accepting() {
        let path = sock_path("hangup");
        let l = UnixListener::bind(&path).unwrap();
        thread::spawn(move || l.incoming().for_each(drop));
        let s = FrameSender::spawn(path, 16).unwrap();
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(500) {
            s.send(&ff(1));
            thread::sleep(Duration::from_millis(1));
        }
        let connects = s.stats().connects;
        assert!(connects <= 10, "{connects} reconnects in 500 ms");
        s.shutdown();
    }

    #[test]
    fn delivers_frames_in_order() {
        let path = sock_path("order");
        let l = UnixListener::bind(&path).unwrap();
        let s = FrameSender::spawn(path.clone(), 16).unwrap();
        for slot in 10..13 {
            assert!(s.send(&ff(slot)));
        }
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for slot in 10..13 {
            assert_eq!(read_frame(&mut c), ff(slot));
        }
        s.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reconnects_after_sidecar_restart() {
        let path = sock_path("restart");
        let l = UnixListener::bind(&path).unwrap();
        let s = Arc::new(FrameSender::spawn(path.clone(), 16).unwrap());
        s.send(&ff(1));
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(read_frame(&mut c), ff(1));
        drop(c);
        drop(l);
        std::fs::remove_file(&path).unwrap();
        let l = UnixListener::bind(&path).unwrap();

        // Keep sending; the frame whose write hit the dead connection is
        // written again to the new one, so nothing is missing.
        let done = Arc::new(AtomicBool::new(false));
        let feeder = {
            let (s, done) = (s.clone(), done.clone());
            thread::spawn(move || {
                let mut slot = 2;
                while !done.load(Ordering::Relaxed) {
                    s.send(&ff(slot));
                    slot += 1;
                    thread::sleep(Duration::from_millis(10));
                }
            })
        };
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let first = read_frame(&mut c);
        let second = read_frame(&mut c);
        done.store(true, Ordering::Relaxed);
        feeder.join().unwrap();
        assert_eq!(first.slot, 2, "the frame that failed is resent");
        assert_eq!(second.slot, first.slot + 1, "in order after reconnect");
        assert!(s.stats().connects >= 2);
        Arc::try_unwrap(s).ok().unwrap().shutdown();
        let _ = std::fs::remove_file(Path::new(&path));
    }
}
