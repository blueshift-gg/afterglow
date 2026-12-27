//! Finalized-footer sources.
//!
//! - [`SocketSource`]: the `afterglow-plugin` geyser plugin connects to a
//!   Unix socket and writes fixed 89-byte frames
//!   ([`afterglow_core::checkpoint::encode_frame`]).
//! - [`RpcSource`]: placeholder. Agave JSON-RPC does not expose a block's
//!   footer (bank hash and block-final certificate), so it fails at startup.

use std::path::{Path, PathBuf};

use afterglow_core::checkpoint::{decode_frame, FRAME_LEN};
use afterglow_core::FinalizedFooter;
use anyhow::{bail, Context, Result};
use tokio::io::AsyncReadExt;

use crate::commands::redact_url;
use tokio::net::{UnixListener, UnixStream};

/// A stream of finalized block footers in increasing slot order (gaps are
/// allowed; the checkpoint tracker detects them through `parent_slot`).
pub trait FooterSource {
    #[allow(async_fn_in_trait)]
    async fn next(&mut self) -> Result<FinalizedFooter>;
}

/// Listens on a Unix socket for the plugin. The socket is created mode 0600
/// (its directory must be owned by the validator/sidecar user, who must be
/// the same user). One connection is read at a time; a second connection is
/// refused while one is live. Frames are fixed-size and every connection starts on a frame
/// boundary, so a partial frame left by a failed write is discarded when its
/// connection ends and reading resumes cleanly on the next connection.
pub struct SocketSource {
    path: PathBuf,
    listener: UnixListener,
    conn: Option<UnixStream>,
    buf: [u8; FRAME_LEN],
    filled: usize,
}

impl SocketSource {
    /// Bind `path`, replacing a stale socket file left by a previous run.
    pub fn bind(path: &Path) -> Result<Self> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                bail!("{} exists and is not a socket", path.display());
            }
            std::fs::remove_file(path)
                .with_context(|| format!("removing stale socket {}", path.display()))?;
        }
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
            }
        }
        let listener =
            UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", path.display()))?;
        }
        Ok(SocketSource {
            path: path.to_owned(),
            listener,
            conn: None,
            buf: [0; FRAME_LEN],
            filled: 0,
        })
    }

    fn drop_conn(&mut self, why: &str) {
        if self.filled > 0 {
            tracing::warn!(
                bytes = self.filled,
                "discarding partial footer frame ({why})"
            );
        } else {
            tracing::info!("plugin disconnected ({why})");
        }
        self.conn = None;
        self.filled = 0;
    }
}

impl Drop for SocketSource {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl FooterSource for SocketSource {
    /// Cancellation-safe: partial reads are kept in `self`.
    async fn next(&mut self) -> Result<FinalizedFooter> {
        loop {
            let Some(conn) = self.conn.as_mut() else {
                let (stream, _) = self.listener.accept().await.context("accept")?;
                tracing::info!("plugin connected");
                self.conn = Some(stream);
                continue;
            };
            // Only one writer at a time: a connection arriving while the
            // current one is live is closed at once, so another local
            // process cannot take over the stream. `biased` handles data
            // and EOF already queued on the current connection first, so a
            // plugin that closed and reconnected is accepted normally.
            let read = tokio::select! {
                biased;
                r = conn.read(&mut self.buf[self.filled..]) => r,
                a = self.listener.accept() => {
                    match a {
                        Ok((intruder, _)) => {
                            drop(intruder);
                            tracing::warn!("refused a second connection while the plugin is connected");
                        }
                        // Out of file descriptors, say: the listener stays
                        // ready, so pause instead of spinning on it.
                        Err(e) => {
                            tracing::warn!("accept: {e}");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                    continue;
                }
            };
            match read {
                Ok(0) => self.drop_conn("eof"),
                Ok(n) => {
                    self.filled += n;
                    if self.filled == FRAME_LEN {
                        self.filled = 0;
                        match decode_frame(&self.buf) {
                            Some(f) => return Ok(f),
                            // Should never happen on a frame boundary; do not
                            // trust the rest of this connection.
                            None => self.drop_conn("malformed frame"),
                        }
                    }
                }
                Err(e) => self.drop_conn(&format!("read error: {e}")),
            }
        }
    }
}

/// Error returned by [`RpcSource`].
pub const RPC_UNSUPPORTED: &str = "RPC does not expose block footers on this Agave version: \
     getBlock returns parentSlot but neither the bank hash nor the block-final certificate. \
     Use source = \"socket:<path>\" with afterglow-plugin.";

/// Polls finalized blocks over JSON-RPC. Agave's RPC (`getBlock`,
/// `UiConfirmedBlock`) has `parentSlot` but no bank hash or block-final
/// certificate, so this source cannot produce footers yet and fails at
/// startup instead of guessing.
pub struct RpcSource {
    pub url: String,
}

impl RpcSource {
    pub fn connect(url: &str) -> Result<Self> {
        let src = RpcSource { url: url.into() };
        bail!("{RPC_UNSUPPORTED} (rpc: {})", redact_url(&src.url))
    }
}

impl FooterSource for RpcSource {
    async fn next(&mut self) -> Result<FinalizedFooter> {
        bail!("{RPC_UNSUPPORTED} (rpc: {})", redact_url(&self.url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterglow_core::checkpoint::encode_frame;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn footer(slot: u64, cert: Option<u64>) -> FinalizedFooter {
        FinalizedFooter {
            slot,
            parent_slot: slot - 1,
            bank_hash: [slot as u8; 32],
            cert: cert.map(|c| (c, [0xC0 | c as u8; 32])),
        }
    }

    async fn next(s: &mut SocketSource) -> FinalizedFooter {
        tokio::time::timeout(Duration::from_secs(5), s.next())
            .await
            .expect("timed out")
            .unwrap()
    }

    #[tokio::test]
    async fn socket_source_reads_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/footers.sock");
        let mut src = SocketSource::bind(&path).unwrap();
        let (a, b, c) = (footer(10, None), footer(11, Some(10)), footer(12, None));

        // First connection: two frames, the second split across writes,
        // then a truncated frame and a disconnect.
        let mut w = UnixStream::connect(&path).await.unwrap();
        w.write_all(&encode_frame(&a)).await.unwrap();
        let fb = encode_frame(&b);
        w.write_all(&fb[..30]).await.unwrap();
        w.flush().await.unwrap();
        assert_eq!(next(&mut src).await, a);
        w.write_all(&fb[30..]).await.unwrap();
        w.write_all(&encode_frame(&footer(99, None))[..40])
            .await
            .unwrap();
        drop(w);
        assert_eq!(next(&mut src).await, b);

        // Reconnect: the partial frame is gone, reading resyncs.
        let mut w = UnixStream::connect(&path).await.unwrap();
        w.write_all(&encode_frame(&c)).await.unwrap();
        assert_eq!(next(&mut src).await, c);
    }

    #[tokio::test]
    async fn malformed_frame_drops_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.sock");
        let mut src = SocketSource::bind(&path).unwrap();
        let mut bad = encode_frame(&footer(5, None));
        bad[48] = 7;
        let mut w = UnixStream::connect(&path).await.unwrap();
        w.write_all(&bad).await.unwrap();
        w.write_all(&encode_frame(&footer(6, None))).await.unwrap();
        // The good frame on the poisoned connection is not trusted either.
        let r = tokio::time::timeout(Duration::from_millis(200), src.next()).await;
        assert!(r.is_err(), "nothing delivered from the poisoned connection");
        let mut w2 = UnixStream::connect(&path).await.unwrap();
        w2.write_all(&encode_frame(&footer(7, None))).await.unwrap();
        assert_eq!(next(&mut src).await, footer(7, None));
        drop(w);
    }

    #[tokio::test]
    async fn second_connection_is_refused_while_first_is_live() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.sock");
        let mut src = SocketSource::bind(&path).unwrap();
        let mut first = UnixStream::connect(&path).await.unwrap();
        first
            .write_all(&encode_frame(&footer(5, None)))
            .await
            .unwrap();
        assert_eq!(next(&mut src).await, footer(5, None));

        // An intruder connects and writes a fabricated footer.
        let mut intruder = UnixStream::connect(&path).await.unwrap();
        intruder
            .write_all(&encode_frame(&footer(6, Some(5))))
            .await
            .unwrap();
        first
            .write_all(&encode_frame(&footer(6, None))[..30])
            .await
            .unwrap();
        // Let the source see the intruder before the rest of the frame.
        let pending = tokio::time::timeout(Duration::from_millis(200), src.next()).await;
        assert!(
            pending.is_err(),
            "no footer from a partial frame or the intruder"
        );
        first
            .write_all(&encode_frame(&footer(6, None))[30..])
            .await
            .unwrap();
        assert_eq!(next(&mut src).await, footer(6, None));
        // The intruder was closed.
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), intruder.read(&mut b))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "intruder connection closed");

        // Once the live connection ends, a new one is accepted.
        drop(first);
        let mut again = UnixStream::connect(&path).await.unwrap();
        again
            .write_all(&encode_frame(&footer(7, None)))
            .await
            .unwrap();
        assert_eq!(next(&mut src).await, footer(7, None));
    }

    #[tokio::test]
    async fn socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.sock");
        let _src = SocketSource::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn bind_replaces_stale_socket_but_not_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.sock");
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let s = SocketSource::bind(&path).unwrap();
            std::mem::forget(s); // leaves the socket file behind
            SocketSource::bind(&path).unwrap();
        });
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        rt.block_on(async { assert!(SocketSource::bind(&file).is_err()) });
    }

    #[tokio::test]
    async fn rpc_source_fails_clearly() {
        let e = RpcSource::connect("https://user:pw@rpc.example.com:8899/sec?api-key=k")
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("does not expose block footers"));
        assert!(e.contains("https://rpc.example.com:8899"), "{e}");
        for secret in ["user", "pw", "sec", "api-key"] {
            assert!(!e.contains(secret), "{e}");
        }
    }
}
