//! `/etc/afterglow/firedancer.toml`.
//!
//! ```toml
//! coordinator = "https://afterglow.example.com"
//! vote = "Vote111111111111111111111111111111111111111"
//! falcon_key = "/var/lib/afterglow/falcon.key"  # public key at falcon.key.pub
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # the tap must agree
//! fd_config_path = "/etc/firedancer/config.toml"  # the validator's own config
//! # rpc = "https://api.mainnet-beta.solana.com"  # optional: only the FalconKey alarm reads it
//! metrics_bind = "127.0.0.1:9464"               # optional, this default
//! ```
//!
//! The tap is always `/usr/local/libexec/afterglow/afterglow-fd-tap`; no
//! config key moves it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use afterglow_sidecar::config::Config;
use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    coordinator: String,
    vote: String,
    falcon_key: PathBuf,
    genesis_hash: String,
    /// Optional: any RPC of the cluster, read only for the FalconKey alarm
    /// and `status`.
    #[serde(default)]
    rpc: Option<String>,
    /// The validator's Firedancer config file.
    fd_config_path: PathBuf,
    #[serde(default = "afterglow_sidecar::config::default_metrics_bind")]
    metrics_bind: SocketAddr,
}

/// The shared settings, and the validator's config file.
pub fn load(path: &Path) -> Result<(Config, PathBuf)> {
    let text = afterglow_sidecar::config::read(path)?;
    let f: File = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let cfg = Config {
        coordinator: f.coordinator,
        vote: f.vote,
        falcon_key: f.falcon_key,
        genesis_hash: f.genesis_hash,
        rpc: f.rpc,
        metrics_bind: f.metrics_bind,
    }
    .validate()?;
    Ok((cfg, f.fd_config_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "coordinator = \"http://s\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n";

    fn load_body(body: &str) -> Result<(Config, PathBuf)> {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("firedancer.toml");
        std::fs::write(&p, format!("{BASE}{body}")).unwrap();
        load(&p)
    }

    #[test]
    fn firedancer_config_requires_fd_config_path() {
        let (c, fd) = load_body("fd_config_path = \"/c\"\n").unwrap();
        assert_eq!((c.rpc, fd), (None, PathBuf::from("/c")));
        let (c, _) = load_body("fd_config_path = \"/c\"\nrpc = \"http://r\"\n").unwrap();
        assert_eq!(c.rpc.as_deref(), Some("http://r"));
        let e = format!("{:#}", load_body("rpc = \"http://r\"\n").unwrap_err());
        assert!(e.contains("missing field `fd_config_path`"), "{e}");
        let e = format!(
            "{:#}",
            load_body("fd_config_path = \"/c\"\nclient = \"firedancer\"\n").unwrap_err()
        );
        assert!(e.contains("this config is for afterglow-firedancer"), "{e}");
    }

    /// No config key moves the tap: `fd_tap_path` is refused with the fixed
    /// path in the message.
    #[test]
    fn firedancer_tap_path_not_configurable() {
        let e = format!(
            "{:#}",
            load_body("fd_config_path = \"/c\"\nfd_tap_path = \"/tmp/evil\"\n").unwrap_err()
        );
        assert!(
            e.contains("the tap is always /usr/local/libexec/afterglow/afterglow-fd-tap"),
            "{e}"
        );
        for key in ["tap", "tap_path", "fd_tap"] {
            let e = format!(
                "{:#}",
                load_body(&format!("fd_config_path = \"/c\"\n{key} = \"/tmp/evil\"\n"))
                    .unwrap_err()
            );
            assert!(e.contains("unknown field"), "{key}: {e}");
        }
        assert_eq!(
            afterglow_sidecar::source::FD_TAP_PATH,
            "/usr/local/libexec/afterglow/afterglow-fd-tap"
        );
    }
}
