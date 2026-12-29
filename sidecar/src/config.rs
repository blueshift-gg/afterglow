//! `run` configuration (TOML).
//!
//! ```toml
//! server = "https://afterglow.example.com"
//! vote = "Vote111111111111111111111111111111111111111"
//! falcon_key = "/etc/afterglow/falcon.key"   # public key at falcon.key.pub
//! socket = "/run/afterglow/footers.sock"     # same path as the plugin's `socket`
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # or set `rpc`
//! rpc = "http://127.0.0.1:8899"                 # optional
//! metrics_bind = "127.0.0.1:9464"               # optional, this default
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use solana_pubkey::Pubkey;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Afterglow server base URL.
    pub server: String,
    /// Vote account, base58.
    pub vote: String,
    /// Falcon-512 secret key file (public key at `<file>.pub`).
    pub falcon_key: PathBuf,
    /// Unix socket the `afterglow-plugin` geyser plugin writes footers to.
    pub socket: PathBuf,
    /// Cluster genesis hash, base58. Fetched from `rpc` when absent.
    #[serde(default)]
    pub genesis_hash: Option<String>,
    /// JSON-RPC URL: looks up `genesis_hash` when that is unset, and watches
    /// this vote's FalconKey for a pending re-registration. Unset, a
    /// takeover attempt raises no alarm.
    #[serde(default)]
    pub rpc: Option<String>,
    /// Address for `/health` and `/metrics`.
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: SocketAddr,
}

fn default_metrics_bind() -> SocketAddr {
    "127.0.0.1:9464".parse().unwrap()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let c: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        c.vote_pubkey()?;
        if c.socket.as_os_str().is_empty() {
            bail!("socket must be a path");
        }
        if c.genesis_hash.is_none() && c.rpc.is_none() {
            bail!("set genesis_hash or rpc (to fetch it)");
        }
        if let Some(g) = &c.genesis_hash {
            parse_hash(g)?;
        }
        Ok(c)
    }

    pub fn vote_pubkey(&self) -> Result<Pubkey> {
        self.vote
            .parse()
            .map_err(|e| anyhow::anyhow!("bad vote {:?}: {e}", self.vote))
    }
}

/// A base58 32-byte hash.
pub fn parse_hash(s: &str) -> Result<[u8; 32]> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok())
        .with_context(|| format!("bad hash {s:?}: expected base58 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_config_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
server = "http://s"
vote = "Vote111111111111111111111111111111111111111"
falcon_key = "/k"
socket = "/s.sock"
genesis_hash = "11111111111111111111111111111111"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.socket, PathBuf::from("/s.sock"));
        assert_eq!(c.metrics_bind, default_metrics_bind());
        assert_eq!(
            parse_hash(c.genesis_hash.as_deref().unwrap()).unwrap(),
            [0; 32]
        );

        std::fs::write(&p, "server = \"http://s\"\nvote = \"x\"\nfalcon_key = \"/k\"\nsocket = \"/s\"\nrpc = \"http://r\"\n").unwrap();
        assert!(Config::load(&p).is_err(), "bad vote");

        for body in ["socket = \"\"\n", "source = \"socket:/s\"\n", ""] {
            std::fs::write(
                &p,
                format!("server = \"http://s\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n{body}"),
            )
            .unwrap();
            assert!(Config::load(&p).is_err(), "{body:?}");
        }
    }
}
