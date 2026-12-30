//! `run` configuration (TOML).
//!
//! ```toml
//! coordinator = "https://afterglow.example.com"
//! vote = "Vote111111111111111111111111111111111111111"
//! falcon_key = "/etc/afterglow/falcon.key"   # public key at falcon.key.pub
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # `rpc` must agree
//! rpc = "http://127.0.0.1:8899"                 # your own node
//! metrics_bind = "127.0.0.1:9464"               # optional, this default
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;
use solana_pubkey::Pubkey;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Afterglow coordinator base URL.
    /// Formerly `server`, still accepted (with a warning).
    #[serde(alias = "server")]
    pub coordinator: String,
    /// Vote account, base58.
    pub vote: String,
    /// Falcon-512 secret key file (public key at `<file>.pub`).
    pub falcon_key: PathBuf,
    /// Cluster genesis hash, base58. `rpc` must agree, at startup and before
    /// each signature.
    pub genesis_hash: String,
    /// JSON-RPC URL of the operator's own node: what it calls finalized is
    /// what gets signed.
    pub rpc: String,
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
        if text
            .parse::<toml::Table>()
            .is_ok_and(|t| t.contains_key("server"))
        {
            tracing::warn!(
                "{}: the `server` key is deprecated; rename it to `coordinator`",
                path.display()
            );
        }
        let c: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        c.vote_pubkey()?;
        parse_hash(&c.genesis_hash)?;
        // Otherwise every post fails as if the coordinator were down, while the
        // high-water mark keeps advancing. "host:port" parses, as a scheme.
        let coordinator = reqwest::Url::parse(&c.coordinator).ok();
        anyhow::ensure!(
            coordinator.is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host()),
            "coordinator {:?} is not an http(s) URL",
            c.coordinator
        );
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
coordinator = "http://s"
vote = "Vote111111111111111111111111111111111111111"
falcon_key = "/k"
rpc = "http://localhost:8899"
genesis_hash = "11111111111111111111111111111111"
"#,
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.rpc, "http://localhost:8899");
        assert_eq!(c.metrics_bind, default_metrics_bind());
        assert_eq!(parse_hash(&c.genesis_hash).unwrap(), [0; 32]);

        std::fs::write(
            &p,
            "coordinator = \"http://s\"\nvote = \"x\"\nfalcon_key = \"/k\"\nrpc = \"http://r\"\n",
        )
        .unwrap();
        assert!(Config::load(&p).is_err(), "bad vote");

        std::fs::write(
            &p,
            "coordinator = \"localhost:8080\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\nrpc = \"http://r\"\ngenesis_hash = \"11111111111111111111111111111111\"\n",
        )
        .unwrap();
        assert!(Config::load(&p).is_err(), "coordinator without a scheme");

        for body in ["rpc = \"http://r\"\nsocket = \"/s\"\n", ""] {
            std::fs::write(
                &p,
                format!("coordinator = \"http://s\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n{body}"),
            )
            .unwrap();
            assert!(Config::load(&p).is_err(), "{body:?}");
        }
    }

    #[test]
    fn accepts_deprecated_server_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        let body = "vote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\nrpc = \"http://r\"\ngenesis_hash = \"11111111111111111111111111111111\"\n";
        std::fs::write(&p, format!("server = \"http://old\"\n{body}")).unwrap();
        assert_eq!(Config::load(&p).unwrap().coordinator, "http://old");
        std::fs::write(
            &p,
            format!("server = \"http://a\"\ncoordinator = \"http://b\"\n{body}"),
        )
        .unwrap();
        assert!(Config::load(&p).is_err(), "both keys");
    }
}
