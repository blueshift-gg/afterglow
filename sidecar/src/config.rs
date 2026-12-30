//! `run` configuration (TOML).
//!
//! ```toml
//! coordinator = "https://afterglow.example.com"
//! vote = "Vote111111111111111111111111111111111111111"
//! falcon_key = "/etc/afterglow/falcon.key"   # public key at falcon.key.pub
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # `rpc` must agree
//! rpc = "http://127.0.0.1:8899"                 # your own node
//! metrics_bind = "127.0.0.1:9464"               # optional, this default
//! client = "agave"                              # optional, this default
//! ```
//!
//! On a Firedancer node, checkpoints come from `afterglow-fd-tap` instead of
//! RPC, and `rpc` is optional (only the FalconKey alarm reads it):
//!
//! ```toml
//! client = "firedancer"
//! fd_tap_path = "/usr/local/bin/afterglow-fd-tap"
//! fd_config_path = "/etc/firedancer/config.toml"  # the validator's own config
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
    /// `agave`: JSON-RPC URL of the operator's own node: what it calls
    /// finalized is what gets signed. `firedancer`: optional, any RPC of the
    /// cluster, read only for the FalconKey alarm.
    #[serde(default)]
    pub rpc: Option<String>,
    /// The validator client the node runs.
    #[serde(default)]
    pub client: Client,
    /// `firedancer`: path of the `afterglow-fd-tap` binary.
    pub fd_tap_path: Option<PathBuf>,
    /// `firedancer`: the validator's Firedancer config file.
    pub fd_config_path: Option<PathBuf>,
    /// Address for `/health` and `/metrics`.
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: SocketAddr,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Client {
    /// Agave (and anything else with Agave's JSON-RPC): `SlotHashes` at
    /// `finalized`, the `getBlocks` rooted check, `getGenesisHash`.
    #[default]
    Agave,
    /// Firedancer: the replay tile's rooted blocks, read by `afterglow-fd-tap`.
    Firedancer,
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
        match c.client {
            Client::Agave => {
                anyhow::ensure!(c.rpc.is_some(), "`rpc` is required with client = \"agave\"");
                anyhow::ensure!(
                    c.fd_tap_path.is_none() && c.fd_config_path.is_none(),
                    "`fd_tap_path` and `fd_config_path` need client = \"firedancer\""
                );
            }
            Client::Firedancer => anyhow::ensure!(
                c.fd_tap_path.is_some() && c.fd_config_path.is_some(),
                "client = \"firedancer\" needs `fd_tap_path` and `fd_config_path`"
            ),
        }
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
        assert_eq!(c.rpc.as_deref(), Some("http://localhost:8899"));
        assert_eq!(c.client, Client::Agave);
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
    fn client_settings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        let base = "coordinator = \"http://s\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n";
        let load = |body: &str| {
            std::fs::write(&p, format!("{base}{body}")).unwrap();
            Config::load(&p)
        };
        let fd = "client = \"firedancer\"\nfd_tap_path = \"/t\"\nfd_config_path = \"/c\"\n";
        let c = load(fd).unwrap();
        assert_eq!(c.client, Client::Firedancer);
        assert_eq!((c.rpc, c.fd_tap_path.unwrap()), (None, PathBuf::from("/t")));
        assert!(load(&format!("{fd}rpc = \"http://r\"\n")).is_ok());
        for bad in [
            "client = \"firedancer\"\nfd_tap_path = \"/t\"\n",
            "client = \"firedancer\"\nfd_config_path = \"/c\"\n",
            "client = \"agave\"\n",
            "client = \"agave\"\nrpc = \"http://r\"\nfd_tap_path = \"/t\"\n",
            "client = \"jito\"\nrpc = \"http://r\"\n",
        ] {
            assert!(load(bad).is_err(), "{bad:?}");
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
