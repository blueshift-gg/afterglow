//! `/etc/afterglow/agave.toml`.
//!
//! ```toml
//! coordinator = "https://afterglow.example.com"
//! vote = "Vote111111111111111111111111111111111111111"
//! falcon_key = "/var/lib/afterglow/<name>.json"  # `keygen` prints the path
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # `rpc` must agree
//! rpc = "http://127.0.0.1:8899"                 # your own node
//! metrics_bind = "127.0.0.1:9464"               # optional, this default
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use afterglow_sidecar::config::Config;
use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    coordinator: String,
    vote: String,
    falcon_key: PathBuf,
    genesis_hash: String,
    /// JSON-RPC URL of the operator's own node: what it calls finalized is
    /// what gets signed.
    rpc: String,
    #[serde(default = "afterglow_sidecar::config::default_metrics_bind")]
    metrics_bind: SocketAddr,
}

pub fn load(path: &Path) -> Result<Config> {
    let text = afterglow_sidecar::config::read(path)?;
    let f: File = afterglow_sidecar::config::parse(path, &text)?;
    Config {
        coordinator: f.coordinator,
        vote: f.vote,
        falcon_key: f.falcon_key,
        genesis_hash: f.genesis_hash,
        rpc: Some(f.rpc),
        metrics_bind: f.metrics_bind,
    }
    .validate()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "coordinator = \"http://s\"\nvote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n";

    fn load_body(body: &str) -> Result<Config> {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agave.toml");
        std::fs::write(&p, format!("{BASE}{body}")).unwrap();
        load(&p)
    }

    #[test]
    fn loads_config_with_defaults() {
        let c = load_body("rpc = \"http://localhost:8899\"\n").unwrap();
        assert_eq!(c.rpc.as_deref(), Some("http://localhost:8899"));
        assert_eq!(
            c.metrics_bind,
            afterglow_sidecar::config::default_metrics_bind()
        );
        assert_eq!(c.coordinator, "http://s");
        let c = load_body("rpc = \"http://r\"\nmetrics_bind = \"127.0.0.1:1\"\n").unwrap();
        assert_eq!(c.metrics_bind.port(), 1);
        // `rpc` is required; unknown keys are refused; the shared checks run.
        for bad in [
            "",
            "rpc = \"http://r\"\nsocket = \"/s\"\n",
            "rpc = \"http://r\"\nvote = \"x\"\n",
        ] {
            assert!(load_body(bad).is_err(), "{bad:?}");
        }
        let e = format!("{:#}", load_body("").unwrap_err());
        assert!(e.contains("rpc"), "{e}");
    }

    /// `init`'s config is one this binary loads.
    #[tokio::test]
    async fn loads_what_init_writes() {
        use afterglow_sidecar::{config::Client, init};
        let dir = tempfile::tempdir().unwrap();
        let vote = "Vote111111111111111111111111111111111111111";
        let a = init::InitArgs {
            dir: dir.path().into(),
            rpc: Some("http://127.0.0.1:1/?key=\"q\"".into()),
            network: Some("mainnet".into()),
            vote: Some(vote.parse().unwrap()),
            coordinator: None,
            falcon: None,
            voter: None,
            metrics_bind: "127.0.0.1:7".parse().unwrap(),
            yes: true,
            json: false,
        };
        let d = init::init(a, Client::Agave, None).await.unwrap();
        let c = load(&d.config).unwrap();
        assert_eq!(c.rpc.as_deref(), Some("http://127.0.0.1:1/?key=\"q\""));
        assert_eq!(c.coordinator, "https://mainnet.afterglow.blueshift.gg");
        assert_eq!((c.falcon_key, c.metrics_bind.port()), (d.falcon_key, 7));
        assert_eq!(c.vote, vote);
    }

    /// `client` belonged to afterglow-sidecar; so do the Firedancer keys.
    #[test]
    fn agave_config_rejects_client_key() {
        for body in ["client = \"agave\"\n", "client = \"firedancer\"\n"] {
            let e = format!(
                "{:#}",
                load_body(&format!("rpc = \"http://r\"\n{body}")).unwrap_err()
            );
            assert!(e.contains("remove `client`"), "{e}");
        }
        let e = format!(
            "{:#}",
            load_body("rpc = \"http://r\"\nclient = \"agave\"\n").unwrap_err()
        );
        assert!(e.contains("this config is for afterglow-agave"), "{e}");
        let e = format!(
            "{:#}",
            load_body("rpc = \"http://r\"\nfd_config_path = \"/c\"\n").unwrap_err()
        );
        assert!(e.contains("fd_config_path"), "{e}");
    }
}
