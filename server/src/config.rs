//! Server configuration (TOML).
//!
//! ```toml
//! rpc = "http://127.0.0.1:8899"
//! bind = "0.0.0.0:8080"                                          # optional, this default
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # optional; checked against rpc
//! ip_rate = [50, 200]          # posts per client IP: per second, burst (optional)
//! vote_fetch_rate = [1, 5]     # FalconKey RPC fetches per vote: per second, burst (optional)
//! refetch_rate = [100, 200]    # FalconKey RPC fetches in total: per second, burst (optional)
//! ```

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::state::StateConfig;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// JSON-RPC URL. May carry an API key: never logged.
    pub rpc: String,
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// Expected cluster genesis hash, base58; startup fails if RPC disagrees.
    #[serde(default)]
    pub genesis_hash: Option<String>,
    #[serde(default)]
    pub ip_rate: Option<(u32, u32)>,
    #[serde(default)]
    pub vote_fetch_rate: Option<(u32, u32)>,
    #[serde(default)]
    pub refetch_rate: Option<(u32, u32)>,
}

fn default_bind() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let c: Config = toml::from_str(text)?;
        if let Some(g) = &c.genesis_hash {
            parse_hash(g)?;
        }
        Ok(c)
    }

    pub fn state_config(&self) -> StateConfig {
        let d = StateConfig::default();
        StateConfig {
            ip_rate: self.ip_rate.unwrap_or(d.ip_rate),
            vote_fetch_rate: self.vote_fetch_rate.unwrap_or(d.vote_fetch_rate),
            refetch_rate: self.refetch_rate.unwrap_or(d.refetch_rate),
            ..d
        }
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
    fn parses_with_defaults_and_overrides() {
        let c = Config::parse(r#"rpc = "http://r""#).unwrap();
        assert_eq!(c.bind, default_bind());
        assert_eq!(c.state_config().ip_rate, StateConfig::default().ip_rate);

        let c = Config::parse(
            r#"
rpc = "http://r"
bind = "127.0.0.1:9000"
genesis_hash = "11111111111111111111111111111111"
ip_rate = [5, 10]
refetch_rate = [7, 8]
"#,
        )
        .unwrap();
        assert_eq!(c.bind, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.state_config().ip_rate, (5, 10));
        assert_eq!(c.state_config().refetch_rate, (7, 8));
        assert!(Config::parse("rpc = \"x\"\ngenesis_hash = \"nope\"").is_err());
        assert!(Config::parse("rpc = \"x\"\nunknown = 1").is_err());
    }
}
