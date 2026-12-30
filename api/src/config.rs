//! Configuration from the environment (one deployment per network).
//!
//! | Variable | |
//! |---|---|
//! | `RPC_URL` | JSON-RPC. May carry an API key: never logged. Required. |
//! | `WS_URL` | Websocket for `logsSubscribe`. Default: `RPC_URL` with `http` → `ws`. |
//! | `DATABASE_URL` | Postgres. Without it the API keeps everything in memory (development only: a restart re-indexes from `INDEX_FROM_SLOT`). |
//! | `COORDINATOR_URL` | The network's coordinator, e.g. `http://coordinator:8080`. Required. |
//! | `INDEX_FROM_SLOT` | First slot indexed: the network's v2 program upgrade. Required. |
//! | `PORT` | Default 8080. |
//! | `CORS_ORIGINS` | `*` (default) or a comma-separated list of origins. |

use anyhow::{bail, Context, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub rpc_url: String,
    pub ws_url: String,
    pub database_url: Option<String>,
    pub coordinator_url: String,
    pub index_from_slot: u64,
    pub port: u16,
    pub cors_origins: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let need = |k: &str| get(k).with_context(|| format!("{k} is required"));
        let rpc_url = need("RPC_URL")?;
        let ws_url = match get("WS_URL") {
            Some(u) => u,
            None => match rpc_url.split_once("://") {
                Some(("https", rest)) => format!("wss://{rest}"),
                Some(("http", rest)) => format!("ws://{rest}"),
                _ => bail!("WS_URL is required when RPC_URL is not http(s)"),
            },
        };
        Ok(Self {
            ws_url,
            rpc_url,
            database_url: get("DATABASE_URL"),
            coordinator_url: need("COORDINATOR_URL")?.trim_end_matches('/').to_string(),
            index_from_slot: need("INDEX_FROM_SLOT")?
                .parse()
                .context("INDEX_FROM_SLOT must be a slot number")?,
            port: get("PORT")
                .map(|p| p.parse())
                .transpose()
                .context("PORT must be a port number")?
                .unwrap_or(8080),
            cors_origins: get("CORS_ORIGINS").unwrap_or_else(|| "*".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn defaults_and_required() {
        let base = [
            ("RPC_URL", "https://rpc.example/?api-key=x"),
            ("COORDINATOR_URL", "http://coordinator:8080/"),
            ("INDEX_FROM_SLOT", "123"),
        ];
        let c = cfg(&base).unwrap();
        assert_eq!(c.ws_url, "wss://rpc.example/?api-key=x");
        assert_eq!(c.coordinator_url, "http://coordinator:8080");
        assert_eq!(
            (c.index_from_slot, c.port, c.cors_origins.as_str()),
            (123, 8080, "*")
        );
        assert_eq!(c.database_url, None);
        for missing in ["RPC_URL", "COORDINATOR_URL", "INDEX_FROM_SLOT"] {
            let v: Vec<_> = base
                .iter()
                .copied()
                .filter(|(k, _)| *k != missing)
                .collect();
            assert!(cfg(&v).unwrap_err().to_string().contains(missing));
        }
        let mut v = base.to_vec();
        v.extend([
            ("WS_URL", "ws://w"),
            ("PORT", "9000"),
            ("DATABASE_URL", "postgres://db"),
        ]);
        let c = cfg(&v).unwrap();
        assert_eq!(
            (c.ws_url.as_str(), c.port, c.database_url.as_deref()),
            ("ws://w", 9000, Some("postgres://db"))
        );
    }
}
