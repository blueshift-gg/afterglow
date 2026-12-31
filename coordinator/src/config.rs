//! Coordinator configuration (TOML).
//!
//! ```toml
//! rpc = "http://127.0.0.1:8899"
//! bind = "0.0.0.0:8080"                                          # optional, this default
//! genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"  # optional; checked against rpc
//! ip_rate = [50, 200]          # posts per client IP: per second, burst (optional)
//! vote_fetch_rate = [1, 5]     # FalconKey RPC fetches per vote: per second, burst (optional)
//! refetch_rate = [100, 200]    # FalconKey RPC fetches in total: per second, burst (optional)
//! payer = "/etc/afterglow/payer.json"  # optional; without it the coordinator only ingests
//! priority_fee = 0             # lamports per transaction (optional)
//! paid_ip_rate = [1, 5]        # registrations / key actions per client IP (optional)
//! paid_rate = [1, 10]          # registrations / key actions in total (optional)
//! trusted_proxies = ["10.0.0.0/8"]  # believe X-Forwarded-For from these peers (optional)
//! low_balance_lamports = 1000000000  # /health is red below this payer balance (optional, this default)
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::proxy::TrustedProxies;
use afterglow_core::Cadence;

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
    /// Solana keypair file (JSON array of 64 bytes) paying for finalization,
    /// closes and paid submissions. Without it, none of those run.
    #[serde(default)]
    pub payer: Option<PathBuf>,
    /// Total priority fee per transaction, lamports.
    #[serde(default)]
    pub priority_fee: u64,
    #[serde(default)]
    pub paid_ip_rate: Option<(u32, u32)>,
    #[serde(default)]
    pub paid_rate: Option<(u32, u32)>,
    /// Reverse proxies (IPs or CIDRs) whose `X-Forwarded-For` header picks
    /// the client IP for rate limiting; empty: the header is ignored.
    #[serde(default)]
    pub trusted_proxies: TrustedProxies,
    /// `/health` answers 503 while the payer holds fewer lamports.
    #[serde(default = "default_low_balance")]
    pub low_balance_lamports: u64,
    /// The checkpoint cadence, from `CADENCE` and `NEXT_CADENCE` only.
    #[serde(skip)]
    pub cadence: Cadence,
}

fn default_low_balance() -> u64 {
    1_000_000_000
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
        // Without the line `toml` quotes: it may hold an RPC URL's API key.
        let c: Config = toml::from_str(text).map_err(|e| {
            let line = e
                .span()
                .map_or(0, |s| text[..s.start].matches('\n').count() + 1);
            anyhow::anyhow!("line {line}: {}", e.message())
        })?;
        if let Some(g) = &c.genesis_hash {
            parse_hash(g)?;
        }
        Ok(c)
    }

    /// The settings a deployment sets per network, from `env` (empty counts
    /// as unset) over `file` (a `coordinator.toml`'s text). Without a file,
    /// `RPC_URL` is required and everything else takes its default.
    ///
    /// | Variable | Setting |
    /// |---|---|
    /// | `RPC_URL` | `rpc` |
    /// | `GENESIS_HASH` | `genesis_hash` |
    /// | `PAYER` | `payer` (a keypair file's path) |
    /// | `PRIORITY_FEE` | `priority_fee` |
    /// | `LOW_BALANCE_LAMPORTS` | `low_balance_lamports` |
    /// | `CADENCE`, `NEXT_CADENCE` | `cadence` (`<window>@<from_slot>`; the next one may be `none`) |
    pub fn from_sources(file: Option<&str>, env: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |k: &str| env(k).filter(|v| !v.is_empty());
        let mut c = match file {
            Some(text) => Self::parse(text)?,
            None => {
                let rpc = get("RPC_URL").context(
                    "no coordinator.toml and no RPC_URL: set one of them (RPC_URL alone is enough)",
                )?;
                // Defaults for everything else, as an empty file would give.
                let mut c = Self::parse("rpc = \"\"")?;
                c.rpc = rpc;
                c
            }
        };
        if let Some(v) = get("RPC_URL") {
            c.rpc = v;
        }
        if let Some(v) = get("GENESIS_HASH") {
            parse_hash(&v).context("GENESIS_HASH")?;
            c.genesis_hash = Some(v);
        }
        if let Some(v) = get("PAYER") {
            c.payer = Some(PathBuf::from(v));
        }
        let number = |k: &str| -> Result<Option<u64>> {
            get(k)
                .map(|v| {
                    v.parse::<u64>()
                        .with_context(|| format!("{k}: not a whole number: {v:?}"))
                })
                .transpose()
        };
        if let Some(v) = number("PRIORITY_FEE")? {
            c.priority_fee = v;
        }
        if let Some(v) = number("LOW_BALANCE_LAMPORTS")? {
            c.low_balance_lamports = v;
        }
        let now = get("CADENCE").unwrap_or_else(|| "64@0".into());
        let next = get("NEXT_CADENCE").unwrap_or_else(|| "none".into());
        c.cadence = Cadence::parse_env(&now, &next)
            .with_context(|| format!("CADENCE={now:?}, NEXT_CADENCE={next:?}"))?;
        Ok(c)
    }

    pub fn state_config(&self) -> StateConfig {
        let d = StateConfig::default();
        StateConfig {
            ip_rate: self.ip_rate.unwrap_or(d.ip_rate),
            vote_fetch_rate: self.vote_fetch_rate.unwrap_or(d.vote_fetch_rate),
            refetch_rate: self.refetch_rate.unwrap_or(d.refetch_rate),
            paid_ip_rate: self.paid_ip_rate.unwrap_or(d.paid_ip_rate),
            paid_rate: self.paid_rate.unwrap_or(d.paid_rate),
            trusted_proxies: self.trusted_proxies.clone(),
            low_balance_lamports: self.low_balance_lamports,
            cadence: self.cadence,
            ..d
        }
    }
}

/// Reads a Solana keypair file (JSON array of 64 bytes).
pub fn read_keypair(path: &Path) -> Result<solana_keypair::Keypair> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text)
        .with_context(|| format!("{}: not a keypair file", path.display()))?;
    solana_keypair::Keypair::try_from(bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("{}: not a keypair file: {e}", path.display()))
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
    #[test]
    fn cadence_from_env() {
        use afterglow_core::{Cadence, Change};
        let env = |k: &str| match k {
            "RPC_URL" => Some("http://x".into()),
            "CADENCE" => Some("64@0".into()),
            "NEXT_CADENCE" => Some("128@5120".into()),
            _ => None,
        };
        let c = super::Config::from_sources(None, env).unwrap();
        assert_eq!(
            c.cadence.next,
            Some(Change {
                window: 128,
                from_slot: 5120
            })
        );
        assert_eq!(c.state_config().cadence, c.cadence);
        let bad = |k: &str| match k {
            "RPC_URL" => Some("http://x".into()),
            "CADENCE" => Some("16@0".into()),
            _ => None,
        };
        let e = super::Config::from_sources(None, bad).unwrap_err();
        assert!(format!("{e:#}").contains("CADENCE"), "{e:#}");
        let none = |k: &str| (k == "RPC_URL").then(|| "http://x".to_string());
        assert_eq!(
            super::Config::from_sources(None, none).unwrap().cadence,
            Cadence::DEFAULT
        );
    }

    use super::*;

    #[test]
    fn parses_with_defaults_and_overrides() {
        let c = Config::parse(r#"rpc = "http://r""#).unwrap();
        assert_eq!(c.bind, default_bind());
        assert_eq!(c.state_config().ip_rate, StateConfig::default().ip_rate);
        assert_eq!((c.payer.as_ref(), c.priority_fee), (None, 0));
        assert_eq!(c.state_config().low_balance_lamports, 1_000_000_000);

        let c = Config::parse(
            r#"
rpc = "http://r"
bind = "127.0.0.1:9000"
genesis_hash = "11111111111111111111111111111111"
ip_rate = [5, 10]
refetch_rate = [7, 8]
payer = "/k.json"
priority_fee = 5000
paid_rate = [2, 3]
low_balance_lamports = 5
"#,
        )
        .unwrap();
        assert_eq!(c.bind, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.state_config().ip_rate, (5, 10));
        assert_eq!(c.state_config().refetch_rate, (7, 8));
        assert_eq!(c.payer, Some(PathBuf::from("/k.json")));
        assert_eq!(c.priority_fee, 5000);
        assert_eq!(c.state_config().paid_rate, (2, 3));
        assert_eq!(c.state_config().low_balance_lamports, 5);
        assert_eq!(c.state_config().paid_ip_rate, (1, 5));
        assert!(Config::parse("rpc = \"x\"\ngenesis_hash = \"nope\"").is_err());
        assert!(Config::parse("rpc = \"x\"\nunknown = 1").is_err());
        assert!(c.state_config().trusted_proxies.is_empty());
        let c = Config::parse("rpc = \"x\"\ntrusted_proxies = [\"10.0.0.0/8\", \"::1\"]").unwrap();
        assert!(c
            .state_config()
            .trusted_proxies
            .contains("10.2.3.4".parse().unwrap()));
        assert!(Config::parse("rpc = \"x\"\ntrusted_proxies = [\"10.0.0.0/40\"]").is_err());
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn env_alone_is_a_config_with_defaults() {
        let c = Config::from_sources(None, env(&[("RPC_URL", "http://r")])).unwrap();
        assert_eq!(c.rpc, "http://r");
        assert_eq!(c.bind, default_bind());
        assert_eq!((c.payer.as_ref(), c.priority_fee), (None, 0));
        assert_eq!(c.low_balance_lamports, 1_000_000_000);
    }

    #[test]
    fn env_overrides_the_file() {
        let file = r#"
rpc = "http://file"
genesis_hash = "11111111111111111111111111111111"
payer = "/file.json"
priority_fee = 1
low_balance_lamports = 2
ip_rate = [5, 10]
"#;
        let c = Config::from_sources(
            Some(file),
            env(&[
                ("RPC_URL", "http://env"),
                (
                    "GENESIS_HASH",
                    "AE5oKD8UMTERYvmqBFaUepp6YFXUHzaeZfsxm4swKqFC",
                ),
                ("PAYER", "/env.json"),
                ("PRIORITY_FEE", "7"),
                ("LOW_BALANCE_LAMPORTS", "8"),
            ]),
        )
        .unwrap();
        assert_eq!(c.rpc, "http://env");
        assert_eq!(
            c.genesis_hash.as_deref(),
            Some("AE5oKD8UMTERYvmqBFaUepp6YFXUHzaeZfsxm4swKqFC")
        );
        assert_eq!(c.payer, Some(PathBuf::from("/env.json")));
        assert_eq!((c.priority_fee, c.low_balance_lamports), (7, 8));
        // What env does not name stays as the file has it.
        assert_eq!(c.state_config().ip_rate, (5, 10));
    }

    #[test]
    fn empty_env_values_are_unset() {
        let c = Config::from_sources(
            Some("rpc = \"http://file\"\npriority_fee = 3"),
            env(&[("RPC_URL", ""), ("PRIORITY_FEE", ""), ("PAYER", "")]),
        )
        .unwrap();
        assert_eq!(c.rpc, "http://file");
        assert_eq!(c.priority_fee, 3);
        assert_eq!(c.payer, None);
    }

    #[test]
    fn no_file_and_no_rpc_url_is_an_error_naming_both() {
        let err = Config::from_sources(None, env(&[]))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("RPC_URL") && err.contains("coordinator.toml"),
            "{err}"
        );
    }

    #[test]
    fn bad_env_numbers_and_hashes_are_errors_naming_the_variable() {
        let base = [("RPC_URL", "http://r")];
        for (var, bad) in [
            ("PRIORITY_FEE", "lots"),
            ("LOW_BALANCE_LAMPORTS", "-1"),
            ("GENESIS_HASH", "nope"),
        ] {
            let mut pairs = base.to_vec();
            pairs.push((var, bad));
            let err = format!("{:#}", Config::from_sources(None, env(&pairs)).unwrap_err());
            assert!(err.contains(var), "{var}: {err}");
        }
    }

    #[test]
    fn reads_keypair_file() {
        let kp = solana_keypair::Keypair::new();
        let dir = std::env::temp_dir().join(format!("afterglow-kp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.json");
        std::fs::write(
            &path,
            serde_json::to_string(&kp.to_bytes().to_vec()).unwrap(),
        )
        .unwrap();
        let back = read_keypair(&path).unwrap();
        assert_eq!(back.to_bytes(), kp.to_bytes());
        std::fs::write(&path, "[1,2]").unwrap();
        assert!(read_keypair(&path).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
