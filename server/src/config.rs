//! Server configuration (TOML): one payer and policy for every network, and
//! an RPC, a listener and state of its own for each.
//!
//! ```toml
//! payer = "/etc/afterglow/payer.json"  # pays on every network
//! priority_fee = 0             # lamports per Afterglow transaction (optional)
//! ip_rate = [50, 200]          # posts per client IP: per second, burst (optional)
//! vote_fetch_rate = [1, 5]     # FalconKey RPC fetches per vote: per second, burst (optional)
//! refetch_rate = [100, 200]    # FalconKey RPC fetches in total: per second, burst (optional)
//! paid_ip_rate = [1, 5]        # registrations / key actions per client IP (optional)
//! paid_rate = [1, 10]          # registrations / key actions in total (optional)
//! trusted_proxies = ["10.0.0.0/8"]  # believe X-Forwarded-For from these peers (optional)
//!
//! [networks.devnet]
//! rpc = "http://127.0.0.1:8899"
//! bind = "0.0.0.0:8080"
//! genesis_hash = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"  # checked against rpc
//! sigmabuffer = "<program id>"     # stake uploads through your own deployment (optional)
//! crank_micro_lamports_per_cu = 0  # priority fee of stake publication (optional)
//! ```

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::{de::Error as _, Deserialize, Deserializer};

use crate::proxy::TrustedProxies;
use crate::state::StateConfig;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// JSON-RPC URL. May carry an API key: never logged.
    pub rpc: String,
    pub bind: SocketAddr,
    /// Expected genesis hash; the network stops if RPC disagrees.
    #[serde(deserialize_with = "base58")]
    pub genesis_hash: [u8; 32],
    /// A sigmabuffer deployment with the payer as its compiled-in authority,
    /// for stake uploads; otherwise they go through loader-v3 buffers.
    #[serde(default, deserialize_with = "base58")]
    pub sigmabuffer: Option<[u8; 32]>,
    /// Priority fee of stake publication, micro-lamports per compute unit.
    #[serde(default)]
    pub crank_micro_lamports_per_cu: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// By name, which only labels logs.
    pub networks: BTreeMap<String, Network>,
    #[serde(default)]
    pub ip_rate: Option<(u32, u32)>,
    #[serde(default)]
    pub vote_fetch_rate: Option<(u32, u32)>,
    #[serde(default)]
    pub refetch_rate: Option<(u32, u32)>,
    /// Solana keypair file (JSON array of 64 bytes) paying for finalization,
    /// closes, paid submissions and stake publication.
    pub payer: PathBuf,
    /// Total priority fee per Afterglow transaction, lamports.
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
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let c: Config = toml::from_str(text)?;
        ensure!(!c.networks.is_empty(), "configure at least one network");
        let (mut binds, mut hashes) = (HashSet::new(), HashSet::new());
        for (name, n) in &c.networks {
            ensure!(binds.insert(n.bind), "{name}: `bind` is already used");
            ensure!(
                hashes.insert(n.genesis_hash),
                "{name}: `genesis_hash` is already used"
            );
        }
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

/// 32 bytes of base58: a hash or an address.
fn base58<'de, D: Deserializer<'de>, T: From<[u8; 32]>>(d: D) -> Result<T, D::Error> {
    let s = String::deserialize(d)?;
    let bytes = bs58::decode(&s).into_vec().ok();
    let bytes: Option<[u8; 32]> = bytes.and_then(|v| v.try_into().ok());
    bytes
        .map(T::from)
        .ok_or_else(|| D::Error::custom(format!("{s:?}: expected base58 32 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_with_defaults_and_overrides() {
        const LOCAL: &str = r#"
[networks.local]
rpc = "http://r"
bind = "127.0.0.1:9000"
genesis_hash = "11111111111111111111111111111111"
"#;
        let parse = |policy: &str| Config::parse(&format!("payer = \"/k.json\"\n{policy}{LOCAL}"));
        let c = parse("").unwrap();
        assert_eq!(c.networks["local"].bind, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.networks["local"].genesis_hash, [0; 32]);
        assert_eq!(c.state_config().ip_rate, StateConfig::default().ip_rate);
        assert_eq!((c.payer, c.priority_fee), (PathBuf::from("/k.json"), 0));

        let c = parse(
            r#"
ip_rate = [5, 10]
refetch_rate = [7, 8]
priority_fee = 5000
paid_rate = [2, 3]
"#,
        )
        .unwrap();
        assert_eq!(c.state_config().ip_rate, (5, 10));
        assert_eq!(c.state_config().refetch_rate, (7, 8));
        assert_eq!(c.priority_fee, 5000);
        assert_eq!(c.state_config().paid_rate, (2, 3));
        assert_eq!(c.state_config().paid_ip_rate, (1, 5));
        assert!(Config::parse(LOCAL).is_err());
        assert!(parse("unknown = 1").is_err());
        assert!(c.state_config().trusted_proxies.is_empty());
        let c = parse("trusted_proxies = [\"10.0.0.0/8\", \"::1\"]").unwrap();
        assert!(c
            .state_config()
            .trusted_proxies
            .contains("10.2.3.4".parse().unwrap()));
        assert!(parse("trusted_proxies = [\"10.0.0.0/40\"]").is_err());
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
