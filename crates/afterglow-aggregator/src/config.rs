use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Deserializer};

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum ObjectStoreConfig {
    Local {
        path: PathBuf,
    },
    S3 {
        bucket: String,
        region: String,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        allow_http: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "d_listen")]
    pub listen_addr: String,
    pub database_url: String,
    #[serde(deserialize_with = "de_genesis")]
    pub genesis_hash: [u8; 32],
    pub rpc_url: String,
    #[serde(default = "d_threshold")]
    pub threshold_bps: u16,
    #[serde(default = "d_conflict")]
    pub conflict_threshold_bps: u16,
    #[serde(default = "d_hot_window")]
    pub hot_window_secs: u64,
    #[serde(default = "d_workers")]
    pub workers: u32,
    #[serde(default = "d_claim_batch")]
    pub claim_batch: u32,
    #[serde(default = "d_max_batch")]
    pub max_batch_items: u32,
    #[serde(default = "d_rate")]
    pub rate_limit_per_sec: u32,
    #[serde(default = "d_burst")]
    pub rate_limit_burst: u32,
    #[serde(default = "d_rotation")]
    pub min_rotation_interval_secs: u64,
    #[serde(default = "d_skew")]
    pub max_clock_skew_secs: u64,
    #[serde(default = "d_stake_poll")]
    pub stake_poll_secs: u64,
    #[serde(default = "d_prune")]
    pub prune_interval_secs: u64,
    #[serde(default = "d_db_max_connections")]
    pub db_max_connections: u32,
    #[serde(default = "d_verify_wait_ms")]
    pub verify_wait_ms: u64,
    #[serde(default = "d_upload_interval_ms")]
    pub upload_interval_ms: u64,
    pub object_store: ObjectStoreConfig,
}

fn d_listen() -> String {
    "0.0.0.0:8080".into()
}
fn d_threshold() -> u16 {
    6000
}
fn d_conflict() -> u16 {
    2000
}
fn d_hot_window() -> u64 {
    604_800
}
fn d_workers() -> u32 {
    2
}
fn d_claim_batch() -> u32 {
    512
}
fn d_max_batch() -> u32 {
    256
}
fn d_rate() -> u32 {
    50
}
fn d_burst() -> u32 {
    20_000
}
fn d_rotation() -> u64 {
    600
}
fn d_skew() -> u64 {
    300
}
fn d_stake_poll() -> u64 {
    30
}
fn d_prune() -> u64 {
    300
}
fn d_db_max_connections() -> u32 {
    16
}
fn d_verify_wait_ms() -> u64 {
    1000
}
fn d_upload_interval_ms() -> u64 {
    500
}

fn de_genesis<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let s = String::deserialize(d)?;
    let v = bs58::decode(&s)
        .into_vec()
        .map_err(|e| serde::de::Error::custom(format!("genesis_hash: invalid base58: {e}")))?;
    v.try_into()
        .map_err(|_| serde::de::Error::custom("genesis_hash: must decode to 32 bytes"))
}

impl Config {
    /// Load from a TOML file; `AFTERGLOW_DATABASE_URL` overrides `database_url`.
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        Self::load_with_env(path, std::env::var("AFTERGLOW_DATABASE_URL").ok())
    }

    pub(crate) fn load_with_env(
        path: &Path,
        database_url: Option<String>,
    ) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        if let Some(url) = database_url {
            cfg.database_url = url;
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, v) in [
            ("threshold_bps", self.threshold_bps),
            ("conflict_threshold_bps", self.conflict_threshold_bps),
        ] {
            if !(1..=10_000).contains(&v) {
                bail!("{name} must be in 1..=10000, got {v}");
            }
        }
        let nonzero: [(&str, u64); 12] = [
            ("hot_window_secs", self.hot_window_secs),
            ("workers", self.workers.into()),
            ("claim_batch", self.claim_batch.into()),
            ("max_batch_items", self.max_batch_items.into()),
            ("rate_limit_per_sec", self.rate_limit_per_sec.into()),
            ("rate_limit_burst", self.rate_limit_burst.into()),
            (
                "min_rotation_interval_secs",
                self.min_rotation_interval_secs,
            ),
            ("max_clock_skew_secs", self.max_clock_skew_secs),
            ("stake_poll_secs", self.stake_poll_secs),
            ("db_max_connections", self.db_max_connections.into()),
            ("verify_wait_ms", self.verify_wait_ms),
            ("upload_interval_ms", self.upload_interval_ms),
        ];
        for (name, v) in nonzero {
            if v == 0 {
                bail!("{name} must be > 0");
            }
        }
        if self.prune_interval_secs == 0 {
            bail!("prune_interval_secs must be > 0");
        }
        // 512 items of ~3.4 KB JSON each stay under the 2 MiB request body limit.
        if self.max_batch_items > 512 {
            bail!("max_batch_items must be <= 512");
        }
        if self.rate_limit_burst < self.max_batch_items {
            bail!(
                "rate_limit_burst ({}) must be >= max_batch_items ({})",
                self.rate_limit_burst,
                self.max_batch_items
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

    fn minimal() -> String {
        format!(
            "database_url = \"postgres://x\"\ngenesis_hash = \"{GENESIS}\"\nrpc_url = \"http://rpc\"\n[object_store]\nkind = \"local\"\npath = \"/tmp/b\"\n"
        )
    }

    fn write(s: &str) -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), s).unwrap();
        f
    }

    #[test]
    fn config_defaults_and_required() {
        let f = write(&minimal());
        let c = Config::load_with_env(f.path(), None).unwrap();
        c.validate().unwrap();
        assert_eq!(c.listen_addr, "0.0.0.0:8080");
        assert_eq!(
            c.genesis_hash,
            bs58::decode(GENESIS).into_vec().unwrap().as_slice()
        );
        assert_eq!(c.threshold_bps, 6000);
        assert_eq!(c.conflict_threshold_bps, 2000);
        assert_eq!(c.hot_window_secs, 604_800);
        assert_eq!(c.workers, 2);
        assert_eq!(c.claim_batch, 512);
        assert_eq!(c.max_batch_items, 256);
        assert_eq!(c.rate_limit_per_sec, 50);
        assert_eq!(c.rate_limit_burst, 20_000);
        assert_eq!(c.min_rotation_interval_secs, 600);
        assert_eq!(c.max_clock_skew_secs, 300);
        assert_eq!(c.stake_poll_secs, 30);
        assert_eq!(c.prune_interval_secs, 300);
        assert_eq!(c.db_max_connections, 16);
        assert_eq!(c.verify_wait_ms, 1000);
        assert_eq!(c.upload_interval_ms, 500);
        assert!(matches!(c.object_store, ObjectStoreConfig::Local { .. }));

        let missing = minimal().replace("rpc_url = \"http://rpc\"\n", "");
        assert!(Config::load_with_env(write(&missing).path(), None).is_err());
        let unknown = format!("bogus = 1\n{}", minimal());
        assert!(Config::load_with_env(write(&unknown).path(), None).is_err());
    }

    #[test]
    fn s3_store_parses() {
        let s = minimal()
            .split("[object_store]")
            .next()
            .unwrap()
            .to_string()
            + "[object_store]\nkind = \"s3\"\nbucket = \"b\"\nregion = \"us-east-1\"\n";
        let c = Config::load_with_env(write(&s).path(), None).unwrap();
        match c.object_store {
            ObjectStoreConfig::S3 {
                bucket,
                endpoint,
                allow_http,
                ..
            } => {
                assert_eq!(bucket, "b");
                assert_eq!(endpoint, None);
                assert!(!allow_http);
            }
            _ => panic!("expected s3"),
        }
    }

    #[test]
    fn validate_bounds() {
        let f = write(&minimal());
        let mut c = Config::load_with_env(f.path(), None).unwrap();
        for bad in [0u16, 10_001] {
            c.threshold_bps = bad;
            assert!(c.validate().is_err());
        }
        c.threshold_bps = 10_000;
        c.validate().unwrap();
        c.conflict_threshold_bps = 0;
        assert!(c.validate().is_err());
        c.conflict_threshold_bps = 1;
        c.max_batch_items = 513;
        assert!(c.validate().is_err());
        c.max_batch_items = 512;
        c.validate().unwrap();
        c.rate_limit_burst = 511;
        assert!(c.validate().is_err());
        c.rate_limit_burst = 512;
        c.validate().unwrap();
        c.workers = 0;
        assert!(c.validate().is_err());
        c.workers = 1;
        c.validate().unwrap();
        c.db_max_connections = 0;
        assert!(c.validate().is_err());
        c.db_max_connections = 1;
        c.validate().unwrap();
        c.verify_wait_ms = 0;
        assert!(c.validate().is_err());
        c.verify_wait_ms = 1;
        c.validate().unwrap();
        c.upload_interval_ms = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn env_overrides_database_url() {
        let f = write(&minimal());
        let c = Config::load_with_env(f.path(), Some("postgres://env".into())).unwrap();
        assert_eq!(c.database_url, "postgres://env");
    }
}
