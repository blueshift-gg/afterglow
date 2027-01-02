//! The settings both binaries share, and the checks on them. Each binary
//! reads its own TOML file (`/etc/afterglow/agave.toml` or
//! `/etc/afterglow/firedancer.toml`) with its own fields, through [`read`],
//! and hands the shared ones over as a [`Config`].

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use solana_pubkey::Pubkey;

/// Settings the signing loop, `status` and `check` use.
#[derive(Debug, Clone)]
pub struct Config {
    /// Afterglow coordinator base URL.
    pub coordinator: String,
    /// Vote account, base58.
    pub vote: String,
    /// Falcon-512 secret key file (public key at `<file>.pub`).
    pub falcon_key: PathBuf,
    /// Cluster genesis hash, base58. The node must agree, at startup and
    /// before each signature.
    pub genesis_hash: String,
    /// JSON-RPC URL. Agave: the operator's own node, required. Firedancer:
    /// optional, any RPC of the cluster, read only for the FalconKey alarm.
    pub rpc: Option<String>,
    /// Address for `/health` and `/metrics`.
    pub metrics_bind: SocketAddr,
}

pub fn default_metrics_bind() -> SocketAddr {
    "127.0.0.1:9464".parse().unwrap()
}

/// The validator client a binary serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Agave,
    Firedancer,
}

impl Client {
    pub fn name(self) -> &'static str {
        match self {
            Client::Agave => "agave",
            Client::Firedancer => "firedancer",
        }
    }

    /// The binary's name, `afterglow-agave` or `afterglow-firedancer`.
    pub fn binary(self) -> &'static str {
        match self {
            Client::Agave => "afterglow-agave",
            Client::Firedancer => "afterglow-firedancer",
        }
    }

    /// The config to use without `--config`: `<client>.toml` in the current
    /// directory, as `init` writes it, or else [`Client::default_config`].
    /// One that belongs to another user is not picked up: whoever can put a
    /// file in a shared directory would choose what gets signed.
    pub fn find_config(self) -> PathBuf {
        use std::os::unix::fs::MetadataExt;
        let here = PathBuf::from(format!("{}.toml", self.name()));
        let ours = std::fs::metadata(&here).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() });
        if ours {
            here
        } else {
            self.default_config().into()
        }
    }

    /// Where the service's config is.
    pub fn default_config(self) -> &'static str {
        match self {
            Client::Agave => "/etc/afterglow/agave.toml",
            Client::Firedancer => "/etc/afterglow/firedancer.toml",
        }
    }
}

/// Keys only an `afterglow-sidecar` config had.
const OLD_KEYS: [&str; 3] = ["client", "server", "fd_tap_path"];

/// Reads the config file at `path`, refusing an `afterglow-sidecar` config
/// (one with `client`, `server` or `fd_tap_path`) with a message that names
/// the binary it belongs to and what to change.
pub fn read(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if let Ok(table) = text.parse::<toml::Table>() {
        if let Some(msg) = old_config(&table) {
            anyhow::bail!("{}: {msg}", path.display());
        }
    }
    Ok(text)
}

/// Parses the config `text` read from `path`. The error names the line but
/// does not quote it: it may hold an RPC URL's API key.
pub fn parse<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T> {
    toml::from_str(text).map_err(|e| {
        let line = e
            .span()
            .map_or(0, |s| text[..s.start].matches('\n').count() + 1);
        anyhow::anyhow!("parsing {}, line {line}: {}", path.display(), e.message())
    })
}

/// What to say about an `afterglow-sidecar` config, if `table` is one.
fn old_config(table: &toml::Table) -> Option<String> {
    let old: Vec<&str> = OLD_KEYS
        .into_iter()
        .filter(|k| table.contains_key(*k))
        .collect();
    if old.is_empty() {
        return None;
    }
    let client = match table.get("client").and_then(|c| c.as_str()) {
        Some("firedancer") => Client::Firedancer,
        Some(_) => Client::Agave,
        None if table.contains_key("fd_tap_path") || table.contains_key("fd_config_path") => {
            Client::Firedancer
        }
        None => Client::Agave,
    };
    let mut fix = vec![];
    if table.contains_key("server") {
        fix.push("rename `server` to `coordinator`".to_string());
    }
    if table.contains_key("client") {
        fix.push("remove `client`".to_string());
    }
    if table.contains_key("fd_tap_path") {
        fix.push(format!(
            "remove `fd_tap_path` (the tap is always {})",
            crate::source::FD_TAP_PATH
        ));
    }
    let keys = old
        .iter()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "this is an afterglow-sidecar config ({keys}); afterglow-sidecar is now two binaries, and \
         this config is for {bin}: {fix}, and run `{bin} --config {dest}` (see \
         packaging/config/{name}.toml.example)",
        bin = client.binary(),
        fix = fix.join(", "),
        dest = client.default_config(),
        name = client.name(),
    ))
}

impl Config {
    /// Checks what a config file's types cannot: the vote and genesis hash
    /// parse, and the coordinator is an http(s) URL.
    pub fn validate(self) -> Result<Self> {
        self.vote_pubkey()?;
        parse_hash(&self.genesis_hash)?;
        // Otherwise every post fails as if the coordinator were down, while the
        // high-water mark keeps advancing. "host:port" parses, as a scheme.
        let coordinator = reqwest::Url::parse(&self.coordinator).ok();
        anyhow::ensure!(
            coordinator.is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host()),
            "coordinator {:?} is not an http(s) URL",
            self.coordinator
        );
        Ok(self)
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
pub fn test_config(falcon_key: &Path, vote: &Pubkey, rpc: Option<&str>) -> Config {
    Config {
        coordinator: "http://c".into(),
        vote: vote.to_string(),
        falcon_key: falcon_key.into(),
        genesis_hash: "11111111111111111111111111111111".into(),
        rpc: rpc.map(Into::into),
        metrics_bind: default_metrics_bind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sidecar.toml");
        std::fs::write(&p, body).unwrap();
        (dir, p)
    }

    const BASE: &str = "vote = \"Vote111111111111111111111111111111111111111\"\nfalcon_key = \"/k\"\ngenesis_hash = \"11111111111111111111111111111111\"\n";

    /// An `afterglow-sidecar` config is refused, naming the binary it is
    /// for and what to change; a new config reads.
    #[test]
    fn old_sidecar_config_names_the_right_binary() {
        for (body, bin, says) in [
            (
                "coordinator = \"http://c\"\nrpc = \"http://r\"\nclient = \"agave\"\n",
                "afterglow-agave",
                vec!["remove `client`", "/etc/afterglow/agave.toml"],
            ),
            (
                "server = \"http://c\"\nrpc = \"http://r\"\n",
                "afterglow-agave",
                vec!["rename `server` to `coordinator`"],
            ),
            (
                "coordinator = \"http://c\"\nclient = \"firedancer\"\nfd_tap_path = \"/t\"\nfd_config_path = \"/c\"\n",
                "afterglow-firedancer",
                vec![
                    "remove `client`",
                    "remove `fd_tap_path` (the tap is always /usr/local/libexec/afterglow/afterglow-fd-tap)",
                    "/etc/afterglow/firedancer.toml",
                ],
            ),
            (
                "server = \"http://c\"\nfd_config_path = \"/c\"\nfd_tap_path = \"/t\"\n",
                "afterglow-firedancer",
                vec!["rename `server`"],
            ),
        ] {
            let (_dir, p) = write(&format!("{BASE}{body}"));
            let e = format!("{:#}", read(&p).unwrap_err());
            assert!(e.contains("afterglow-sidecar config"), "{e}");
            assert!(e.contains(&format!("this config is for {bin}")), "{e}");
            for s in says {
                assert!(e.contains(s), "{s:?} in {e}");
            }
        }
        let (_dir, p) = write(&format!("{BASE}coordinator = \"http://c\"\n"));
        assert!(read(&p).is_ok());
    }

    #[test]
    fn validate_checks_vote_hash_and_coordinator() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("k");
        let good = test_config(&k, &Pubkey::new_unique(), None);
        assert!(good.clone().validate().is_ok());
        let mut c = good.clone();
        c.vote = "x".into();
        assert!(c.validate().is_err(), "bad vote");
        let mut c = good.clone();
        c.genesis_hash = "x".into();
        assert!(c.validate().is_err(), "bad hash");
        let mut c = good;
        c.coordinator = "localhost:8080".into();
        assert!(c.validate().is_err(), "coordinator without a scheme");
    }
}
