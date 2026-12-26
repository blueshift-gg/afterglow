//! Plugin JSON config, as passed to the validator with `--geyser-plugin-config`:
//!
//! ```json
//! { "libpath": "/opt/afterglow/libafterglow_plugin.so",
//!   "socket": "/run/afterglow/footers.sock",
//!   "max_queue": 4096 }
//! ```

use std::path::{Path, PathBuf};

use agave_geyser_plugin_interface::geyser_plugin_interface::GeyserPluginError;
use serde::Deserialize;

pub const DEFAULT_SOCKET: &str = "/run/afterglow/footers.sock";
pub const DEFAULT_MAX_QUEUE: usize = 4096;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// Required by the validator's plugin loader; unused by the plugin itself.
    pub libpath: String,
    /// Optional plugin name read by Agave's plugin host; unused by the plugin.
    #[serde(default)]
    pub name: Option<String>,
    /// Unix socket the sidecar listens on.
    #[serde(default = "default_socket")]
    pub socket: PathBuf,
    /// Capacity of each bounded queue (callback events, outgoing frames).
    /// When full, new items are dropped and counted.
    #[serde(default = "default_max_queue")]
    pub max_queue: usize,
}

fn default_socket() -> PathBuf {
    PathBuf::from(DEFAULT_SOCKET)
}

fn default_max_queue() -> usize {
    DEFAULT_MAX_QUEUE
}

impl PluginConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if cfg.socket.as_os_str().is_empty() {
            return Err("socket must not be empty".into());
        }
        if cfg.max_queue == 0 {
            return Err("max_queue must be at least 1".into());
        }
        Ok(cfg)
    }
}

pub fn load(path: &Path) -> Result<PluginConfig, GeyserPluginError> {
    let bytes = std::fs::read(path)?;
    PluginConfig::parse(&bytes).map_err(|msg| GeyserPluginError::ConfigFileReadError {
        msg: format!("{}: {msg}", path.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let c = PluginConfig::parse(
            br#"{"libpath":"/x.so","socket":"/tmp/f.sock","max_queue":16,"name":"afterglow"}"#,
        )
        .unwrap();
        assert_eq!(c.socket, PathBuf::from("/tmp/f.sock"));
        assert_eq!(c.max_queue, 16);
    }

    #[test]
    fn defaults() {
        let c = PluginConfig::parse(br#"{"libpath":"/x.so"}"#).unwrap();
        assert_eq!(c.socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(c.max_queue, DEFAULT_MAX_QUEUE);
    }

    #[test]
    fn rejects_bad_config() {
        for bad in [
            &br#"{"libpath":"/x.so","max_queue":0}"#[..],
            br#"{"libpath":"/x.so","socket":""}"#,
            br#"{"libpath":"/x.so","aggregator_url":"http://x"}"#,
            br#"{"socket":"/s"}"#,
        ] {
            assert!(
                PluginConfig::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
