//! Plugin JSON config, as passed to the validator with `--geyser-plugin-config`.

use std::path::{Path, PathBuf};

use agave_geyser_plugin_interface::geyser_plugin_interface::GeyserPluginError;
use serde::Deserialize;

/// Default capacity of the callback -> worker event channel.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 16_384;

/// `None` optional fields fall back to the `PairingConfig` / `SenderConfig` defaults.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// Required by the validator's plugin loader; unused by the plugin itself.
    pub libpath: String,
    /// Optional plugin name read by Agave's plugin host; unused by the plugin.
    #[serde(default)]
    pub name: Option<String>,
    pub aggregator_url: String,
    pub key_file: PathBuf,
    /// base58
    pub genesis_hash: String,
    /// base58 validator identity pubkey
    pub identity: String,
    #[serde(default)]
    pub pair_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_tracked_slots: Option<usize>,
    #[serde(default)]
    pub max_batch: Option<usize>,
    #[serde(default)]
    pub flush_interval_ms: Option<u64>,
    #[serde(default)]
    pub max_queued_attestations: Option<usize>,
    /// Default 16_384.
    #[serde(default)]
    pub event_channel_capacity: Option<usize>,
}

pub fn load(path: &Path) -> Result<PluginConfig, GeyserPluginError> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| GeyserPluginError::ConfigFileReadError {
        msg: format!("{}: {e}", path.display()),
    })
}
