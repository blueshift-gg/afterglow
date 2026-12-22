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

/// Smallest accepted `max_tracked_slots`.
pub const MIN_TRACKED_SLOTS: usize = 64;

pub fn load(path: &Path) -> Result<PluginConfig, GeyserPluginError> {
    let bytes = std::fs::read(path)?;
    let cfg: PluginConfig =
        serde_json::from_slice(&bytes).map_err(|e| GeyserPluginError::ConfigFileReadError {
            msg: format!("{}: {e}", path.display()),
        })?;
    cfg.validate()
        .map_err(|msg| GeyserPluginError::ConfigFileReadError {
            msg: format!("{}: {msg}", path.display()),
        })?;
    Ok(cfg)
}

impl PluginConfig {
    /// Range checks on the optional limits.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(n) = self.max_tracked_slots
            && n < MIN_TRACKED_SLOTS
        {
            return Err(format!(
                "max_tracked_slots must be at least {MIN_TRACKED_SLOTS}, got {n}"
            ));
        }
        let positive = [
            ("pair_timeout_ms", self.pair_timeout_ms.map(|v| v as u128)),
            ("max_batch", self.max_batch.map(|v| v as u128)),
            (
                "flush_interval_ms",
                self.flush_interval_ms.map(|v| v as u128),
            ),
            (
                "max_queued_attestations",
                self.max_queued_attestations.map(|v| v as u128),
            ),
            (
                "event_channel_capacity",
                self.event_channel_capacity.map(|v| v as u128),
            ),
        ];
        for (name, v) in positive {
            if v == Some(0) {
                return Err(format!("{name} must be greater than 0"));
            }
        }
        Ok(())
    }
}
