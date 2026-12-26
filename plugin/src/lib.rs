//! Afterglow geyser plugin.
//!
//! Pairs each rooted (finalized) bank with its block footer and forwards it,
//! in slot order, as an 89-byte [`afterglow_core::checkpoint::FinalizedFooter`]
//! frame to the local sidecar over a Unix socket. It holds no keys, does no
//! network I/O and never blocks the validator: callbacks only `try_send`
//! onto a bounded channel and count drops.

pub mod config;
pub mod pairing;
pub mod plugin;
pub mod sender;

use agave_geyser_plugin_interface::geyser_plugin_interface::GeyserPlugin;

/// Entry point the validator's plugin manager resolves with `dlsym`.
///
/// # Safety
/// Called by the validator. The returned pointer owns a boxed plugin; the
/// caller reconstructs it with `Box::from_raw` and drops it after `on_unload`.
#[no_mangle]
#[allow(improper_ctypes_definitions)]
pub unsafe extern "C" fn _create_plugin() -> *mut dyn GeyserPlugin {
    Box::into_raw(Box::new(plugin::AfterglowPlugin::default()))
}
