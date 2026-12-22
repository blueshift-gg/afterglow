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
#[unsafe(no_mangle)]
#[allow(improper_ctypes_definitions)]
pub unsafe extern "C" fn _create_plugin() -> *mut dyn GeyserPlugin {
    Box::into_raw(Box::new(plugin::AfterglowPlugin::default()))
}
