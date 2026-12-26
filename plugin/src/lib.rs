//! Afterglow geyser plugin.
//!
//! Pairs each rooted (finalized) bank with its block footer and forwards it,
//! in slot order, as an 89-byte [`afterglow_core::checkpoint::FinalizedFooter`]
//! frame to the local sidecar over a Unix socket. It holds no keys, does no
//! network I/O and never blocks the validator: callbacks only `try_send`
//! onto a bounded channel and count drops.

// Exactly one `agave-*` feature selects the geyser interface crate, aliased
// to `agave_geyser_plugin_interface` (a crate-root `extern crate` joins the
// extern prelude, so the rest of the crate uses the usual name).
#[cfg(not(any(feature = "agave-4-4", feature = "agave-4-5", feature = "agave-5-0")))]
compile_error!(
    "enable exactly one of the features agave-4-4, agave-4-5 (default), agave-5-0; \
     for a non-default one use `--no-default-features --features agave-4-4`"
);
#[cfg(any(
    all(feature = "agave-4-4", feature = "agave-4-5"),
    all(feature = "agave-4-4", feature = "agave-5-0"),
    all(feature = "agave-4-5", feature = "agave-5-0"),
))]
compile_error!(
    "more than one agave-* feature is enabled; the default is agave-4-5, so pick \
     another with `--no-default-features --features agave-4-4` (or agave-5-0)"
);

#[cfg(all(
    feature = "agave-4-4",
    not(feature = "agave-4-5"),
    not(feature = "agave-5-0")
))]
extern crate agp5 as agave_geyser_plugin_interface;
#[cfg(all(
    feature = "agave-4-5",
    not(feature = "agave-4-4"),
    not(feature = "agave-5-0")
))]
extern crate agp6 as agave_geyser_plugin_interface;
#[cfg(all(
    feature = "agave-5-0",
    not(feature = "agave-4-4"),
    not(feature = "agave-4-5")
))]
extern crate agp8 as agave_geyser_plugin_interface;

/// The `agave-geyser-plugin-interface` version this build links against.
#[cfg(feature = "agave-4-4")]
pub const GEYSER_INTERFACE_VERSION: &str = "5.0.0";
/// The `agave-geyser-plugin-interface` version this build links against.
#[cfg(all(feature = "agave-4-5", not(feature = "agave-4-4")))]
pub const GEYSER_INTERFACE_VERSION: &str = "6.0.0";
/// The `agave-geyser-plugin-interface` version this build links against.
#[cfg(all(
    feature = "agave-5-0",
    not(feature = "agave-4-4"),
    not(feature = "agave-4-5")
))]
pub const GEYSER_INTERFACE_VERSION: &str = "8.0.0";

/// The Agave release line that interface belongs to.
#[cfg(feature = "agave-4-4")]
pub const AGAVE_RELEASE: &str = "4.4";
/// The Agave release line that interface belongs to.
#[cfg(all(feature = "agave-4-5", not(feature = "agave-4-4")))]
pub const AGAVE_RELEASE: &str = "4.5";
/// The Agave release line that interface belongs to.
#[cfg(all(
    feature = "agave-5-0",
    not(feature = "agave-4-4"),
    not(feature = "agave-4-5")
))]
pub const AGAVE_RELEASE: &str = "5.0";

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

#[cfg(test)]
mod tests {
    #[test]
    fn interface_version_matches_feature() {
        let expected = if cfg!(feature = "agave-4-4") {
            ("5.0.0", "4.4")
        } else if cfg!(feature = "agave-5-0") {
            ("8.0.0", "5.0")
        } else {
            ("6.0.0", "4.5")
        };
        assert_eq!(
            (super::GEYSER_INTERFACE_VERSION, super::AGAVE_RELEASE),
            expected
        );
    }
}
