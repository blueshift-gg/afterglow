//! `setup_logger` routes the plugin's log records to the host's logger.
//! Its own test binary: `log::set_logger` is process-global and one-shot.

use std::sync::Mutex;

use afterglow_core::keyfile;
use afterglow_plugin::plugin::AfterglowPlugin;
use agave_geyser_plugin_interface::geyser_plugin_interface::GeyserPlugin;
use serde_json::json;

#[derive(Default)]
struct Capture(Mutex<Vec<String>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", r.level(), r.args()));
    }
    fn flush(&self) {}
}

#[test]
fn setup_logger_routes_plugin_logs_to_host_logger() {
    let capture: &'static Capture = Box::leak(Box::default());

    let p = AfterglowPlugin::default();
    p.setup_logger(capture, log::LevelFilter::Info).unwrap();
    // A second call (reload into a library that was not unmapped) still succeeds.
    p.setup_logger(capture, log::LevelFilter::Info).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("afterglow.key");
    keyfile::generate(&key).unwrap();
    let cfg = dir.path().join("config.json");
    std::fs::write(
        &cfg,
        serde_json::to_vec(&json!({
            "libpath": "/nonexistent/libafterglow_plugin.so",
            "aggregator_url": "http://user:hunter2@127.0.0.1:1",
            "key_file": key,
            "genesis_hash": bs58::encode([9u8; 32]).into_string(),
            "identity": bs58::encode([7u8; 32]).into_string(),
        }))
        .unwrap(),
    )
    .unwrap();

    let mut p = p;
    p.on_load(cfg.to_str().unwrap(), false).unwrap();
    p.on_unload();

    let lines = capture.0.lock().unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("INFO afterglow: loaded (aggregator http://127.0.0.1:1,")),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|l| l.contains("hunter2")), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("INFO afterglow: unloaded")),
        "{lines:?}"
    );
}
