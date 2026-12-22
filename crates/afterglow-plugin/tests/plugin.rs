use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use afterglow_core::{
    api::{AttestationBatch, PATH_ATTESTATIONS},
    crypto::{AttestationSigner, verify_attestation},
    keyfile,
};
use afterglow_plugin::plugin::AfterglowPlugin;
use agave_geyser_plugin_interface::{
    block_footer::{BlockFinalizationCert, BlockFooterV1, VersionedBlockFooter, VotesAggregate},
    geyser_plugin_interface::{
        GeyserPlugin, GeyserPluginError, ReplicaBlockFooterInfo, ReplicaBlockFooterInfoVersions,
        Result, SlotStatus,
    },
};
use mockito::Server;
use serde_json::{Value, json};
use solana_bls_signatures::SignatureCompressed;
use solana_hash::Hash;

const GENESIS: [u8; 32] = [9; 32];
const IDENTITY: [u8; 32] = [7; 32];

fn b58(b: &[u8; 32]) -> String {
    bs58::encode(b).into_string()
}

struct Fixture {
    _dir: tempfile::TempDir,
    config_path: PathBuf,
    key_path: PathBuf,
}

fn base_config(url: &str, key_path: &Path) -> Value {
    json!({
        "libpath": "/nonexistent/libafterglow_plugin.dylib",
        "aggregator_url": url,
        "key_file": key_path,
        "genesis_hash": b58(&GENESIS),
        "identity": b58(&IDENTITY),
    })
}

fn fixture(url: &str, edit: impl FnOnce(&mut Value)) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("afterglow.key");
    keyfile::generate(&key_path).unwrap();
    let mut cfg = base_config(url, &key_path);
    edit(&mut cfg);
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    Fixture {
        _dir: dir,
        config_path,
        key_path,
    }
}

fn footer(
    p: &AfterglowPlugin,
    slot: u64,
    bank_id: u64,
    bank_hash: [u8; 32],
    cert: Option<(u64, [u8; 32])>,
) -> Result<()> {
    let block_final_cert = cert.map(|(s, b)| BlockFinalizationCert {
        slot: s,
        block_id: Hash::new_from_array(b),
        final_aggregate: VotesAggregate {
            signature: SignatureCompressed([0; 96]),
            bitmap: &[],
        },
        notar_aggregate: None,
    });
    let vf = VersionedBlockFooter::V1(BlockFooterV1 {
        bank_hash: Hash::new_from_array(bank_hash),
        block_producer_time_nanos: 0,
        block_user_agent: &[],
        block_final_cert,
        skip_reward_cert: None,
        notar_reward_cert: None,
    });
    let info = ReplicaBlockFooterInfo {
        slot,
        block_footer: &vf,
    };
    p.notify_block_footer(ReplicaBlockFooterInfoVersions::V0_0_2(&info), bank_id)
}

#[test]
fn name_and_notification_flags() {
    let p = AfterglowPlugin::default();
    assert_eq!(p.name(), "afterglow");
    assert!(p.block_footer_notifications_enabled());
    assert!(!p.account_data_notifications_enabled());
    assert!(!p.account_data_snapshot_notifications_enabled());
    assert!(!p.transaction_notifications_enabled());
    assert!(!p.entry_notifications_enabled());
}

#[test]
fn callbacks_before_load_are_noops() {
    let p = AfterglowPlugin::default();
    footer(&p, 1, 1, [1; 32], None).unwrap();
    p.update_bank_status(1, None, &SlotStatus::Rooted, 1)
        .unwrap();
    assert_eq!(p.dropped_events(), 0);
}

#[test]
fn config_rejects_unknown_field() {
    let f = fixture("http://127.0.0.1:1", |c| {
        c["bogus"] = json!(1);
    });
    let mut p = AfterglowPlugin::default();
    assert!(p.on_load(f.config_path.to_str().unwrap(), false).is_err());
}

#[test]
fn config_accepts_agave_name_field() {
    let f = fixture("http://127.0.0.1:1", |c| {
        c["name"] = json!("afterglow");
    });
    let mut p = AfterglowPlugin::default();
    p.on_load(f.config_path.to_str().unwrap(), false).unwrap();
    p.on_unload();
}

fn load_err(edit: impl FnOnce(&mut Value)) -> String {
    let f = fixture("http://127.0.0.1:1", edit);
    let mut p = AfterglowPlugin::default();
    match p.on_load(f.config_path.to_str().unwrap(), false) {
        Err(e @ GeyserPluginError::ConfigFileReadError { .. }) => e.to_string(),
        other => panic!("expected ConfigFileReadError, got {other:?}"),
    }
}

#[test]
fn config_rejects_small_max_tracked_slots() {
    for n in [0, 10, 63] {
        let e = load_err(|c| c["max_tracked_slots"] = json!(n));
        assert!(e.contains("max_tracked_slots must be at least 64"), "{e}");
    }
    let f = fixture("http://127.0.0.1:1", |c| c["max_tracked_slots"] = json!(64));
    let mut p = AfterglowPlugin::default();
    p.on_load(f.config_path.to_str().unwrap(), false).unwrap();
    p.on_unload();
}

#[test]
fn config_rejects_zero_limits() {
    for key in [
        "pair_timeout_ms",
        "max_batch",
        "flush_interval_ms",
        "max_queued_attestations",
        "event_channel_capacity",
    ] {
        let e = load_err(|c| c[key] = json!(0));
        assert!(e.contains(&format!("{key} must be greater than 0")), "{e}");
    }
}

#[test]
fn config_missing_key_file_errors() {
    let f = fixture("http://127.0.0.1:1", |c| {
        c["key_file"] = json!("/nonexistent/afterglow.key");
    });
    let mut p = AfterglowPlugin::default();
    assert!(p.on_load(f.config_path.to_str().unwrap(), false).is_err());
}

#[test]
fn config_rejects_bad_base58() {
    let f = fixture("http://127.0.0.1:1", |c| {
        c["genesis_hash"] = json!("not-base58!");
    });
    let mut p = AfterglowPlugin::default();
    assert!(p.on_load(f.config_path.to_str().unwrap(), false).is_err());
}

#[test]
fn config_rejects_insecure_key_file() {
    let f = fixture("http://127.0.0.1:1", |_| {});
    std::fs::set_permissions(&f.key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut p = AfterglowPlugin::default();
    assert!(p.on_load(f.config_path.to_str().unwrap(), false).is_err());
}

#[test]
fn end_to_end_footer_root_cert_posts_signed_attestation() {
    let mut server = Server::new();
    let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let captured = bodies.clone();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .match_request(move |r| {
            captured.lock().unwrap().push(r.body().unwrap().clone());
            true
        })
        .with_status(200)
        .with_body(r#"{"queued":1}"#)
        .expect(1)
        .create();

    let f = fixture(&server.url(), |_| {});
    let seed = keyfile::load(&f.key_path).unwrap();
    let pk = AttestationSigner::from_seed(seed).public_key();

    let mut p = AfterglowPlugin::default();
    p.on_load(f.config_path.to_str().unwrap(), false).unwrap();

    let h = [0x11; 32];
    let b = [0x22; 32];
    footer(&p, 10, 1, h, None).unwrap();
    p.update_bank_status(10, Some(9), &SlotStatus::Rooted, 1)
        .unwrap();
    footer(&p, 12, 2, [0x33; 32], Some((10, b))).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !m.matched() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    p.on_unload();
    m.assert();
    assert_eq!(p.dropped_events(), 0);

    let bodies = bodies.lock().unwrap();
    assert_eq!(bodies.len(), 1);
    let batch: AttestationBatch = serde_json::from_slice(&bodies[0]).unwrap();
    assert_eq!(batch.identity, IDENTITY);
    assert_eq!(batch.attestations.len(), 1);
    let (a, sig) = batch.attestations[0].decode().unwrap();
    assert_eq!(a.slot, 10);
    assert_eq!(a.block_id, b);
    assert_eq!(a.bank_hash, h);
    assert!(verify_attestation(&pk, &a, &GENESIS, &sig));
}

#[test]
fn unload_and_reload() {
    // Nothing listens on port 1: the sender is retrying when we unload.
    let f = fixture("http://127.0.0.1:1", |_| {});
    let mut p = AfterglowPlugin::default();
    p.on_load(f.config_path.to_str().unwrap(), false).unwrap();
    footer(&p, 10, 1, [1; 32], None).unwrap();
    p.update_bank_status(10, None, &SlotStatus::Rooted, 1)
        .unwrap();
    footer(&p, 11, 2, [2; 32], Some((10, [3; 32]))).unwrap();
    std::thread::sleep(Duration::from_millis(600));

    let t = Instant::now();
    p.on_unload();
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());

    // Idempotent, and callbacks after unload are no-ops.
    p.on_unload();
    footer(&p, 20, 3, [1; 32], None).unwrap();

    p.on_load(f.config_path.to_str().unwrap(), true).unwrap();
    footer(&p, 21, 4, [1; 32], None).unwrap();
    let t = Instant::now();
    p.on_unload();
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
}

#[test]
fn callbacks_never_block_when_channel_full() {
    let f = fixture("http://127.0.0.1:1", |c| {
        c["event_channel_capacity"] = json!(1);
    });
    let mut p = AfterglowPlugin::default();
    p.on_load(f.config_path.to_str().unwrap(), false).unwrap();

    let t = Instant::now();
    for i in 0..10_000u64 {
        footer(&p, i, i, [1; 32], None).unwrap();
    }
    let elapsed = t.elapsed();
    p.on_unload();
    assert!(elapsed < Duration::from_millis(100), "{elapsed:?}");
    assert!(p.dropped_events() > 0);
}
