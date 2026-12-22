//! Runs the real binary and checks that SIGTERM shuts it down cleanly.
#![cfg(unix)]

mod common;
use common::{EPOCH_LEN, GENESIS};

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mockito::{Matcher, Server};
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn sigterm_shuts_down_cleanly(db: PgPool) {
    let mut rpc = Server::new_async().await;
    for (method, result) in [
        ("getGenesisHash", json!(bs58::encode(GENESIS).into_string())),
        (
            "getEpochSchedule",
            json!({"slotsPerEpoch": EPOCH_LEN, "leaderScheduleSlotOffset": EPOCH_LEN,
                   "warmup": false, "firstNormalEpoch": 0, "firstNormalSlot": 0}),
        ),
        (
            "getEpochInfo",
            json!({"epoch": 10, "absoluteSlot": 10 * EPOCH_LEN + 5}),
        ),
        (
            "getVoteAccounts",
            json!({"current": [{"nodePubkey": bs58::encode([1u8; 32]).into_string(),
                                "activatedStake": 10u64, "votePubkey": "v"}],
                   "delinquent": []}),
        ),
    ] {
        rpc.mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({ "method": method })))
            .with_header("content-type", "application/json")
            .with_body(json!({"jsonrpc":"2.0","id":1,"result":result}).to_string())
            .create_async()
            .await;
    }

    // The sqlx-created test database, addressed by name on the same server.
    let base = std::env::var("DATABASE_URL").unwrap();
    let dbname = db.connect_options().get_database().unwrap().to_string();
    let (head, _) = base.rsplit_once('/').unwrap();
    let db_url = format!("{head}/{dbname}");

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("aggregator.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "listen_addr = \"127.0.0.1:{port}\"\ndatabase_url = \"{db_url}\"\n\
             genesis_hash = \"{}\"\nrpc_url = \"{}\"\n\
             [object_store]\nkind = \"local\"\npath = \"{}\"\n",
            bs58::encode(GENESIS).into_string(),
            rpc.url(),
            dir.path().join("bundles").display(),
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_afterglow-aggregator"))
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("AFTERGLOW_DATABASE_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let http = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(r) = http
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .await
            && r.status().is_success()
        {
            break;
        }
        if let Some(st) = child.try_wait().unwrap() {
            panic!("binary exited early: {st}");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("healthz did not become ready within 20s");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // SAFETY: plain kill(2) on our own child's pid.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0);
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("did not exit within 15s of SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(status.success(), "exit status {status}");
}
