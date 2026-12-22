//! End to end: real plugin `Sender` -> HTTP server -> workers -> bundle -> offline verify.
//! Kept in its own binary so the process-global metrics recorder only sees this flow.

mod common;
use common::{EPOCH_LEN, GENESIS, config};

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use afterglow_aggregator::serve_with_pool;
use afterglow_core::api::{
    AttestationWire, PATH_REGISTRATIONS, RegistrationRequest, RegistryResponse, SlotStatusResponse,
    StakesResponse,
};
use afterglow_core::bundle::{Bundle, verify_bundle};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::message::Attestation;
use afterglow_core::registration::Registration;
use afterglow_core::token::ApiToken;
use afterglow_plugin::sender::{Sender, SenderConfig};
use mockito::{Matcher, Server, ServerGuard};
use object_store::{ObjectStore, ObjectStoreExt, memory::InMemory};
use serde_json::json;
use sha2::{Digest, Sha256};
use solana_keypair::Keypair;
use solana_signer::Signer;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

const EPOCH: u64 = 10;

async fn mock_method(server: &mut ServerGuard, method: &str, result: serde_json::Value) {
    server
        .mock("POST", "/")
        .match_body(Matcher::PartialJson(json!({ "method": method })))
        .with_header("content-type", "application/json")
        .with_body(json!({"jsonrpc":"2.0","id":1,"result":result}).to_string())
        .create_async()
        .await;
}

async fn mock_chain(server: &mut ServerGuard, genesis: [u8; 32], identities: &[[u8; 32]]) {
    mock_method(
        server,
        "getGenesisHash",
        json!(bs58::encode(genesis).into_string()),
    )
    .await;
    mock_method(
        server,
        "getEpochSchedule",
        json!({
            "slotsPerEpoch": EPOCH_LEN, "leaderScheduleSlotOffset": EPOCH_LEN,
            "warmup": false, "firstNormalEpoch": 0, "firstNormalSlot": 0
        }),
    )
    .await;
    mock_method(
        server,
        "getEpochInfo",
        json!({"epoch": EPOCH, "absoluteSlot": EPOCH * EPOCH_LEN + 5, "slotIndex": 5, "slotsInEpoch": EPOCH_LEN}),
    )
    .await;
    let current: Vec<_> = identities
        .iter()
        .map(|id| json!({"nodePubkey": bs58::encode(id).into_string(), "activatedStake": 25u64, "votePubkey": "v"}))
        .collect();
    mock_method(
        server,
        "getVoteAccounts",
        json!({"current": current, "delinquent": []}),
    )
    .await;
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn genesis_mismatch_refuses_to_start(db: PgPool) {
    let mut rpc = Server::new_async().await;
    mock_chain(&mut rpc, [7; 32], &[]).await;
    let mut cfg = config();
    cfg.rpc_url = rpc.url();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let Err(err) = serve_with_pool(cfg, db, listener, store, CancellationToken::new()).await else {
        panic!("must refuse to start");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&bs58::encode([7u8; 32]).into_string()),
        "{msg}"
    );
    assert!(msg.contains(&bs58::encode(GENESIS).into_string()), "{msg}");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn hot_window_shorter_than_acceptance_refuses_to_start(db: PgPool) {
    let mut rpc = Server::new_async().await;
    mock_chain(&mut rpc, GENESIS, &[]).await;
    let mut cfg = config();
    cfg.rpc_url = rpc.url();
    // Three epochs of 432,000 slots at 400 ms, plus one day: 518,400 + 86,400.
    let min = 604_800u64;
    cfg.hot_window_secs = min - 1;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let shutdown = CancellationToken::new();
    match serve_with_pool(cfg, db, listener, store, shutdown.clone()).await {
        Ok(_) => {
            shutdown.cancel();
            panic!("must refuse to start");
        }
        Err(err) => {
            let msg = format!("{err:#}");
            assert!(msg.contains("hot_window_secs"), "{msg}");
            assert!(msg.contains(&(min - 1).to_string()), "{msg}");
            assert!(msg.contains(&min.to_string()), "{msg}");
        }
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn e2e_plugin_to_bundle(db: PgPool) {
    let kps: Vec<Keypair> = (0..4).map(|_| Keypair::new()).collect();
    let ids: Vec<[u8; 32]> = kps.iter().map(|k| k.pubkey().to_bytes()).collect();
    let mut rpc = Server::new_async().await;
    mock_chain(&mut rpc, GENESIS, &ids).await;

    let mut cfg = config();
    cfg.rpc_url = rpc.url();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let shutdown = CancellationToken::new();
    let handle = serve_with_pool(cfg, db, listener, store.clone(), shutdown.clone())
        .await
        .unwrap();

    let http = reqwest::Client::new();
    let keys: Vec<AttestationSigner> = (0..4u8)
        .map(|i| AttestationSigner::from_seed([i + 1; 32]))
        .collect();
    for (i, (kp, key)) in kps.iter().zip(&keys).enumerate() {
        let reg = Registration {
            genesis_hash: GENESIS,
            identity: kp.pubkey().to_bytes(),
            mldsa44_public_key: key.public_key(),
            api_token_sha256: ApiToken::from_seed(&[i as u8 + 1; 32]).sha256(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        let message = reg.to_message();
        let om = solana_offchain_message::OffchainMessage::new(0, message.as_bytes()).unwrap();
        let sig: [u8; 64] = om.sign(kp).unwrap().into();
        let body = RegistrationRequest {
            message,
            identity_signature: sig,
            mldsa44_public_key: key.public_key(),
        };
        let r = http
            .post(format!("{base}{PATH_REGISTRATIONS}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }

    let slot = EPOCH * EPOCH_LEN + 1;
    let a = Attestation {
        slot,
        block_id: [0xA1; 32],
        bank_hash: [0xA2; 32],
    };
    let mut senders = Vec::new();
    for i in 0..3 {
        let s = Sender::spawn(SenderConfig::new(
            base.clone(),
            ids[i],
            ApiToken::from_seed(&[i as u8 + 1; 32]),
        ))
        .unwrap();
        s.submit(AttestationWire::new(&a, &keys[i].sign(&a, &GENESIS)));
        senders.push(s);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let resp = http
            .get(format!("{base}/v1/slots/{slot}"))
            .send()
            .await
            .unwrap();
        let ok = resp.status().is_success();
        let text = resp.text().await.unwrap();
        // Before the first attestation is verified the slot is unknown (an error body).
        if ok {
            let r: SlotStatusResponse = serde_json::from_str(&text).unwrap();
            if r.status == "finalized" {
                break r;
            }
        }
        assert!(Instant::now() < deadline, "not finalized: {text}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(status.epoch, EPOCH);

    let bytes = http
        .get(format!("{base}/v1/slots/{slot}/bundle"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let bundle = Bundle::decode(&bytes).unwrap();
    let reg: RegistryResponse = http
        .get(format!("{base}/v1/epochs/{EPOCH}/registry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stakes: StakesResponse = http
        .get(format!("{base}/v1/epochs/{EPOCH}/stakes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bundle.genesis_hash, GENESIS);
    assert_eq!(bundle.epoch, EPOCH);
    let entries: Vec<_> = reg.entries.iter().map(|e| e.to_entry()).collect();
    let map: HashMap<[u8; 32], u64> = stakes
        .stakes
        .iter()
        .map(|e| (e.identity, e.stake))
        .collect();
    assert_eq!(
        verify_bundle(&bundle, &entries, &map, stakes.total_stake, 6000),
        Ok(75)
    );

    // The uploader spawned by serve moves the bundle into the store; the
    // endpoint keeps serving identical bytes.
    let key = afterglow_aggregator::blobs::bundle_key(slot, &Sha256::digest(&bytes).into());
    let deadline = Instant::now() + Duration::from_secs(10);
    let uploaded = loop {
        match store.get(&key).await {
            Ok(r) => break r.bytes().await.unwrap(),
            Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => panic!("{e}"),
        }
        assert!(Instant::now() < deadline, "bundle not uploaded");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(uploaded, bytes);
    let again = http
        .get(format!("{base}/v1/slots/{slot}/bundle"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(again, bytes);

    let metrics = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("afterglow_slots_finalized_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("afterglow_attestations_enqueued_total 3"),
        "{metrics}"
    );
    assert!(
        metrics.contains("afterglow_bundle_uploads_total{result=\"created\"} 1"),
        "{metrics}"
    );

    for s in senders {
        tokio::task::spawn_blocking(move || s.shutdown(Duration::from_secs(2)))
            .await
            .unwrap();
    }
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("graceful shutdown within 10s")
        .unwrap()
        .unwrap();
}
