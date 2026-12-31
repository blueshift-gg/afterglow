//! Test helpers: a local axum server standing in for the Afterglow coordinator
//! or a JSON-RPC node.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use axum::{routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use solana_slot_hashes::SlotHashes;

/// Serve `router` on an ephemeral localhost port; returns its base URL.
pub async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

/// Poll `cond` every 10 ms until it holds; panics after 10 s.
pub async fn wait_until<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A mock JSON-RPC node on cluster `genesis`. Its finalized `SlotHashes`
/// holds every slot up to `tip` (at most 512, newest first) except those in
/// `missing`, with bank hash `hash(slot)`. `getBlocks` at `finalized` lists
/// the same slots up to `rooted` (all of them while `rooted` is `u64::MAX`).
pub struct Node {
    pub genesis: std::sync::Mutex<[u8; 32]>,
    pub tip: AtomicU64,
    pub missing: std::sync::Mutex<Vec<u64>>,
    pub hash: fn(u64) -> [u8; 32],
    pub rooted: AtomicU64,
    /// `getAccountInfo` answers with an RPC error while set.
    pub fail_poll: AtomicBool,
    /// 0: `getBlocks` answers normally; 1: an RPC error; 2: `[]`.
    pub blocks: AtomicU8,
    /// `getAccountInfo` calls answered (failed ones included).
    pub polls: AtomicU64,
    pub block_calls: AtomicU64,
}

impl Node {
    pub fn new(genesis: [u8; 32], tip: u64, hash: fn(u64) -> [u8; 32]) -> Arc<Self> {
        Arc::new(Node {
            genesis: std::sync::Mutex::new(genesis),
            tip: AtomicU64::new(tip),
            missing: std::sync::Mutex::new(vec![63, 64]),
            hash,
            rooted: AtomicU64::new(u64::MAX),
            fail_poll: AtomicBool::new(false),
            blocks: AtomicU8::new(0),
            polls: AtomicU64::new(0),
            block_calls: AtomicU64::new(0),
        })
    }

    fn has(&self, slot: u64) -> bool {
        slot <= self.tip.load(Relaxed) && !self.missing.lock().unwrap().contains(&slot)
    }

    fn answer(&self, call: &Value) -> Value {
        let err = json!({"error": {"code": -32000, "message": "mock failure"}});
        match call["method"].as_str().unwrap() {
            "getGenesisHash" => {
                json!({"result": bs58::encode(*self.genesis.lock().unwrap()).into_string()})
            }
            "getAccountInfo" => {
                self.polls.fetch_add(1, Relaxed);
                if self.fail_poll.load(Relaxed) {
                    return err;
                }
                let hashes: SlotHashes = (0..=self.tip.load(Relaxed))
                    .rev()
                    .filter(|&s| self.has(s))
                    .take(512)
                    .map(|s| (s, (self.hash)(s).into()))
                    .collect();
                let data = B64.encode(wincode::serialize(&hashes).unwrap());
                json!({"result": {"value": {"data": [data, "base64"]}}})
            }
            "getBlocks" => {
                self.block_calls.fetch_add(1, Relaxed);
                assert_eq!(call["params"][2]["commitment"], "finalized");
                match self.blocks.load(Relaxed) {
                    1 => return err,
                    2 => return json!({"result": []}),
                    _ => {}
                }
                let (start, end) = (
                    call["params"][0].as_u64().unwrap(),
                    call["params"][1].as_u64().unwrap(),
                );
                let rooted = self.rooted.load(Relaxed);
                let slots: Vec<u64> = (start..=end)
                    .filter(|&s| s <= rooted && self.has(s))
                    .collect();
                json!({"result": slots})
            }
            m => panic!("unexpected RPC method {m}"),
        }
    }

    /// Serve this node; returns its URL.
    pub async fn serve(self: &Arc<Self>) -> String {
        let node = self.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(call): Json<Value>| async move { Json(node.answer(&call)) }),
        );
        serve(app).await
    }

    /// Wait until `n` more polls than now have been answered.
    pub async fn polls_after(&self, n: u64) {
        let want = self.polls.load(Relaxed) + n;
        wait_until("polls", || async { self.polls.load(Relaxed) >= want }).await;
    }
}

type Answer = (u16, &'static [u8]);

/// A node that answers with raw HTTP responses recorded from a real one
/// (status and body, byte for byte). A method given several answers gives
/// them in turn and then repeats the last; any other method panics.
pub struct Recorded {
    /// Per method: (HTTP status, body), in the order given.
    answers: std::sync::Mutex<std::collections::HashMap<String, Vec<Answer>>>,
    /// Calls answered, per method.
    pub calls: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl Recorded {
    pub fn new(answers: &[(&str, u16, &'static [u8])]) -> Arc<Self> {
        let mut map = std::collections::HashMap::<String, Vec<_>>::new();
        for &(method, status, body) in answers {
            map.entry(method.to_string())
                .or_default()
                .push((status, body));
        }
        Arc::new(Recorded {
            answers: std::sync::Mutex::new(map),
            calls: Default::default(),
        })
    }

    pub fn calls(&self, method: &str) -> u64 {
        self.calls.lock().unwrap().get(method).copied().unwrap_or(0)
    }

    fn answer(&self, call: &Value) -> Answer {
        let method = call["method"].as_str().unwrap();
        *self.calls.lock().unwrap().entry(method.into()).or_default() += 1;
        let mut answers = self.answers.lock().unwrap();
        let queue = answers
            .get_mut(method)
            .unwrap_or_else(|| panic!("unexpected RPC method {method}"));
        if queue.len() > 1 {
            queue.remove(0)
        } else {
            queue[0]
        }
    }

    /// Serve the recording; returns its URL.
    pub async fn serve(self: &Arc<Self>) -> String {
        let node = self.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(call): Json<Value>| async move {
                let (status, body) = node.answer(&call);
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }),
        );
        serve(app).await
    }
}

/// Raw answers of a Firedancer v26.12.2 node (full client, RPC tile) on a
/// local development cluster, from `scripts/fd/fixtures/` (see
/// `scripts/fd/README.md`). Two recordings: the first probe, and a second
/// chain where `SlotHashes` was read twice, 136 slots apart.
pub mod firedancer {
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../../scripts/fd/fixtures/", $name))
        };
    }
    /// `getAccountInfo(SysvarS1otHashes…, {finalized, base64})`: context
    /// slot 282, newest entry 281.
    pub const SLOT_HASHES: &[u8] = fixture!("getAccountInfo-slothashes.body");
    pub const GENESIS: &[u8] = fixture!("getGenesisHash.body");
    pub const GENESIS_HASH: &str = "734uDxgajmtrvc8WuqTUhoMxFDRov6BwAaPqx83ijaA2";
    /// `getBlocks` answers HTTP 501 with an empty body for every range,
    /// below the first block or not: the RPC tile does not implement it.
    pub const GET_BLOCKS_STATUS: &[u8] = fixture!("getBlocks-recent.status");
    pub const GET_BLOCKS_FROM_ZERO_STATUS: &[u8] = fixture!("getBlocks-from-zero.status");
    pub const GET_BLOCKS: &[u8] = fixture!("getBlocks-recent.body");
    pub const GET_BLOCKS_FROM_ZERO: &[u8] = fixture!("getBlocks-from-zero.body");
    /// Second chain: newest entries 281 and 417.
    pub const SLOT_HASHES_A: &[u8] = fixture!("run2-slothashes-a.body");
    pub const SLOT_HASHES_B: &[u8] = fixture!("run2-slothashes-b.body");
    pub const GENESIS_2: &[u8] = fixture!("run2-getGenesisHash.body");
    pub const GENESIS_HASH_2: &str = "HrjQQA8DmEXFbVrjEHng7BW1BUpxEeyx23YhEieL6HEG";
    pub const GET_BLOCKS_2_STATUS: &[u8] = fixture!("run2-getBlocks-window.status");

    /// A recorded status file ("501") as a number.
    pub fn status(raw: &[u8]) -> u16 {
        std::str::from_utf8(raw).unwrap().trim().parse().unwrap()
    }
}

/// The `getAccountInfo` value of `vote`'s `FalconKey` holding raw public key
/// `pk` (counter 0, BLS recovery on, registered at slot 1234).
pub fn falcon_key_account(vote: &solana_pubkey::Pubkey, pk: &[u8]) -> Value {
    let mut data = vec![0u8; afterglow::FALCON_KEY_LEN];
    data[..8].copy_from_slice(&afterglow::FALCON_KEY_DISC);
    data[afterglow::FK_VOTE..afterglow::FK_VOTE + 32].copy_from_slice(&vote.to_bytes());
    data[afterglow::FK_BLS_RECOVERY] = 1;
    data[afterglow::FK_REGISTERED_SLOT..afterglow::FK_REGISTERED_SLOT + 8]
        .copy_from_slice(&1234u64.to_le_bytes());
    data[afterglow::FK_PREPARED..afterglow::FK_PREPARED + afterglow::PREPARED_LEN]
        .copy_from_slice(&crate::signer::prepared_key(pk).unwrap());
    json!({
        "data": [B64.encode(&data), "base64"],
        "owner": bs58::encode(afterglow::ID).into_string(),
        "lamports": 1, "executable": false, "rentEpoch": 0, "space": data.len(),
    })
}

/// Windows of 64 slots, then of 128 from slot 5120.
pub fn switching() -> afterglow_core::Cadence {
    afterglow_core::Cadence {
        window: 64,
        from_slot: 0,
        next: Some(afterglow_core::Change {
            window: 128,
            from_slot: 5120,
        }),
    }
}

/// The checkpoints of a chain with a block at every slot from 5000 to 5400
/// but 5180..=5190, under [`switching`], with the baseline at 4999.
pub const SWITCH_CHECKPOINTS: [u64; 4] = [5055, 5119, 5247, 5375];
