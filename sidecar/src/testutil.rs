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
