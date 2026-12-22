//! Mock Solana JSON-RPC: exactly the methods the aggregator calls
//! (`afterglow_aggregator::rpc`), answered from the simulated cluster.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::{Json, Router, extract::State, routing::post};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::ids::{SLOTS_PER_EPOCH, World, vote_pubkey};

pub struct Chain {
    genesis: [u8; 32],
    /// (vote pubkey, node pubkey, stake), base58 keys.
    accounts: Vec<(String, String, u64)>,
    slot: AtomicU64,
}

impl Chain {
    pub fn new(world: &World, slot: u64) -> Chain {
        Chain {
            genesis: world.genesis,
            accounts: world
                .validators
                .iter()
                .map(|v| {
                    (
                        bs58::encode(vote_pubkey(world.seed, v.index)).into_string(),
                        bs58::encode(v.identity).into_string(),
                        v.stake,
                    )
                })
                .collect(),
            slot: AtomicU64::new(slot),
        }
    }

    /// The slot `getEpochInfo` reports.
    pub fn set_slot(&self, slot: u64) {
        self.slot.store(slot, Ordering::Relaxed);
    }

    pub fn slot(&self) -> u64 {
        self.slot.load(Ordering::Relaxed)
    }

    /// The JSON-RPC response to one request.
    pub fn handle(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let result = match method {
            "getGenesisHash" => json!(bs58::encode(self.genesis).into_string()),
            "getEpochSchedule" => json!({
                "slotsPerEpoch": SLOTS_PER_EPOCH,
                "leaderScheduleSlotOffset": SLOTS_PER_EPOCH,
                "warmup": false,
                "firstNormalEpoch": 0,
                "firstNormalSlot": 0,
            }),
            "getEpochInfo" => {
                let slot = self.slot();
                json!({
                    "absoluteSlot": slot,
                    "blockHeight": slot,
                    "epoch": slot / SLOTS_PER_EPOCH,
                    "slotIndex": slot % SLOTS_PER_EPOCH,
                    "slotsInEpoch": SLOTS_PER_EPOCH,
                    "transactionCount": 0,
                })
            }
            "getVoteAccounts" => {
                let slot = self.slot();
                let current: Vec<Value> = self
                    .accounts
                    .iter()
                    .map(|(vote, node, stake)| {
                        json!({
                            "votePubkey": vote,
                            "nodePubkey": node,
                            "activatedStake": stake,
                            "commission": 5,
                            "epochVoteAccount": true,
                            "epochCredits": [],
                            "lastVote": slot,
                            "rootSlot": slot.saturating_sub(32),
                        })
                    })
                    .collect();
                json!({ "current": current, "delinquent": [] })
            }
            other => {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": format!("Method not found: {other}")},
                });
            }
        };
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    }
}

pub fn router(chain: Arc<Chain>) -> Router {
    Router::new()
        .route(
            "/",
            post(
                |State(c): State<Arc<Chain>>, Json(req): Json<Value>| async move {
                    Json(c.handle(&req))
                },
            ),
        )
        .with_state(chain)
}

/// Serve the mock RPC on `listener` until the process exits.
pub fn serve(listener: TcpListener, chain: Arc<Chain>) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router(chain)).await {
            tracing::error!("mock rpc stopped: {e}");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::first_slot;
    use afterglow_aggregator::rpc::RpcClient;

    #[tokio::test]
    async fn aggregator_client_parses_every_method() {
        let world = World::new(3, 25);
        let chain = Arc::new(Chain::new(&world, first_slot(100)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        serve(listener, chain.clone());
        let rpc = RpcClient::new(url);

        assert_eq!(rpc.get_genesis_hash().await.unwrap(), world.genesis);
        let s = rpc.get_epoch_schedule().await.unwrap();
        assert_eq!(s.slots_per_epoch, 432_000);
        assert_eq!(s.leader_schedule_slot_offset, 432_000);
        assert!(!s.warmup);
        assert_eq!((s.first_normal_epoch, s.first_normal_slot), (0, 0));
        assert_eq!(s.get_epoch(first_slot(100)), 100);

        let info = rpc.get_epoch_info().await.unwrap();
        assert_eq!(info.epoch, 100);
        assert_eq!(info.absolute_slot, first_slot(100));
        chain.set_slot(first_slot(101) + 5);
        let info = rpc.get_epoch_info().await.unwrap();
        assert_eq!((info.epoch, info.absolute_slot), (101, first_slot(101) + 5));

        let (stakes, total) = rpc.get_stakes_by_identity().await.unwrap();
        assert_eq!(total, world.total_stake);
        assert_eq!(stakes.len(), 25);
        for v in &world.validators {
            assert_eq!(stakes[&v.identity], v.stake);
        }
    }

    #[test]
    fn shapes_and_unknown_method() {
        let world = World::new(3, 2);
        let chain = Chain::new(&world, first_slot(7) + 3);
        let r = chain.handle(&json!({"jsonrpc":"2.0","id":42,"method":"getEpochInfo"}));
        assert_eq!(r["id"], 42);
        assert_eq!(r["result"]["slotIndex"], 1003);
        assert_eq!(r["result"]["slotsInEpoch"], 432_000);
        let r = chain.handle(&json!({"jsonrpc":"2.0","id":1,"method":"getVoteAccounts"}));
        let cur = r["result"]["current"].as_array().unwrap();
        assert_eq!(cur.len(), 2);
        assert_eq!(cur[0]["activatedStake"], world.validators[0].stake);
        assert_eq!(
            cur[0]["nodePubkey"],
            bs58::encode(world.validators[0].identity).into_string()
        );
        assert_eq!(r["result"]["delinquent"], json!([]));
        let r = chain.handle(&json!({"jsonrpc":"2.0","id":"x","method":"getSlot"}));
        assert_eq!(r["id"], "x");
        assert_eq!(r["error"]["code"], -32601);
        assert!(r.get("result").is_none());
    }
}
