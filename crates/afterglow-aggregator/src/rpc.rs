//! Minimal async Solana JSON-RPC client.

use std::{collections::HashMap, time::Duration};

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
pub use solana_epoch_schedule::EpochSchedule;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochInfo {
    pub epoch: u64,
    pub absolute_slot: u64,
}

pub struct RpcClient {
    /// May contain an API key: never log it or put it in an error.
    url: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleWire {
    slots_per_epoch: u64,
    leader_schedule_slot_offset: u64,
    warmup: bool,
    first_normal_epoch: u64,
    first_normal_slot: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EpochInfoWire {
    epoch: u64,
    absolute_slot: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VoteAccount {
    node_pubkey: String,
    activated_stake: u64,
}

#[derive(Deserialize)]
struct VoteAccounts {
    current: Vec<VoteAccount>,
    delinquent: Vec<VoteAccount>,
}

impl RpcClient {
    pub fn new(url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client builds");
        Self { url, http }
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> anyhow::Result<T> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        // reqwest errors embed the request URL, which often carries an API key:
        // strip it from every error before it is wrapped or logged.
        let resp: RpcResponse<T> = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("rpc {method} request"))?
            .error_for_status()
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("rpc {method} status"))?
            .json()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("rpc {method} response"))?;
        if let Some(e) = resp.error {
            bail!("rpc {method} error: {e}");
        }
        resp.result
            .ok_or_else(|| anyhow!("rpc {method}: response has neither result nor error"))
    }

    pub async fn get_genesis_hash(&self) -> anyhow::Result<[u8; 32]> {
        let s: String = self.call("getGenesisHash", json!([])).await?;
        decode32(&s).context("getGenesisHash")
    }

    pub async fn get_epoch_schedule(&self) -> anyhow::Result<EpochSchedule> {
        let w: ScheduleWire = self.call("getEpochSchedule", json!([])).await?;
        Ok(EpochSchedule {
            slots_per_epoch: w.slots_per_epoch,
            leader_schedule_slot_offset: w.leader_schedule_slot_offset,
            warmup: w.warmup,
            first_normal_epoch: w.first_normal_epoch,
            first_normal_slot: w.first_normal_slot,
        })
    }

    pub async fn get_epoch_info(&self) -> anyhow::Result<EpochInfo> {
        let w: EpochInfoWire = self.call("getEpochInfo", json!([])).await?;
        Ok(EpochInfo {
            epoch: w.epoch,
            absolute_slot: w.absolute_slot,
        })
    }

    /// Activated stake summed per node identity (current + delinquent), and
    /// the total over all vote accounts. Totals above `i64::MAX` are an error.
    pub async fn get_stakes_by_identity(&self) -> anyhow::Result<(HashMap<[u8; 32], u64>, u64)> {
        let va: VoteAccounts = self.call("getVoteAccounts", json!([])).await?;
        let mut map: HashMap<[u8; 32], u64> = HashMap::new();
        let mut total: u64 = 0;
        for v in va.current.iter().chain(va.delinquent.iter()) {
            let id = decode32(&v.node_pubkey).context("nodePubkey")?;
            let slot = map.entry(id).or_insert(0);
            *slot = slot
                .checked_add(v.activated_stake)
                .ok_or_else(|| anyhow!("stake overflow"))?;
            total = total
                .checked_add(v.activated_stake)
                .ok_or_else(|| anyhow!("total stake overflow"))?;
        }
        if i64::try_from(total).is_err() {
            bail!("total stake {total} exceeds i64::MAX");
        }
        Ok((map, total))
    }
}

fn decode32(s: &str) -> anyhow::Result<[u8; 32]> {
    let v = bs58::decode(s).into_vec().context("invalid base58")?;
    v.try_into()
        .map_err(|_| anyhow!("expected 32 bytes of base58"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rpc_error_does_not_contain_url() {
        // A 500 response.
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        // An unparseable 200 response.
        let mut garbage = mockito::Server::new_async().await;
        garbage
            .mock("POST", mockito::Matcher::Any)
            .with_status(200)
            .with_body("not json")
            .create_async()
            .await;
        // A closed port.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        for base in [server.url(), garbage.url(), format!("http://{closed}")] {
            let client = RpcClient::new(format!("{base}/?api-key=SECRET"));
            let err = client.get_genesis_hash().await.unwrap_err();
            let msg = format!("{err:#}");
            assert!(!msg.contains("SECRET"), "{msg}");
            let dbg = format!("{err:?}");
            assert!(!dbg.contains("SECRET"), "{dbg}");
        }
    }
}
