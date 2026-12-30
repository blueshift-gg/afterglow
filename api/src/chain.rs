//! What the indexer reads from the cluster. [`RpcChain`] talks JSON-RPC and
//! the websocket; tests use a fake.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use solana_epoch_schedule::EpochSchedule;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use tokio::sync::mpsc;

use crate::decode::RpcTransaction;

/// One `getSignaturesForAddress` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigInfo {
    pub signature: Signature,
    pub slot: u64,
    /// The transaction failed onchain.
    pub failed: bool,
}

/// Most `getSignaturesForAddress` returns per call.
pub const SIGNATURE_PAGE: usize = 1000;

#[async_trait]
pub trait Chain: Send + Sync + 'static {
    /// The program's transactions at `finalized`, newest first: older than
    /// `before` and newer than `until` when given, at most
    /// [`SIGNATURE_PAGE`].
    async fn signatures(
        &self,
        before: Option<Signature>,
        until: Option<Signature>,
    ) -> Result<Vec<SigInfo>>;
    /// `getTransaction` at `finalized`; `None` if the node does not have it.
    async fn transaction(&self, signature: &Signature) -> Result<Option<RpcTransaction>>;
    /// The finalized slot.
    async fn slot(&self) -> Result<u64>;
    async fn epoch_schedule(&self) -> Result<EpochSchedule>;
    /// Data of the epoch-stakes `current` and `previous` accounts (those
    /// that exist).
    async fn stake_sets(&self) -> Result<Vec<Vec<u8>>>;
    /// Every `FalconKey` account's data, with the slot it was read at.
    async fn falcon_keys(&self) -> Result<(u64, Vec<Vec<u8>>)>;
    /// Signatures of the program's transactions as they finalize
    /// (`logsSubscribe`). The channel closes when the subscription fails.
    async fn subscribe(&self) -> Result<mpsc::Receiver<Signature>>;
}

/// [`Chain`] over Solana JSON-RPC and its websocket.
pub struct RpcChain {
    /// May contain an API key: never log it or put it in an error.
    url: String,
    ws_url: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Deserialize)]
struct WithContext<T> {
    context: Context_,
    value: T,
}

#[derive(Deserialize)]
struct Context_ {
    slot: u64,
}

#[derive(Deserialize)]
struct AccountWire {
    data: (String, String),
}

fn b64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .context("bad base64 account data")
}

fn program() -> String {
    Pubkey::new_from_array(afterglow::ID).to_string()
}

impl RpcChain {
    pub fn new(url: String, ws_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client builds");
        Self { url, ws_url, http }
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        // reqwest errors embed the request URL, which often carries an API
        // key: strip it from every error before it is wrapped or logged.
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

    /// Like [`Self::call`] for methods whose `result` may be `null`.
    async fn call_opt<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Option<T>> {
        let v: Value = match self.call(method, params).await {
            Ok(v) => v,
            Err(e) if e.to_string().contains("neither result nor error") => return Ok(None),
            Err(e) => return Err(e),
        };
        if v.is_null() {
            return Ok(None);
        }
        Ok(Some(
            serde_json::from_value(v).with_context(|| format!("rpc {method}: bad result"))?,
        ))
    }
}

#[async_trait]
impl Chain for RpcChain {
    async fn signatures(
        &self,
        before: Option<Signature>,
        until: Option<Signature>,
    ) -> Result<Vec<SigInfo>> {
        #[derive(Deserialize)]
        struct Wire {
            signature: String,
            slot: u64,
            err: Option<Value>,
        }
        let mut cfg = json!({"limit": SIGNATURE_PAGE, "commitment": "finalized"});
        if let Some(b) = before {
            cfg["before"] = json!(b.to_string());
        }
        if let Some(u) = until {
            cfg["until"] = json!(u.to_string());
        }
        let r: Vec<Wire> = self
            .call("getSignaturesForAddress", json!([program(), cfg]))
            .await?;
        r.into_iter()
            .map(|w| {
                Ok(SigInfo {
                    signature: w.signature.parse().context("bad signature from RPC")?,
                    slot: w.slot,
                    failed: w.err.is_some_and(|e| !e.is_null()),
                })
            })
            .collect()
    }

    async fn transaction(&self, signature: &Signature) -> Result<Option<RpcTransaction>> {
        self.call_opt(
            "getTransaction",
            json!([signature.to_string(), {
                "encoding": "json",
                "commitment": "finalized",
                // The coordinator sends TXv1 (SIMD-0385).
                "maxSupportedTransactionVersion": 1
            }]),
        )
        .await
    }

    async fn slot(&self) -> Result<u64> {
        self.call("getSlot", json!([{"commitment": "finalized"}]))
            .await
    }

    async fn epoch_schedule(&self) -> Result<EpochSchedule> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            slots_per_epoch: u64,
            leader_schedule_slot_offset: u64,
            warmup: bool,
            first_normal_epoch: u64,
            first_normal_slot: u64,
        }
        let w: Wire = self.call("getEpochSchedule", json!([])).await?;
        Ok(EpochSchedule {
            slots_per_epoch: w.slots_per_epoch,
            leader_schedule_slot_offset: w.leader_schedule_slot_offset,
            warmup: w.warmup,
            first_normal_epoch: w.first_normal_epoch,
            first_normal_slot: w.first_normal_slot,
        })
    }

    async fn stake_sets(&self) -> Result<Vec<Vec<u8>>> {
        use afterglow::stakes::{STAKES_CURRENT, STAKES_PREVIOUS};
        let r: WithContext<Vec<Option<AccountWire>>> = self
            .call(
                "getMultipleAccounts",
                json!([
                    [Pubkey::new_from_array(STAKES_CURRENT).to_string(), Pubkey::new_from_array(STAKES_PREVIOUS).to_string()],
                    {"encoding": "base64", "commitment": "finalized"}
                ]),
            )
            .await?;
        r.value
            .into_iter()
            .flatten()
            .map(|a| b64(&a.data.0))
            .collect()
    }

    async fn falcon_keys(&self) -> Result<(u64, Vec<Vec<u8>>)> {
        #[derive(Deserialize)]
        struct Keyed {
            account: AccountWire,
        }
        let filters = json!([
            {"dataSize": afterglow::FALCON_KEY_LEN},
            {"memcmp": {"offset": 0, "bytes": bs58::encode(afterglow::FALCON_KEY_DISC).into_string()}},
        ]);
        let r: WithContext<Vec<Keyed>> = self
            .call(
                "getProgramAccounts",
                json!([program(), {
                    "encoding": "base64",
                    "commitment": "finalized",
                    "withContext": true,
                    "filters": filters
                }]),
            )
            .await?;
        let data = r
            .value
            .into_iter()
            .map(|k| b64(&k.account.data.0))
            .collect::<Result<_>>()?;
        Ok((r.context.slot, data))
    }

    async fn subscribe(&self) -> Result<mpsc::Receiver<Signature>> {
        // The URL may carry an API key: keep it out of the error.
        let (mut ws, _) = tokio_tungstenite::connect_async(self.ws_url.as_str())
            .await
            .map_err(|e| anyhow!("websocket connect failed: {}", ws_error(&e)))?;
        let sub = json!({
            "jsonrpc": "2.0", "id": 1, "method": "logsSubscribe",
            "params": [{"mentions": [program()]}, {"commitment": "finalized"}]
        });
        ws.send(tokio_tungstenite::tungstenite::Message::text(
            sub.to_string(),
        ))
        .await
        .map_err(|e| anyhow!("websocket send failed: {}", ws_error(&e)))?;
        let (tx, rx) = mpsc::channel(1024);
        tokio::spawn(async move {
            use tokio_tungstenite::tungstenite::Message;
            while let Some(msg) = ws.next().await {
                let text = match msg {
                    Ok(Message::Text(t)) => t,
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => continue,
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if v.get("error").is_some() {
                    tracing::warn!(error = %v["error"], "logsSubscribe failed");
                    break;
                }
                if v["method"] != "logsNotification" {
                    continue;
                }
                let value = &v["params"]["result"]["value"];
                // A failed transaction changed nothing: the gap fill skips it too.
                if !value["err"].is_null() {
                    continue;
                }
                let Some(sig) = value["signature"].as_str().and_then(|s| s.parse().ok()) else {
                    continue;
                };
                if tx.send(sig).await.is_err() {
                    break;
                }
            }
            // Dropping `tx` tells the indexer the subscription is gone.
        });
        Ok(rx)
    }
}

/// A websocket error without the URL (tungstenite's HTTP errors carry the
/// request).
fn ws_error(e: &tokio_tungstenite::tungstenite::Error) -> String {
    use tokio_tungstenite::tungstenite::Error;
    match e {
        Error::Http(r) => format!("HTTP {}", r.status()),
        Error::Url(_) => "bad WS_URL".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
pub mod fake {
    //! An in-memory [`Chain`].

    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Inner {
        /// Oldest first.
        pub txs: Vec<RpcTransaction>,
        pub slot: u64,
        pub stake_sets: Vec<Vec<u8>>,
        pub keys: (u64, Vec<Vec<u8>>),
        /// Page size of `signatures` (to exercise paging).
        pub page: usize,
        /// Open subscriptions; never written to unless a test does.
        pub subs: Vec<mpsc::Sender<Signature>>,
        pub subscribes: usize,
    }

    #[derive(Default)]
    pub struct FakeChain(pub Mutex<Inner>);

    impl FakeChain {
        pub fn new() -> Self {
            let f = Self::default();
            f.0.lock().unwrap().page = SIGNATURE_PAGE;
            f
        }

        pub fn push(&self, tx: RpcTransaction) {
            let mut g = self.0.lock().unwrap();
            g.slot = g.slot.max(tx.slot);
            g.txs.push(tx);
        }
    }

    fn sig_of(t: &RpcTransaction) -> Signature {
        t.transaction.signatures[0].parse().unwrap()
    }

    #[async_trait]
    impl Chain for FakeChain {
        async fn signatures(
            &self,
            before: Option<Signature>,
            until: Option<Signature>,
        ) -> Result<Vec<SigInfo>> {
            let g = self.0.lock().unwrap();
            let newest_first = g.txs.iter().rev();
            let mut out = Vec::new();
            let mut started = before.is_none();
            for t in newest_first {
                let s = sig_of(t);
                if !started {
                    started = Some(s) == before;
                    continue;
                }
                if Some(s) == until || out.len() == g.page {
                    break;
                }
                out.push(SigInfo {
                    signature: s,
                    slot: t.slot,
                    failed: t.meta.as_ref().is_some_and(|m| m.err.is_some()),
                });
            }
            Ok(out)
        }

        async fn transaction(&self, signature: &Signature) -> Result<Option<RpcTransaction>> {
            let g = self.0.lock().unwrap();
            Ok(g.txs.iter().find(|t| &sig_of(t) == signature).cloned())
        }

        async fn slot(&self) -> Result<u64> {
            Ok(self.0.lock().unwrap().slot)
        }

        async fn epoch_schedule(&self) -> Result<EpochSchedule> {
            Ok(EpochSchedule::custom(32, 32, false))
        }

        async fn stake_sets(&self) -> Result<Vec<Vec<u8>>> {
            Ok(self.0.lock().unwrap().stake_sets.clone())
        }

        async fn falcon_keys(&self) -> Result<(u64, Vec<Vec<u8>>)> {
            Ok(self.0.lock().unwrap().keys.clone())
        }

        async fn subscribe(&self) -> Result<mpsc::Receiver<Signature>> {
            let (tx, rx) = mpsc::channel(16);
            let mut g = self.0.lock().unwrap();
            g.subs.push(tx);
            g.subscribes += 1;
            Ok(rx)
        }
    }
}
