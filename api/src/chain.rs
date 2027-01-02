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

/// What the subscription says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// A program transaction finalized: time for a gap fill.
    Transaction,
    /// Any other frame (a pong, a confirmation): the connection is alive.
    Alive,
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
        limit: usize,
    ) -> Result<Vec<SigInfo>>;
    /// `getTransaction` at `finalized`; `None` if the node does not have it.
    async fn transaction(&self, signature: &Signature) -> Result<Option<RpcTransaction>>;
    /// The finalized slot.
    async fn slot(&self) -> Result<u64>;
    async fn epoch_schedule(&self) -> Result<EpochSchedule>;
    /// Data of the epoch-stakes `current` and `previous` accounts (those
    /// that exist).
    async fn stake_sets(&self) -> Result<Vec<Vec<u8>>>;
    /// The vote accounts `getVoteAccounts` lists with activated stake, or
    /// with `unstaked`, every one (thousands on devnet).
    async fn vote_accounts(&self, unstaked: bool) -> Result<Vec<Pubkey>>;
    /// The `FalconKey` accounts of `votes` that exist (read at their PDAs:
    /// `getProgramAccounts` is gone in Agave 5.0), with the slot they were
    /// read at.
    async fn falcon_keys(&self, votes: &[Pubkey]) -> Result<(u64, Vec<Vec<u8>>)>;
    /// Data of a `Quorum` account owned by the Afterglow program at
    /// `finalized` (at least `min_context_slot`), or `None` if absent or owned
    /// by another program. Used as a fallback when RPC omits
    /// `innerInstructions` and a `VERIFY` arrives either for an unrecorded
    /// quorum (e.g., `OPEN` preceded the indexed range or ran while
    /// `innerInstructions` was still returned) or for a recorded quorum whose
    /// epoch stake set has been pruned.
    async fn quorum_account(
        &self,
        address: &Pubkey,
        min_context_slot: u64,
    ) -> Result<Option<Vec<u8>>>;
    /// The oldest slot the node still has the block of.
    async fn first_available_block(&self) -> Result<u64>;
    /// Notes from `logsSubscribe` for the program at `finalized`. The
    /// channel closes when the subscription fails; dropping the receiver
    /// ends the subscription.
    async fn subscribe(&self) -> Result<mpsc::Receiver<Note>>;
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
    owner: String,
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
        limit: usize,
    ) -> Result<Vec<SigInfo>> {
        #[derive(Deserialize)]
        struct Wire {
            signature: String,
            slot: u64,
            err: Option<Value>,
        }
        let mut cfg = json!({"limit": limit, "commitment": "finalized"});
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

    async fn first_available_block(&self) -> Result<u64> {
        self.call("getFirstAvailableBlock", json!([])).await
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

    async fn vote_accounts(&self, unstaked: bool) -> Result<Vec<Pubkey>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Vote {
            vote_pubkey: String,
            activated_stake: u64,
        }
        #[derive(Deserialize)]
        struct Status {
            current: Vec<Vote>,
            delinquent: Vec<Vote>,
        }
        let r: Status = self
            .call(
                "getVoteAccounts",
                json!([{"commitment": "finalized", "keepUnstakedDelinquents": unstaked}]),
            )
            .await?;
        r.current
            .iter()
            .chain(&r.delinquent)
            .filter(|v| unstaked || v.activated_stake > 0)
            .map(|v| {
                v.vote_pubkey
                    .parse()
                    .map_err(|e| anyhow!("getVoteAccounts: bad vote pubkey: {e}"))
            })
            .collect()
    }

    /// `getMultipleAccounts` in batches of [`MULTIPLE_ACCOUNTS`], each read
    /// no older than the first (`minContextSlot`). The slot returned is the
    /// newest read: a key that changed between two batches' slots has that
    /// change in the indexed history, so seeding never takes its account
    /// state (see [`crate::indexer::Indexer::seed`]).
    async fn falcon_keys(&self, votes: &[Pubkey]) -> Result<(u64, Vec<Vec<u8>>)> {
        let addrs: Vec<String> = votes
            .iter()
            .map(|v| crate::keys::falcon_key_address(v).to_string())
            .collect();
        let mut slot = 0u64;
        let mut data = Vec::new();
        for (i, batch) in addrs.chunks(MULTIPLE_ACCOUNTS).enumerate() {
            if i > 0 {
                tokio::time::sleep(BATCH_GAP).await;
            }
            let mut config = json!({"encoding": "base64", "commitment": "finalized"});
            if slot > 0 {
                config["minContextSlot"] = slot.into();
            }
            let r: WithContext<Vec<Option<AccountWire>>> = self
                .call("getMultipleAccounts", json!([batch, config]))
                .await?;
            slot = slot.max(r.context.slot);
            for a in r.value.into_iter().flatten() {
                data.push(b64(&a.data.0)?);
            }
        }
        Ok((slot, data))
    }

    async fn quorum_account(
        &self,
        address: &Pubkey,
        min_context_slot: u64,
    ) -> Result<Option<Vec<u8>>> {
        let r: WithContext<Option<AccountWire>> = self
            .call(
                "getAccountInfo",
                json!([address.to_string(), {
                    "encoding": "base64",
                    "commitment": "finalized",
                    "minContextSlot": min_context_slot,
                }]),
            )
            .await?;
        let Some(a) = r.value else {
            return Ok(None);
        };
        if a.owner != program() {
            return Ok(None);
        }
        Ok(Some(b64(&a.data.0)?))
    }

    async fn subscribe(&self) -> Result<mpsc::Receiver<Note>> {
        subscribe_ws(&self.ws_url, PING_EVERY).await
    }
}

/// Addresses per `getMultipleAccounts`: the RPC limit.
pub const MULTIPLE_ACCOUNTS: usize = 100;

/// Pause between `getMultipleAccounts` batches: public RPC allows about 40
/// calls of one method per 10 s.
pub const BATCH_GAP: Duration = Duration::from_millis(300);

/// How often the websocket is pinged, so a quiet cluster still shows the
/// connection alive (the pong is a frame) and a dead one fails a write.
pub const PING_EVERY: Duration = Duration::from_secs(20);

/// How long connecting and subscribing may take.
pub const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(10);

/// `logsSubscribe` for the program on `url`. The reader task ends, closing
/// the socket, when the websocket fails or the receiver is dropped.
pub async fn subscribe_ws(url: &str, ping_every: Duration) -> Result<mpsc::Receiver<Note>> {
    use tokio_tungstenite::tungstenite::Message;
    let sub = json!({
        "jsonrpc": "2.0", "id": 1, "method": "logsSubscribe",
        "params": [{"mentions": [program()]}, {"commitment": "finalized"}]
    });
    // Bounded: a server that accepts TCP and never answers the upgrade would
    // stop the indexer's loop, which waits for this.
    let mut ws = tokio::time::timeout(SUBSCRIBE_TIMEOUT, async {
        // The URL may carry an API key: keep it out of the error.
        let (mut ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| anyhow!("websocket connect failed: {}", ws_error(&e)))?;
        ws.send(Message::text(sub.to_string()))
            .await
            .map_err(|e| anyhow!("websocket send failed: {}", ws_error(&e)))?;
        Ok::<_, anyhow::Error>(ws)
    })
    .await
    .map_err(|_| anyhow!("websocket connect timed out"))??;
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut ping =
            tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
        loop {
            let note = tokio::select! {
                _ = tx.closed() => break,
                _ = ping.tick() => {
                    if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                    continue;
                }
                msg = ws.next() => match msg {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Text(t))) => match serde_json::from_str::<Value>(&t) {
                        Ok(v) if v.get("error").is_some() => {
                            tracing::warn!(error = %v["error"], "logsSubscribe failed");
                            break;
                        }
                        // A failed transaction changed nothing: only a
                        // successful one is worth a gap fill.
                        Ok(v) if v["method"] == "logsNotification"
                            && v["params"]["result"]["value"]["err"].is_null() => Note::Transaction,
                        _ => Note::Alive,
                    },
                    Some(Ok(_)) => Note::Alive,
                },
            };
            // Full means notes are already waiting: this one adds nothing.
            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(note) {
                break;
            }
        }
        let _ = ws.close(None).await;
        // Dropping `tx` tells the indexer the subscription is gone.
    });
    Ok(rx)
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
        /// What `getVoteAccounts` lists, with each one's activated stake.
        pub votes: Vec<(Pubkey, u64)>,
        /// Every `FalconKey` account on the fake chain; `falcon_keys` returns
        /// those of the votes asked for.
        pub keys: (u64, Vec<Vec<u8>>),
        /// Live `Quorum` accounts on the fake chain (for fallback reads when
        /// `innerInstructions` is absent and a `VERIFY` arrives for an
        /// unrecorded quorum or a recorded quorum whose epoch stake set was
        /// pruned).
        pub quorums: std::collections::HashMap<Pubkey, Vec<u8>>,
        /// `(address, min_context_slot)` pairs passed to `quorum_account`.
        pub quorum_min_slots: Vec<(Pubkey, u64)>,
        /// Page size of `signatures` (to exercise paging).
        pub page: usize,
        /// Open subscriptions; never written to unless a test does.
        pub subs: Vec<mpsc::Sender<Note>>,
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
            limit: usize,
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
                if Some(s) == until || out.len() == g.page.min(limit) {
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

        async fn first_available_block(&self) -> Result<u64> {
            Ok(0)
        }

        async fn epoch_schedule(&self) -> Result<EpochSchedule> {
            Ok(EpochSchedule::custom(32, 32, false))
        }

        async fn stake_sets(&self) -> Result<Vec<Vec<u8>>> {
            Ok(self.0.lock().unwrap().stake_sets.clone())
        }

        async fn vote_accounts(&self, unstaked: bool) -> Result<Vec<Pubkey>> {
            let g = self.0.lock().unwrap();
            Ok(g.votes
                .iter()
                .filter(|(_, stake)| unstaked || *stake > 0)
                .map(|(v, _)| *v)
                .collect())
        }

        async fn falcon_keys(&self, votes: &[Pubkey]) -> Result<(u64, Vec<Vec<u8>>)> {
            let g = self.0.lock().unwrap();
            let asked: std::collections::HashSet<_> = votes.iter().collect();
            let found = g
                .keys
                .1
                .iter()
                .filter(|d| {
                    afterglow::FalconKey::parse(&afterglow::ID, d)
                        .is_ok_and(|k| asked.contains(&Pubkey::new_from_array(*k.vote())))
                })
                .cloned()
                .collect();
            Ok((g.keys.0, found))
        }

        async fn quorum_account(
            &self,
            address: &Pubkey,
            min_context_slot: u64,
        ) -> Result<Option<Vec<u8>>> {
            let mut g = self.0.lock().unwrap();
            g.quorum_min_slots.push((*address, min_context_slot));
            Ok(g.quorums.get(address).cloned())
        }

        async fn subscribe(&self) -> Result<mpsc::Receiver<Note>> {
            let (tx, rx) = mpsc::channel(16);
            let mut g = self.0.lock().unwrap();
            g.subs.push(tx);
            g.subscribes += 1;
            Ok(rx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(3), f)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// A server that accepts TCP and never answers the upgrade.
    #[tokio::test(start_paused = true)]
    async fn websocket_handshake_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let r = tokio::time::timeout(
            Duration::from_secs(60),
            subscribe_ws(&url, Duration::from_secs(20)),
        )
        .await
        .expect("still waiting after 60 s");
        assert!(format!("{:#}", r.unwrap_err()).contains("timed out"));
    }

    #[tokio::test]
    async fn websocket_pings_reports_any_frame_and_closes_when_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(tcp).await.unwrap()
        });
        let mut rx = subscribe_ws(&url, Duration::from_millis(50)).await.unwrap();
        let mut ws = server.await.unwrap();
        let Some(Ok(Message::Text(sub))) = within("subscribe", ws.next()).await else {
            panic!("expected the subscription request")
        };
        assert!(sub.contains("logsSubscribe"));
        let note = serde_json::json!({"jsonrpc": "2.0", "method": "logsNotification", "params": {
            "result": {"context": {"slot": 5}, "value": {"signature": "1111111111111111111111111111111111111111111111111111111111111111", "err": null, "logs": []}},
            "subscription": 1
        }});
        ws.send(Message::text(note.to_string())).await.unwrap();
        assert_eq!(
            within("notification", rx.recv()).await,
            Some(Note::Transaction)
        );
        // Any frame is a sign of life (a ping here; pongs the same).
        ws.send(Message::Ping(vec![1].into())).await.unwrap();
        assert_eq!(within("alive", rx.recv()).await, Some(Note::Alive));
        // The client pings on its own.
        within("a ping from the client", async {
            loop {
                if let Some(Ok(Message::Ping(_))) = ws.next().await {
                    break;
                }
            }
        })
        .await;
        // The indexer drops the receiver (silence timeout): the socket closes.
        drop(rx);
        within("the old socket to close", async {
            loop {
                match ws.next().await {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
        })
        .await;
    }

    #[tokio::test]
    async fn rpc_quorum_account_passes_min_context_slot_and_filters_owner() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let addr = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let payload = vec![1u8, 2, 3, 4];
        let b64_payload = base64::engine::general_purpose::STANDARD.encode(&payload);
        let responses = vec![
            serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"context":{"slot":150},"value":{"owner":program(),"data":[b64_payload,"base64"]}}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"result":{"context":{"slot":150},"value":{"owner":other.to_string(),"data":[b64_payload,"base64"]}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"result":{"context":{"slot":150},"value":null}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"error":{"code":-32016,"message":"Minimum context slot has not been reached"}}),
        ];
        let server = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for resp in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                let body_start = loop {
                    n += sock.read(&mut buf[n..]).await.unwrap();
                    if let Some(pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..body_start]);
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap();
                while n < body_start + cl {
                    n += sock.read(&mut buf[n..]).await.unwrap();
                }
                let req: Value = serde_json::from_slice(&buf[body_start..body_start + cl]).unwrap();
                bodies.push(req);
                let out = resp.to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
                sock.write_all(reply.as_bytes()).await.unwrap();
            }
            bodies
        });
        let rpc = RpcChain::new(url.clone(), url);
        assert_eq!(rpc.quorum_account(&addr, 142).await.unwrap(), Some(payload));
        assert_eq!(rpc.quorum_account(&addr, 143).await.unwrap(), None);
        assert_eq!(rpc.quorum_account(&addr, 144).await.unwrap(), None);
        assert!(rpc.quorum_account(&addr, 145).await.is_err());
        let bodies = within("rpc server", server).await.unwrap();
        assert_eq!(bodies[0]["method"], "getAccountInfo");
        assert_eq!(bodies[0]["params"][0], addr.to_string());
        assert_eq!(bodies[0]["params"][1]["minContextSlot"], 142);
        assert_eq!(bodies[0]["params"][1]["commitment"], "finalized");
        assert_eq!(bodies[0]["params"][1]["encoding"], "base64");
        assert_eq!(bodies[1]["params"][1]["minContextSlot"], 143);
        assert_eq!(bodies[2]["params"][1]["minContextSlot"], 144);
        assert_eq!(bodies[3]["params"][1]["minContextSlot"], 145);
    }
}
