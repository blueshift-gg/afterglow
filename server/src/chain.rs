//! What the server reads from (and sends to) the cluster.
//!
//! [`Chain`] is the seam between the server's logic and JSON-RPC:
//! [`RpcChain`] talks to a node, [`FakeChain`] (tests) is an in-memory stand-in.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use afterglow::stakes::{
    StakeSet, SE_COUNT, STAKES_CURRENT, STAKES_HEADER_LEN, STAKES_PREVIOUS, STAKES_PROGRAM_ID,
};
use afterglow::{FalconKey, Latest, PREPARED_LEN};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use solana_epoch_schedule::EpochSchedule;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

/// A stake set (`current` or `previous` account data) the server keeps,
/// with a vote → rank index.
#[derive(Clone, Debug)]
pub struct OwnedStakeSet {
    /// The account it was read from (`current` or `previous`) at the time.
    /// The stakes program rotates `current` into `previous`, so `open` /
    /// `verify` use a freshly fetched set's table.
    pub table: Pubkey,
    data: Vec<u8>,
    ranks: HashMap<[u8; 32], u16>,
}

impl OwnedStakeSet {
    /// Parses epoch-stakes account data (layout only). Ranks past `u16::MAX`
    /// are not indexed (the program addresses ranks as u16).
    pub fn new(table: Pubkey, data: Vec<u8>) -> Result<Self> {
        let set = StakeSet::parse_data(&data).map_err(|e| anyhow!("bad stake set: {e:?}"))?;
        let ranks = (0..set.len().min(u16::MAX as usize + 1))
            .filter_map(|r| set.address(r).map(|a| (*a, r as u16)))
            .collect();
        Ok(Self { table, data, ranks })
    }

    pub fn view(&self) -> StakeSet<'_> {
        StakeSet::parse_data(&self.data).expect("validated in new")
    }

    pub fn epoch(&self) -> u64 {
        self.view().epoch()
    }

    pub fn total_stake(&self) -> u64 {
        self.view().total_stake()
    }

    /// `(rank, stake)` of `vote`; `None` if it is not in the set.
    pub fn rank_of(&self, vote: &Pubkey) -> Option<(u16, u64)> {
        let rank = *self.ranks.get(&vote.to_bytes())?;
        Some((rank, self.view().stake(rank as usize)?))
    }
}

/// The onchain `Latest` account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestInfo {
    pub slot: u64,
    pub quorum: Pubkey,
    pub message_hash: [u8; 32],
}

/// The fields of a `FalconKey` account the server checks key actions against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FalconKeyInfo {
    pub registered_slot: u64,
    pub prepared: [u8; PREPARED_LEN],
    pub counter: u64,
    /// A requested re-registration: `(sha256(new key), epoch requested)`.
    pub pending: Option<([u8; 32], u64)>,
    pub bls_recovery: bool,
}

/// The vote program.
pub const VOTE_PROGRAM: Pubkey =
    Pubkey::from_str_const("Vote111111111111111111111111111111111111111");
/// `Latest` from its account. One created before it carried the message
/// reads as missing, so the server sends the `init_latest` that grows it,
/// as it does for one that was never created.
fn parse_latest(owner: &[u8; 32], data: &[u8]) -> Result<Option<LatestInfo>> {
    if owner == &afterglow::ID && data.len() == afterglow::L_MESSAGE {
        return Ok(None);
    }
    let l = Latest::parse(owner, data).map_err(|e| anyhow!("bad Latest: {e:?}"))?;
    Ok(Some(LatestInfo {
        slot: l.slot(),
        quorum: Pubkey::new_from_array(*l.quorum()),
        message_hash: *l.message_hash(),
    }))
}

/// What `getSignatureStatuses` says about a sent transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Not seen, or seen but not yet confirmed.
    Pending,
    /// Confirmed without error.
    Ok,
    /// Landed with an error.
    Failed,
}

/// Cluster access. Errors are transport or decoding failures; "absent" is
/// `Ok(None)`.
pub trait Chain: Send + Sync + 'static {
    /// The node's current (processed) slot.
    fn slot(&self) -> impl Future<Output = Result<u64>> + Send;
    /// The epoch containing `slot`.
    fn epoch_of(&self, slot: u64) -> impl Future<Output = Result<u64>> + Send;
    /// The epoch-stakes set for `epoch`, from `current` or `previous`;
    /// `None` if neither holds it (not published yet, or rotated out).
    fn stake_set(&self, epoch: u64) -> impl Future<Output = Result<Option<OwnedStakeSet>>> + Send;
    /// `vote`'s whole `FalconKey` state.
    fn falcon_key_info(
        &self,
        vote: &Pubkey,
    ) -> impl Future<Output = Result<Option<FalconKeyInfo>>> + Send;
    /// The compressed BLS key of vote account `vote`; `None` if it is not a
    /// vote account with a BLS key.
    fn vote_bls_key(&self, vote: &Pubkey) -> impl Future<Output = Result<Option<[u8; 48]>>> + Send;
    /// The program's `Latest` account; `None` before `init_latest`.
    fn latest(&self) -> impl Future<Output = Result<Option<LatestInfo>>> + Send;
    /// The cluster's genesis hash.
    fn genesis(&self) -> impl Future<Output = Result<[u8; 32]>> + Send;
    /// Submits a serialized (TXv1) transaction.
    fn send_v1(&self, tx: Vec<u8>) -> impl Future<Output = Result<Signature>> + Send;
    /// Where `sig` stands.
    fn confirm(&self, sig: &Signature) -> impl Future<Output = Result<TxStatus>> + Send;
    /// A quorum account's data (any account owned by the program).
    fn quorum_account(&self, addr: &Pubkey)
        -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
    /// A recent (confirmed) blockhash for new transactions, and the last
    /// block height at which a transaction using it can land.
    fn latest_blockhash(&self) -> impl Future<Output = Result<([u8; 32], u64)>> + Send;
    /// The current (confirmed) block height.
    fn block_height(&self) -> impl Future<Output = Result<u64>> + Send;
    /// Quorum accounts whose opener is `opener`: `(address, data)`.
    fn quorums_opened_by(
        &self,
        opener: &Pubkey,
    ) -> impl Future<Output = Result<Vec<(Pubkey, Vec<u8>)>>> + Send;
    /// `addr`'s balance in lamports.
    fn balance(&self, addr: &Pubkey) -> impl Future<Output = Result<u64>> + Send;
}

// ---------------------------------------------------------------- RpcChain

/// [`Chain`] over Solana JSON-RPC.
pub struct RpcChain {
    /// May contain an API key: never log it or put it in an error.
    url: String,
    http: reqwest::Client,
    schedule: tokio::sync::OnceCell<EpochSchedule>,
    genesis: tokio::sync::OnceCell<[u8; 32]>,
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
struct RpcContext {
    slot: u64,
}

#[derive(Deserialize)]
struct WithContext<T> {
    context: RpcContext,
    value: T,
}

#[derive(Deserialize)]
struct AccountWire {
    owner: String,
    data: (String, String),
}

impl RpcChain {
    pub fn new(url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client builds");
        Self {
            url,
            http,
            schedule: tokio::sync::OnceCell::new(),
            genesis: tokio::sync::OnceCell::new(),
        }
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T> {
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

    /// `(owner, data)` of `addr`, or `None` if it does not exist.
    async fn account(&self, addr: &Pubkey) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let r: WithContext<Option<AccountWire>> = self
            .call(
                "getAccountInfo",
                json!([addr.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
            )
            .await?;
        let Some(a) = r.value else { return Ok(None) };
        if a.data.1 != "base64" {
            bail!("getAccountInfo: unexpected encoding {}", a.data.1);
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(&a.data.0)
            .context("getAccountInfo: bad base64")?;
        Ok(Some((decode32(&a.owner).context("owner")?, data)))
    }

    /// The confirmed slot, at least `min_slot`, and the epoch `current` held
    /// at that same slot (`None` before the first publication).
    pub async fn stake_header(&self, min_slot: u64) -> Result<(u64, Option<u64>)> {
        let current = Pubkey::new_from_array(STAKES_CURRENT).to_string();
        let r: WithContext<Option<AccountWire>> = self
            .call(
                "getAccountInfo",
                json!([current, {
                    "encoding": "base64", "commitment": "confirmed", "minContextSlot": min_slot,
                    "dataSlice": {"offset": 0, "length": STAKES_HEADER_LEN},
                }]),
            )
            .await?;
        let published = match r.value {
            Some(a) if decode32(&a.owner)? == STAKES_PROGRAM_ID => {
                let h = base64::engine::general_purpose::STANDARD.decode(&a.data.0)?;
                let h: [u8; STAKES_HEADER_LEN] =
                    h.try_into().map_err(|_| anyhow!("short stake header"))?;
                let epoch = u64::from_le_bytes(h[..8].try_into().unwrap());
                (h[SE_COUNT..SE_COUNT + 2] != [0, 0]).then_some(epoch)
            }
            _ => None,
        };
        Ok((r.context.slot, published))
    }

    /// Whether the Afterglow program exists on this network. (Anyone can send
    /// lamports to its address; the account is then the System Program's.)
    pub async fn afterglow_deployed(&self) -> Result<bool> {
        let program = self.account(&Pubkey::new_from_array(afterglow::ID)).await?;
        Ok(program.is_some_and(|(owner, _)| owner != [0; 32]))
    }

    pub async fn schedule(&self) -> Result<&EpochSchedule> {
        self.schedule
            .get_or_try_init(|| async {
                let w: ScheduleWire = self.call("getEpochSchedule", json!([])).await?;
                Ok(EpochSchedule {
                    slots_per_epoch: w.slots_per_epoch,
                    leader_schedule_slot_offset: w.leader_schedule_slot_offset,
                    warmup: w.warmup,
                    first_normal_epoch: w.first_normal_epoch,
                    first_normal_slot: w.first_normal_slot,
                })
            })
            .await
    }
}

impl Chain for RpcChain {
    async fn slot(&self) -> Result<u64> {
        self.call("getSlot", json!([{"commitment": "processed"}]))
            .await
    }

    async fn epoch_of(&self, slot: u64) -> Result<u64> {
        Ok(self.schedule().await?.get_epoch(slot))
    }

    async fn stake_set(&self, epoch: u64) -> Result<Option<OwnedStakeSet>> {
        for addr in [STAKES_CURRENT, STAKES_PREVIOUS] {
            let Some((owner, data)) = self.account(&Pubkey::new_from_array(addr)).await? else {
                continue;
            };
            if owner != STAKES_PROGRAM_ID {
                bail!(
                    "stake account {} has the wrong owner",
                    Pubkey::new_from_array(addr)
                );
            }
            let set = OwnedStakeSet::new(Pubkey::new_from_array(addr), data)?;
            if set.epoch() == epoch && !set.view().is_empty() {
                return Ok(Some(set));
            }
        }
        Ok(None)
    }

    async fn falcon_key_info(&self, vote: &Pubkey) -> Result<Option<FalconKeyInfo>> {
        let addr = afterglow_client::ix::falcon_key_address(vote);
        let Some((owner, data)) = self.account(&addr).await? else {
            return Ok(None);
        };
        let fk = FalconKey::parse(&owner, &data).map_err(|e| anyhow!("bad FalconKey: {e:?}"))?;
        Ok(Some(FalconKeyInfo {
            registered_slot: fk.registered_slot(),
            prepared: *fk.prepared_key(),
            counter: fk.counter(),
            pending: fk.pending_key_hash().map(|h| (*h, fk.pending_epoch())),
            bls_recovery: fk.bls_recovery(),
        }))
    }

    async fn vote_bls_key(&self, vote: &Pubkey) -> Result<Option<[u8; 48]>> {
        Ok(match self.account(vote).await? {
            Some((owner, data)) if owner == VOTE_PROGRAM.to_bytes() => {
                afterglow::vote_bls_key(&data).flatten()
            }
            _ => None,
        })
    }

    async fn latest(&self) -> Result<Option<LatestInfo>> {
        let Some((owner, data)) = self
            .account(&afterglow_client::ix::latest_address())
            .await?
        else {
            return Ok(None);
        };
        parse_latest(&owner, &data)
    }

    async fn genesis(&self) -> Result<[u8; 32]> {
        self.genesis
            .get_or_try_init(|| async {
                let s: String = self.call("getGenesisHash", json!([])).await?;
                decode32(&s).context("getGenesisHash")
            })
            .await
            .copied()
    }

    async fn send_v1(&self, tx: Vec<u8>) -> Result<Signature> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(tx);
        let s: String = self
            .call(
                "sendTransaction",
                json!([b64, {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}]),
            )
            .await?;
        s.parse()
            .map_err(|e| anyhow!("sendTransaction: bad signature {s}: {e}"))
    }

    async fn confirm(&self, sig: &Signature) -> Result<TxStatus> {
        let r: WithContext<Vec<Option<Value>>> = self
            .call("getSignatureStatuses", json!([[sig.to_string()]]))
            .await?;
        Ok(match r.value.first() {
            // Only a confirmed status counts, failed or not: a processed one
            // may be on a fork that is dropped.
            Some(Some(st))
                if matches!(
                    st["confirmationStatus"].as_str(),
                    Some("confirmed" | "finalized")
                ) =>
            {
                if st["err"].is_null() {
                    TxStatus::Ok
                } else {
                    TxStatus::Failed
                }
            }
            _ => TxStatus::Pending,
        })
    }

    async fn quorum_account(&self, addr: &Pubkey) -> Result<Option<Vec<u8>>> {
        Ok(match self.account(addr).await? {
            Some((owner, data)) if owner == afterglow::ID => Some(data),
            _ => None,
        })
    }

    async fn latest_blockhash(&self) -> Result<([u8; 32], u64)> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            blockhash: String,
            last_valid_block_height: u64,
        }
        let r: WithContext<Wire> = self
            .call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))
            .await?;
        let hash = decode32(&r.value.blockhash).context("getLatestBlockhash")?;
        Ok((hash, r.value.last_valid_block_height))
    }

    async fn block_height(&self) -> Result<u64> {
        self.call("getBlockHeight", json!([{"commitment": "confirmed"}]))
            .await
    }

    async fn quorums_opened_by(&self, opener: &Pubkey) -> Result<Vec<(Pubkey, Vec<u8>)>> {
        #[derive(Deserialize)]
        struct Keyed {
            pubkey: String,
            account: AccountWire,
        }
        let filters = json!([
            {"memcmp": {"offset": 0, "bytes": bs58::encode(afterglow::QUORUM_DISC).into_string()}},
            {"memcmp": {"offset": afterglow::Q_OPENER, "bytes": opener.to_string()}},
        ]);
        let r: Vec<Keyed> = self
            .call(
                "getProgramAccounts",
                json!([
                    Pubkey::new_from_array(afterglow::ID).to_string(),
                    {"encoding": "base64", "commitment": "confirmed", "filters": filters}
                ]),
            )
            .await?;
        r.into_iter()
            .map(|k| {
                let data = base64::engine::general_purpose::STANDARD
                    .decode(&k.account.data.0)
                    .context("getProgramAccounts: bad base64")?;
                Ok((Pubkey::new_from_array(decode32(&k.pubkey)?), data))
            })
            .collect()
    }

    async fn balance(&self, addr: &Pubkey) -> Result<u64> {
        let r: WithContext<u64> = self
            .call(
                "getBalance",
                json!([addr.to_string(), {"commitment": "confirmed"}]),
            )
            .await?;
        Ok(r.value)
    }
}

fn decode32(s: &str) -> Result<[u8; 32]> {
    let v = bs58::decode(s).into_vec().context("invalid base58")?;
    v.try_into()
        .map_err(|_| anyhow!("expected 32 bytes of base58"))
}

// The test stand-in, [`FakeChain`], lives in `fake.rs`.

#[cfg(test)]
mod tests {
    use super::*;

    use crate::fake::stake_set_data;

    #[test]
    fn owned_stake_set_indexes_ranks() {
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let t = Pubkey::new_unique();
        let s = OwnedStakeSet::new(t, stake_set_data(7, &[(a, 30), (b, 10)])).unwrap();
        assert_eq!(s.table, t);
        assert_eq!(s.epoch(), 7);
        assert_eq!(s.total_stake(), 40);
        assert_eq!(s.rank_of(&a), Some((0, 30)));
        assert_eq!(s.rank_of(&b), Some((1, 10)));
        assert_eq!(s.rank_of(&Pubkey::new_unique()), None);
    }

    /// A JSON-RPC node holding `accounts` (address → (owner, data)).
    async fn mock_rpc(accounts: Vec<(Pubkey, [u8; 32], Vec<u8>)>) -> String {
        use axum::{routing::post, Json, Router};
        let accounts: HashMap<String, ([u8; 32], Vec<u8>)> = accounts
            .into_iter()
            .map(|(a, o, d)| (a.to_string(), (o, d)))
            .collect();
        let app = Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let accounts = accounts.clone();
                async move {
                    let result = match req["method"].as_str().unwrap() {
                        "getSlot" => json!(1234),
                        "getLatestBlockhash" => json!({"context": {"slot": 1},
                            "value": {"blockhash": bs58::encode([3u8; 32]).into_string(),
                                "lastValidBlockHeight": 9}}),
                        "getBlockHeight" => json!(8),
                        "getProgramAccounts" => {
                            let f = &req["params"][1]["filters"];
                            assert_eq!(f[0]["memcmp"]["bytes"], bs58::encode(afterglow::QUORUM_DISC).into_string());
                            assert_eq!(f[1]["memcmp"]["offset"], afterglow::Q_OPENER);
                            json!([{"pubkey": bs58::encode([6u8; 32]).into_string(), "account": {
                                "owner": bs58::encode(afterglow::ID).into_string(),
                                "data": [base64::engine::general_purpose::STANDARD.encode([1u8, 2]), "base64"],
                                "lamports": 1, "executable": false, "rentEpoch": 0, "space": 2}}])
                        }
                        "getBalance" => json!({"context": {"slot": 1}, "value": 777}),
                        "getSignatureStatuses" => {
                            let statuses: Vec<Value> = req["params"][0]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|s| match s.as_str().unwrap().as_bytes()[0] {
                                    b'2' => json!({"err": null, "confirmationStatus": "confirmed"}),
                                    b'3' => json!({"err": {"InstructionError": [0, "Custom"]},
                                        "confirmationStatus": "confirmed"}),
                                    b'4' => json!({"err": null, "confirmationStatus": "processed"}),
                                    b'6' => json!({"err": {"InstructionError": [0, "Custom"]},
                                        "confirmationStatus": "processed"}),
                                    _ => Value::Null,
                                })
                                .collect();
                            json!({"context": {"slot": 1}, "value": statuses})
                        }
                        "getGenesisHash" => json!(bs58::encode([9u8; 32]).into_string()),
                        "getEpochSchedule" => json!({"slotsPerEpoch": 432000,
                            "leaderScheduleSlotOffset": 432000, "warmup": false,
                            "firstNormalEpoch": 0, "firstNormalSlot": 0}),
                        "getAccountInfo" => {
                            let addr = req["params"][0].as_str().unwrap();
                            let value = accounts.get(addr).map(|(o, d)| json!({
                                "owner": bs58::encode(o).into_string(),
                                "data": [base64::engine::general_purpose::STANDARD.encode(d), "base64"],
                                "lamports": 1, "executable": false, "rentEpoch": 0, "space": d.len(),
                            }));
                            json!({"context": {"slot": 1}, "value": value})
                        }
                        m => panic!("unexpected {m}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn rpc_chain_reads_accounts() {
        let vote = Pubkey::new_unique();
        let mut fk = vec![0u8; afterglow::FALCON_KEY_LEN];
        fk[..8].copy_from_slice(&afterglow::FALCON_KEY_DISC);
        fk[afterglow::FK_REGISTERED_SLOT..afterglow::FK_REGISTERED_SLOT + 8]
            .copy_from_slice(&42u64.to_le_bytes());
        fk[afterglow::FK_COUNTER..afterglow::FK_COUNTER + 8].copy_from_slice(&3u64.to_le_bytes());
        fk[afterglow::FK_PREPARED..afterglow::FK_PREPARED + PREPARED_LEN].fill(7);
        let pending_vote = Pubkey::new_unique();
        let mut fk2 = fk.clone();
        fk2[afterglow::FK_PENDING_HASH..afterglow::FK_PENDING_HASH + 32].fill(8);
        fk2[afterglow::FK_PENDING_EPOCH..afterglow::FK_PENDING_EPOCH + 8]
            .copy_from_slice(&4u64.to_le_bytes());
        fk2[afterglow::FK_BLS_RECOVERY] = 1;
        let mut latest = vec![0u8; afterglow::LATEST_LEN];
        latest[..8].copy_from_slice(&afterglow::LATEST_DISC);
        latest[afterglow::L_SLOT..afterglow::L_SLOT + 8].copy_from_slice(&99u64.to_le_bytes());
        latest[afterglow::L_MESSAGE_HASH..afterglow::L_MESSAGE_HASH + 32].fill(4);
        let url = mock_rpc(vec![
            (
                Pubkey::new_from_array(STAKES_CURRENT),
                STAKES_PROGRAM_ID,
                stake_set_data(5, &[(vote, 10)]),
            ),
            (
                Pubkey::new_from_array(STAKES_PREVIOUS),
                STAKES_PROGRAM_ID,
                stake_set_data(4, &[(vote, 8)]),
            ),
            (
                afterglow_client::ix::falcon_key_address(&vote),
                afterglow::ID,
                fk,
            ),
            (
                afterglow_client::ix::latest_address(),
                afterglow::ID,
                latest,
            ),
            (
                afterglow_client::ix::falcon_key_address(&pending_vote),
                afterglow::ID,
                fk2,
            ),
        ])
        .await;
        let c = RpcChain::new(url);
        assert_eq!(c.slot().await.unwrap(), 1234);
        assert_eq!(c.genesis().await.unwrap(), [9; 32]);
        assert_eq!(c.epoch_of(432_000 * 5 + 1).await.unwrap(), 5);
        assert_eq!(c.stake_set(5).await.unwrap().unwrap().total_stake(), 10);
        assert_eq!(c.stake_set(4).await.unwrap().unwrap().total_stake(), 8);
        assert!(c.stake_set(6).await.unwrap().is_none());
        let missing = c.falcon_key_info(&Pubkey::new_unique()).await;
        assert_eq!(missing.unwrap(), None);
        let info = c.falcon_key_info(&vote).await.unwrap().unwrap();
        assert_eq!(
            (info.prepared, info.registered_slot),
            ([7; PREPARED_LEN], 42)
        );
        assert_eq!(
            (info.counter, info.pending, info.bls_recovery),
            (3, None, false)
        );
        let info = c.falcon_key_info(&pending_vote).await.unwrap().unwrap();
        assert_eq!(
            (info.pending, info.bls_recovery),
            (Some(([8; 32], 4)), true)
        );
        let l = c.latest().await.unwrap().unwrap();
        assert_eq!((l.slot, l.message_hash), (99, [4; 32]));
        // A Latest from before the message was added: missing, not an error.
        let old = vec![0u8; afterglow::L_MESSAGE];
        assert_eq!(parse_latest(&afterglow::ID, &old).unwrap(), None);
        assert!(parse_latest(&afterglow::ID, &old[..40]).is_err());
        assert_eq!(
            c.stake_set(5).await.unwrap().unwrap().table,
            Pubkey::new_from_array(STAKES_CURRENT)
        );
        assert_eq!(
            c.stake_set(4).await.unwrap().unwrap().table,
            Pubkey::new_from_array(STAKES_PREVIOUS)
        );
        assert_eq!(c.latest_blockhash().await.unwrap(), ([3; 32], 9));
        assert_eq!(c.block_height().await.unwrap(), 8);
        assert_eq!(
            c.quorums_opened_by(&vote).await.unwrap(),
            vec![(Pubkey::new_from_array([6; 32]), vec![1, 2])]
        );
        let mut v4 = vec![0u8; 200];
        v4[..4].copy_from_slice(&3u32.to_le_bytes());
        v4[144] = 1;
        v4[145..193].fill(5);
        assert_eq!(afterglow::vote_bls_key(&v4), Some(Some([5; 48])));
        v4[144] = 0;
        assert_eq!(afterglow::vote_bls_key(&v4), Some(None));
        assert_eq!(c.vote_bls_key(&vote).await.unwrap(), None);
        assert_eq!(c.balance(&vote).await.unwrap(), 777);
        // The mock keys statuses by the signature's first base58 character.
        let sig_starting = |ch: u8| loop {
            let s = Signature::from(rand_bytes());
            if s.to_string().as_bytes()[0] == ch {
                return s;
            }
        };
        for (ch, want) in [
            (b'2', TxStatus::Ok),
            (b'3', TxStatus::Failed),
            (b'4', TxStatus::Pending),
            (b'5', TxStatus::Pending),
            // Failed on a fork that may be dropped: not failed yet.
            (b'6', TxStatus::Pending),
        ] {
            assert_eq!(c.confirm(&sig_starting(ch)).await.unwrap(), want);
        }
    }

    fn rand_bytes() -> [u8; 64] {
        use sha2::{Digest, Sha512};
        Sha512::digest(Pubkey::new_unique()).into()
    }

    #[tokio::test]
    async fn rpc_error_does_not_contain_url() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let c = RpcChain::new(format!("http://{closed}/?api-key=SECRET"));
        let err = c.slot().await.unwrap_err();
        assert!(!format!("{err:#}").contains("SECRET"));
        assert!(!format!("{err:?}").contains("SECRET"));
    }
}
