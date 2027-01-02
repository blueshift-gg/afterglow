//! What the coordinator reads from (and sends to) the cluster.
//!
//! [`Chain`] is the seam between the coordinator's logic and JSON-RPC:
//! [`RpcChain`] talks to a node, [`FakeChain`] (tests) is an in-memory stand-in.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use afterglow::stakes::{StakeSet, STAKES_CURRENT, STAKES_PREVIOUS, STAKES_PROGRAM_ID};
use afterglow::{FalconKey, Latest, PREPARED_LEN};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use solana_epoch_schedule::EpochSchedule;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

/// A stake set (`current` or `previous` account data) the coordinator keeps,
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

    /// The same set, as held by `table` now: a published set is never
    /// changed, only moved from `current` to `previous`.
    pub fn moved_to(&self, table: Pubkey) -> Self {
        Self {
            table,
            ..self.clone()
        }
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

/// The fields of a `FalconKey` account the coordinator checks key actions against.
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
/// reads as missing, so the coordinator sends the `init_latest` that grows it,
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

/// One read of `Latest`, a payer's balance and some quorum accounts
/// ([`Chain::snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The (confirmed) slot it was read at.
    pub slot: u64,
    pub latest: Option<LatestInfo>,
    /// The payer's lamports (0 if it does not exist); `None` if no payer
    /// was asked about.
    pub balance: Option<u64>,
    /// Each quorum's data, in the order asked; `None` if it does not exist
    /// or the program does not own it.
    pub quorums: Vec<Option<Vec<u8>>>,
}

/// The header of an epoch-stakes account (`current` or `previous`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeHeader {
    pub epoch: u64,
    pub total_stake: u64,
    /// Entries; 0 for a zeroed `previous` (a skipped epoch).
    pub count: u16,
}

/// What `getSignatureStatuses` says about a sent transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Not seen, or seen but not yet confirmed.
    Pending,
    /// Confirmed without error.
    Ok,
    /// Landed with an error: the custom program error code, if it was one
    /// (`InstructionError(_, Custom(code))`).
    Failed(Option<u32>),
}

/// Cluster access. Errors are transport or decoding failures; "absent" is
/// `Ok(None)`.
pub trait Chain: Send + Sync + 'static {
    /// The epoch containing `slot`.
    fn epoch_of(&self, slot: u64) -> impl Future<Output = Result<u64>> + Send;
    /// The epoch-stakes set for `epoch`, from `current` or `previous`;
    /// `None` if neither holds it (not published yet, or rotated out).
    fn stake_set(&self, epoch: u64) -> impl Future<Output = Result<Option<OwnedStakeSet>>> + Send;
    /// Each of `votes`' whole `FalconKey` state, in order (one call per 100
    /// votes).
    fn falcon_keys(
        &self,
        votes: &[Pubkey],
    ) -> impl Future<Output = Result<Vec<Option<FalconKeyInfo>>>> + Send;
    /// `vote`'s whole `FalconKey` state.
    fn falcon_key_info(
        &self,
        vote: &Pubkey,
    ) -> impl Future<Output = Result<Option<FalconKeyInfo>>> + Send {
        async move {
            let mut keys = self.falcon_keys(std::slice::from_ref(vote)).await?;
            Ok(keys.pop().flatten())
        }
    }
    /// The compressed BLS key of vote account `vote`; `None` if it is not a
    /// vote account with a BLS key.
    fn vote_bls_key(&self, vote: &Pubkey) -> impl Future<Output = Result<Option<[u8; 48]>>> + Send;
    /// The (confirmed) slot it was read at, and the program's `Latest`
    /// account (`None` before `init_latest`): one call serves as the tip.
    fn latest(&self) -> impl Future<Output = Result<(u64, Option<LatestInfo>)>> + Send;
    /// The cluster's genesis hash.
    fn genesis(&self) -> impl Future<Output = Result<[u8; 32]>> + Send;
    /// Submits a serialized (TXv1) transaction.
    fn send_v1(&self, tx: Vec<u8>) -> impl Future<Output = Result<Signature>> + Send;
    /// What the cluster would do with a serialized (TXv1) transaction now:
    /// `Ok`, or `Failed` if one of its instructions would. Costs nothing.
    fn simulate_v1(&self, tx: Vec<u8>) -> impl Future<Output = Result<TxStatus>> + Send;
    /// Where each of `sigs` stands, in order.
    fn confirm(&self, sigs: &[Signature]) -> impl Future<Output = Result<Vec<TxStatus>>> + Send;
    /// `Latest`, `payer`'s balance (if given) and `quorums`, in one read
    /// (one call per 100 accounts).
    fn snapshot(
        &self,
        payer: Option<&Pubkey>,
        quorums: &[Pubkey],
    ) -> impl Future<Output = Result<Snapshot>> + Send;
    /// The headers of the epoch-stakes `[current, previous]` accounts
    /// (`None`: missing), without their entries.
    fn stake_headers(&self) -> impl Future<Output = Result<[Option<StakeHeader>; 2]>> + Send;
    /// A recent (confirmed) blockhash for new transactions, and the last
    /// block height at which a transaction using it can land.
    fn latest_blockhash(&self) -> impl Future<Output = Result<([u8; 32], u64)>> + Send;
    /// The current (confirmed) block height.
    fn block_height(&self) -> impl Future<Output = Result<u64>> + Send;
    /// Quorum accounts still open whose opener is `opener`: `(address,
    /// data)`. Found among the accounts of `opener`'s recent transactions
    /// (`getProgramAccounts` is gone in Agave 5.0), back to
    /// [`RECOVER_WINDOW`] slots before its newest one.
    fn quorums_opened_by(
        &self,
        opener: &Pubkey,
    ) -> impl Future<Output = Result<Vec<(Pubkey, Vec<u8>)>>> + Send;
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
struct WithContext<T> {
    context: RpcContext,
    value: T,
}

#[derive(Deserialize)]
struct RpcContext {
    slot: u64,
}

impl<T> WithContext<T> {
    fn into_parts(self) -> (u64, T) {
        (self.context.slot, self.value)
    }
}

#[derive(Deserialize)]
struct AccountWire {
    owner: String,
    #[serde(default)]
    lamports: u64,
    data: (String, String),
}

impl AccountWire {
    /// `(owner, data)`.
    fn decode(&self) -> Result<([u8; 32], Vec<u8>)> {
        if self.data.1 != "base64" {
            bail!("unexpected account encoding {}", self.data.1);
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(&self.data.0)
            .context("account data: bad base64")?;
        Ok((decode32(&self.owner).context("owner")?, data))
    }
}

/// How far back quorum recovery looks, in slots before the payer's newest
/// transaction: eight times what a quorum normally lives (its candidate's
/// lifetime, then [`crate::state::CLOSE_DELAY`] before it is closed). A
/// quorum older than that is left open (its rent stays with it) only if
/// `Latest` stood still for that long.
pub const RECOVER_WINDOW: u64 =
    8 * (afterglow_core::CANDIDATE_LIFETIME + crate::state::CLOSE_DELAY);
/// At most this many of the payer's transactions are read.
pub const RECOVER_MAX_TXS: usize = 20_000;
/// `getTransaction` calls in flight during recovery.
const RECOVER_CONCURRENCY: usize = 16;
/// Signatures per `getSignaturesForAddress` page: the RPC limit.
const SIGNATURE_PAGE: usize = 1000;
/// Addresses per `getMultipleAccounts`: the RPC limit.
const MULTIPLE_ACCOUNTS: usize = 100;
/// Signatures per `getSignatureStatuses`: the RPC limit.
const SIGNATURE_STATUSES: usize = 256;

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
        Ok(self.account_at(addr).await?.1)
    }

    /// [`Self::account`] and the slot it was read at.
    async fn account_at(&self, addr: &Pubkey) -> Result<(u64, Option<([u8; 32], Vec<u8>)>)> {
        let r: WithContext<Option<AccountWire>> = self
            .call(
                "getAccountInfo",
                json!([addr.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
            )
            .await?;
        let Some(a) = r.value else {
            return Ok((r.context.slot, None));
        };
        if a.data.1 != "base64" {
            bail!("getAccountInfo: unexpected encoding {}", a.data.1);
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(&a.data.0)
            .context("getAccountInfo: bad base64")?;
        Ok((
            r.context.slot,
            Some((decode32(&a.owner).context("owner")?, data)),
        ))
    }

    /// `getMultipleAccounts` of `addrs` at confirmed, one call per
    /// [`MULTIPLE_ACCOUNTS`], each read no older than the first; `head`:
    /// only each account's first bytes. The slot is the first call's.
    async fn multiple_accounts(
        &self,
        addrs: &[Pubkey],
        head: Option<usize>,
    ) -> Result<WithContext<Vec<Option<AccountWire>>>> {
        let mut slot = None;
        let mut value = Vec::with_capacity(addrs.len());
        for batch in addrs.chunks(MULTIPLE_ACCOUNTS) {
            let batch: Vec<String> = batch.iter().map(Pubkey::to_string).collect();
            let mut config = json!({"encoding": "base64", "commitment": "confirmed"});
            if let Some(len) = head {
                config["dataSlice"] = json!({"offset": 0, "length": len});
            }
            if let Some(s) = slot {
                config["minContextSlot"] = json!(s);
            }
            let r: WithContext<Vec<Option<AccountWire>>> = self
                .call("getMultipleAccounts", json!([batch, config]))
                .await?;
            if r.value.len() != batch.len() {
                bail!(
                    "getMultipleAccounts: {} answers for {}",
                    r.value.len(),
                    batch.len()
                );
            }
            slot.get_or_insert(r.context.slot);
            value.extend(r.value);
        }
        Ok(WithContext {
            context: RpcContext {
                slot: slot.unwrap_or(0),
            },
            value,
        })
    }

    async fn schedule(&self) -> Result<&EpochSchedule> {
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

    async fn falcon_keys(&self, votes: &[Pubkey]) -> Result<Vec<Option<FalconKeyInfo>>> {
        let addrs: Vec<Pubkey> = votes
            .iter()
            .map(afterglow_client::ix::falcon_key_address)
            .collect();
        let (_, accounts) = self.multiple_accounts(&addrs, None).await?.into_parts();
        accounts
            .into_iter()
            .map(|a| {
                let Some(a) = a else { return Ok(None) };
                let (owner, data) = a.decode()?;
                let fk =
                    FalconKey::parse(&owner, &data).map_err(|e| anyhow!("bad FalconKey: {e:?}"))?;
                Ok(Some(FalconKeyInfo {
                    registered_slot: fk.registered_slot(),
                    prepared: *fk.prepared_key(),
                    counter: fk.counter(),
                    pending: fk.pending_key_hash().map(|h| (*h, fk.pending_epoch())),
                    bls_recovery: fk.bls_recovery(),
                }))
            })
            .collect()
    }

    async fn vote_bls_key(&self, vote: &Pubkey) -> Result<Option<[u8; 48]>> {
        Ok(match self.account(vote).await? {
            Some((owner, data)) if owner == VOTE_PROGRAM.to_bytes() => {
                afterglow::vote_bls_key(&data).flatten()
            }
            _ => None,
        })
    }

    async fn latest(&self) -> Result<(u64, Option<LatestInfo>)> {
        let (slot, account) = self
            .account_at(&afterglow_client::ix::latest_address())
            .await?;
        let latest = match account {
            Some((owner, data)) => parse_latest(&owner, &data)?,
            None => None,
        };
        Ok((slot, latest))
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

    async fn simulate_v1(&self, tx: Vec<u8>) -> Result<TxStatus> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(tx);
        let config = json!({"encoding": "base64", "commitment": "confirmed",
            "sigVerify": false, "replaceRecentBlockhash": true});
        let r: WithContext<Value> = self
            .call("simulateTransaction", json!([b64, config]))
            .await?;
        simulated(&r.value)
    }

    async fn confirm(&self, sigs: &[Signature]) -> Result<Vec<TxStatus>> {
        let mut out = Vec::with_capacity(sigs.len());
        for batch in sigs.chunks(SIGNATURE_STATUSES) {
            let batch: Vec<String> = batch.iter().map(Signature::to_string).collect();
            let r: WithContext<Vec<Option<Value>>> =
                self.call("getSignatureStatuses", json!([batch])).await?;
            if r.value.len() != batch.len() {
                bail!(
                    "getSignatureStatuses: {} answers for {}",
                    r.value.len(),
                    batch.len()
                );
            }
            out.extend(r.value.iter().map(|st| tx_status(st.as_ref())));
        }
        Ok(out)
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
        use futures_util::{stream, StreamExt, TryStreamExt};
        #[derive(Deserialize)]
        struct SigWire {
            signature: String,
            slot: u64,
            err: Option<Value>,
        }
        // The payer's successful transactions within the window of its newest.
        let mut sigs = Vec::new();
        let (mut before, mut newest) = (None::<String>, None::<u64>);
        'pages: loop {
            let mut config = json!({"limit": SIGNATURE_PAGE, "commitment": "confirmed"});
            if let Some(b) = &before {
                config["before"] = b.clone().into();
            }
            let page: Vec<SigWire> = self
                .call(
                    "getSignaturesForAddress",
                    json!([opener.to_string(), config]),
                )
                .await?;
            let Some(last) = page.last() else { break };
            before = Some(last.signature.clone());
            for s in &page {
                let newest = *newest.get_or_insert(s.slot);
                if s.slot.saturating_add(RECOVER_WINDOW) < newest || sigs.len() >= RECOVER_MAX_TXS {
                    break 'pages;
                }
                if s.err.as_ref().is_none_or(Value::is_null) {
                    sigs.push(s.signature.clone());
                }
            }
        }
        // Every account they touched, but the payer itself.
        #[derive(Deserialize)]
        struct TxWire {
            transaction: TxBody,
            meta: Option<TxMeta>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TxBody {
            message: TxMessage,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TxMessage {
            account_keys: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TxMeta {
            loaded_addresses: Option<Loaded>,
        }
        #[derive(Deserialize)]
        struct Loaded {
            writable: Vec<String>,
        }
        let txs: Vec<Option<TxWire>> = stream::iter(sigs)
            .map(|sig| async move {
                let params = json!([sig, {
                    "encoding": "json",
                    "commitment": "confirmed",
                    // The coordinator sends TXv1 (SIMD-0385).
                    "maxSupportedTransactionVersion": 1
                }]);
                self.call::<Option<TxWire>>("getTransaction", params).await
            })
            .buffer_unordered(RECOVER_CONCURRENCY)
            .try_collect()
            .await?;
        let mine = opener.to_string();
        let candidates: std::collections::BTreeSet<String> = txs
            .into_iter()
            .flatten()
            .flat_map(|t| {
                let loaded = t
                    .meta
                    .and_then(|m| m.loaded_addresses)
                    .map(|l| l.writable)
                    .unwrap_or_default();
                t.transaction.message.account_keys.into_iter().chain(loaded)
            })
            .filter(|k| *k != mine)
            .collect();
        // Those that are quorums this payer opened, still open.
        let candidates: Vec<String> = candidates.into_iter().collect();
        let mut found = Vec::new();
        for batch in candidates.chunks(MULTIPLE_ACCOUNTS) {
            let r: WithContext<Vec<Option<AccountWire>>> = self
                .call(
                    "getMultipleAccounts",
                    json!([batch, {"encoding": "base64", "commitment": "confirmed"}]),
                )
                .await?;
            for (addr, account) in batch.iter().zip(r.value) {
                let Some(account) = account else { continue };
                let owner = decode32(&account.owner)?;
                let data = base64::engine::general_purpose::STANDARD
                    .decode(&account.data.0)
                    .context("getMultipleAccounts: bad base64")?;
                let opened_by_me = afterglow::Quorum::parse(&owner, &data)
                    .is_ok_and(|q| q.opener() == &opener.to_bytes());
                if opened_by_me {
                    found.push((Pubkey::new_from_array(decode32(addr)?), data));
                }
            }
        }
        Ok(found)
    }

    async fn snapshot(&self, payer: Option<&Pubkey>, quorums: &[Pubkey]) -> Result<Snapshot> {
        let mut addrs = vec![afterglow_client::ix::latest_address()];
        addrs.extend(payer);
        addrs.extend_from_slice(quorums);
        let (slot, mut accounts) = self.multiple_accounts(&addrs, None).await?.into_parts();
        let mut accounts = accounts.drain(..);
        let latest = match accounts.next().flatten() {
            Some(a) => {
                let (owner, data) = a.decode()?;
                parse_latest(&owner, &data)?
            }
            None => None,
        };
        let balance = payer.map(|_| accounts.next().flatten().map_or(0, |a| a.lamports));
        let quorums = accounts
            .map(|a| match a {
                Some(a) => {
                    let (owner, data) = a.decode()?;
                    Ok((owner == afterglow::ID).then_some(data))
                }
                None => Ok(None),
            })
            .collect::<Result<_>>()?;
        Ok(Snapshot {
            slot,
            latest,
            balance,
            quorums,
        })
    }

    async fn stake_headers(&self) -> Result<[Option<StakeHeader>; 2]> {
        use afterglow::stakes::{SE_COUNT, SE_EPOCH, SE_TOTAL_STAKE, STAKES_HEADER_LEN};
        let addrs = [STAKES_CURRENT, STAKES_PREVIOUS].map(Pubkey::new_from_array);
        let (_, accounts) = self
            .multiple_accounts(&addrs, Some(STAKES_HEADER_LEN))
            .await?
            .into_parts();
        let mut out = [None, None];
        for ((addr, account), slot) in addrs.iter().zip(accounts).zip(&mut out) {
            let Some(account) = account else { continue };
            let (owner, data) = account.decode()?;
            if owner != STAKES_PROGRAM_ID {
                bail!("stake account {addr} has the wrong owner");
            }
            if data.len() < STAKES_HEADER_LEN {
                bail!("stake account {addr} is shorter than its header");
            }
            let u64_at = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
            *slot = Some(StakeHeader {
                epoch: u64_at(SE_EPOCH),
                total_stake: u64_at(SE_TOTAL_STAKE),
                count: u16::from_le_bytes([data[SE_COUNT], data[SE_COUNT + 1]]),
            });
        }
        Ok(out)
    }
}

/// One `getSignatureStatuses` answer. Only a confirmed status counts,
/// failed or not: a processed one may be on a fork that is dropped.
/// The custom program error code in a transaction error, if it was one.
fn custom_code(err: &Value) -> Option<u32> {
    err["InstructionError"][1]["Custom"]
        .as_u64()
        .map(|c| c as u32)
}

/// A `simulateTransaction` result. An error outside the instructions (an
/// empty payer, say) says nothing about the request: `Err`.
fn simulated(value: &Value) -> Result<TxStatus> {
    match value.get("err") {
        Some(Value::Null) => Ok(TxStatus::Ok),
        Some(err) if err.get("InstructionError").is_some() => {
            Ok(TxStatus::Failed(custom_code(err)))
        }
        err => bail!("simulateTransaction: {err:?}"),
    }
}

fn tx_status(st: Option<&Value>) -> TxStatus {
    match st {
        Some(st)
            if matches!(
                st["confirmationStatus"].as_str(),
                Some("confirmed" | "finalized")
            ) =>
        {
            if st["err"].is_null() {
                TxStatus::Ok
            } else {
                TxStatus::Failed(custom_code(&st["err"]))
            }
        }
        _ => TxStatus::Pending,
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

    #[test]
    fn simulation_results() {
        let failed = |e| json!({"err": {"InstructionError": [0, e]}, "logs": []});
        assert_eq!(simulated(&json!({"err": null})).unwrap(), TxStatus::Ok);
        assert_eq!(
            simulated(&failed(json!({"Custom": 12}))).unwrap(),
            TxStatus::Failed(Some(12))
        );
        assert_eq!(
            simulated(&failed(json!("ProgramFailedToComplete"))).unwrap(),
            TxStatus::Failed(None)
        );
        assert!(simulated(&json!({"err": "AccountNotFound"})).is_err());
        assert!(simulated(&json!({})).is_err());
    }

    fn quorum_data(slot: u64, opener: &Pubkey) -> Vec<u8> {
        let mut q = vec![0u8; afterglow::quorum_len(3)];
        q[..8].copy_from_slice(&afterglow::QUORUM_DISC);
        q[afterglow::Q_SLOT..afterglow::Q_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        q[afterglow::Q_OPENER..afterglow::Q_OPENER + 32].copy_from_slice(opener.as_ref());
        q[afterglow::Q_BITMAP_LEN..afterglow::Q_BITMAP_LEN + 4]
            .copy_from_slice(&3u32.to_le_bytes());
        q
    }

    /// Without `getProgramAccounts` (gone in Agave 5.0): the quorums still
    /// open among the accounts of the payer's recent transactions, back to
    /// [`RECOVER_WINDOW`] slots before its newest one.
    #[tokio::test]
    async fn recovers_open_quorums_from_the_payers_transactions() {
        let payer = Pubkey::new_unique();
        let (mine, closed, theirs, other) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let old_mine = Pubkey::new_unique();
        let newest = 100_000;
        let tx = |slot, keys: Vec<Pubkey>, fetchable| MockTx {
            signature: Signature::from(rand_bytes()),
            slot,
            keys,
            fetchable,
        };
        let txs = vec![
            tx(
                newest,
                vec![payer, mine, afterglow_client::ix::latest_address()],
                true,
            ),
            tx(newest - 10, vec![payer, closed], true),
            tx(newest - 20, vec![payer, theirs, other], true),
            // Past the window: never fetched, even with an open quorum in it.
            tx(newest - RECOVER_WINDOW - 1, vec![payer, old_mine], false),
        ];
        let url = mock_rpc_with(
            vec![
                (mine, afterglow::ID, quorum_data(newest, &payer)),
                (
                    theirs,
                    afterglow::ID,
                    quorum_data(newest, &Pubkey::new_unique()),
                ),
                (other, [7; 32], vec![1, 2, 3]),
                (old_mine, afterglow::ID, quorum_data(1, &payer)),
            ],
            txs,
        )
        .await;
        let found = RpcChain::new(url).quorums_opened_by(&payer).await.unwrap();
        assert_eq!(found, vec![(mine, quorum_data(newest, &payer))]);
    }

    /// A JSON-RPC node holding `accounts` (address → (owner, data)).
    async fn mock_rpc(accounts: Vec<(Pubkey, [u8; 32], Vec<u8>)>) -> String {
        mock_rpc_with(accounts, vec![]).await
    }

    /// One of the payer's transactions in [`mock_rpc_with`]: its signature,
    /// slot, account keys, and whether `getTransaction` may be asked for it.
    #[derive(Clone)]
    struct MockTx {
        signature: Signature,
        slot: u64,
        keys: Vec<Pubkey>,
        fetchable: bool,
    }

    /// [`mock_rpc`] plus the payer's history, newest first, served two
    /// signatures a page.
    async fn mock_rpc_with(accounts: Vec<(Pubkey, [u8; 32], Vec<u8>)>, txs: Vec<MockTx>) -> String {
        use axum::{routing::post, Json, Router};
        let accounts: HashMap<String, ([u8; 32], Vec<u8>)> = accounts
            .into_iter()
            .map(|(a, o, d)| (a.to_string(), (o, d)))
            .collect();
        let account_json = |accounts: &HashMap<String, ([u8; 32], Vec<u8>)>, addr: &str| {
            accounts.get(addr).map(|(o, d)| {
                json!({
                    "owner": bs58::encode(o).into_string(),
                    "data": [base64::engine::general_purpose::STANDARD.encode(d), "base64"],
                    "lamports": 1000 + d.len(), "executable": false, "rentEpoch": 0, "space": d.len(),
                })
            })
        };
        let app = Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let accounts = accounts.clone();
                let txs = txs.clone();
                async move {
                    let result = match req["method"].as_str().unwrap() {
                        "getSlot" => json!(1234),
                        "getLatestBlockhash" => json!({"context": {"slot": 1},
                            "value": {"blockhash": bs58::encode([3u8; 32]).into_string(),
                                "lastValidBlockHeight": 9}}),
                        "getBlockHeight" => json!(8),
                        "getSignaturesForAddress" => {
                            let before = req["params"][1]["before"].as_str().map(|b| b.to_string());
                            let start = match before {
                                Some(b) => txs.iter().position(|t| t.signature.to_string() == b).unwrap() + 1,
                                None => 0,
                            };
                            let page: Vec<Value> = txs[start.min(txs.len())..]
                                .iter()
                                .take(2)
                                .map(|t| json!({"signature": t.signature.to_string(), "slot": t.slot, "err": null}))
                                .collect();
                            json!(page)
                        }
                        "getTransaction" => {
                            let sig = req["params"][0].as_str().unwrap();
                            let t = txs.iter().find(|t| t.signature.to_string() == sig).unwrap();
                            assert!(t.fetchable, "fetched a transaction outside the window");
                            let keys: Vec<String> = t.keys.iter().map(|k| k.to_string()).collect();
                            json!({"slot": t.slot, "transaction": {"signatures": [sig],
                                "message": {"accountKeys": keys}},
                                "meta": {"err": null, "loadedAddresses": {"writable": [], "readonly": []}}})
                        }
                        "getMultipleAccounts" => {
                            let addrs = req["params"][0].as_array().unwrap();
                            assert!(addrs.len() <= 100, "over the RPC limit");
                            let slice = &req["params"][1]["dataSlice"];
                            let value: Vec<Value> = addrs
                                .iter()
                                .map(|a| {
                                    let mut j = account_json(&accounts, a.as_str().unwrap())?;
                                    if let (Some(o), Some(l)) = (slice["offset"].as_u64(), slice["length"].as_u64()) {
                                        let d = base64::engine::general_purpose::STANDARD
                                            .decode(j["data"][0].as_str().unwrap())
                                            .unwrap();
                                        let end = ((o + l) as usize).min(d.len());
                                        let part = &d[(o as usize).min(end)..end];
                                        j["data"][0] = base64::engine::general_purpose::STANDARD.encode(part).into();
                                    }
                                    Some(j)
                                })
                                .map(|j| j.unwrap_or(Value::Null))
                                .collect();
                            json!({"context": {"slot": 1}, "value": value})
                        }
                        "getBalance" => json!({"context": {"slot": 1}, "value": 777}),
                        "getSignatureStatuses" => {
                            let sigs = req["params"][0].as_array().unwrap();
                            assert!(sigs.len() <= 256, "over the RPC limit");
                            let statuses: Vec<Value> = sigs
                                .iter()
                                .map(|s| match s.as_str().unwrap().as_bytes()[0] {
                                    b'2' => json!({"err": null, "confirmationStatus": "confirmed"}),
                                    b'3' => json!({"err": {"InstructionError": [0, "Custom"]},
                                        "confirmationStatus": "confirmed"}),
                                    b'4' => json!({"err": null, "confirmationStatus": "processed"}),
                                    b'6' => json!({"err": {"InstructionError": [0, "Custom"]},
                                        "confirmationStatus": "processed"}),
                                    b'7' => json!({"err": {"InstructionError": [1, {"Custom": 25}]},
                                        "confirmationStatus": "finalized"}),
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
                            json!({"context": {"slot": 1234}, "value": value})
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
        assert_eq!(c.genesis().await.unwrap(), [9; 32]);
        assert_eq!(c.epoch_of(432_000 * 5 + 1).await.unwrap(), 5);
        assert_eq!(c.stake_set(5).await.unwrap().unwrap().total_stake(), 10);
        assert_eq!(c.stake_set(4).await.unwrap().unwrap().total_stake(), 8);
        assert!(c.stake_set(6).await.unwrap().is_none());
        // In order, one call per 100 (the mock refuses more).
        let mut votes = vec![Pubkey::new_unique(); 130];
        votes[0] = vote;
        votes[129] = pending_vote;
        let infos = c.falcon_keys(&votes).await.unwrap();
        assert_eq!(infos.len(), 130);
        assert_eq!(infos.iter().flatten().count(), 2);
        assert_eq!(infos[1], None);
        let info = infos[0].unwrap();
        assert_eq!(
            (info.prepared, info.registered_slot),
            ([7; PREPARED_LEN], 42)
        );
        assert_eq!(
            (info.counter, info.pending, info.bls_recovery),
            (3, None, false)
        );
        let info = infos[129].unwrap();
        assert_eq!(
            (info.pending, info.bls_recovery),
            (Some(([8; 32], 4)), true)
        );
        let (slot, l) = c.latest().await.unwrap();
        // The tip slot is the read's context slot.
        assert_eq!(slot, 1234);
        let l = l.unwrap();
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
        let mut v4 = vec![0u8; 200];
        v4[..4].copy_from_slice(&3u32.to_le_bytes());
        v4[144] = 1;
        v4[145..193].fill(5);
        assert_eq!(afterglow::vote_bls_key(&v4), Some(Some([5; 48])));
        v4[144] = 0;
        assert_eq!(afterglow::vote_bls_key(&v4), Some(None));
        assert_eq!(c.vote_bls_key(&vote).await.unwrap(), None);
        // One read: Latest, the payer's lamports, the quorums (only the
        // program's), in order, past one call's worth of addresses.
        let payer = afterglow_client::ix::falcon_key_address(&vote);
        let mut quorums = vec![Pubkey::new_unique(); 150];
        quorums[3] = afterglow_client::ix::latest_address();
        quorums[120] = Pubkey::new_from_array(STAKES_CURRENT);
        let snap = c.snapshot(Some(&payer), &quorums).await.unwrap();
        assert_eq!(snap.latest.unwrap().slot, 99);
        assert_eq!(snap.balance, Some(1000 + afterglow::FALCON_KEY_LEN as u64));
        assert_eq!(snap.quorums.len(), 150);
        assert!(snap.quorums[3].is_some());
        assert!(snap.quorums[120].is_none(), "not the program's");
        assert_eq!(snap.quorums.iter().flatten().count(), 1);
        let unfunded = c.snapshot(Some(&Pubkey::new_unique()), &[]).await.unwrap();
        assert_eq!(unfunded.balance, Some(0));
        assert_eq!(c.snapshot(None, &[]).await.unwrap().balance, None);
        // Only the stake accounts' headers.
        let [cur, prev] = c.stake_headers().await.unwrap();
        assert_eq!(
            cur,
            Some(StakeHeader {
                epoch: 5,
                total_stake: 10,
                count: 1
            })
        );
        assert_eq!(prev.map(|h| (h.epoch, h.total_stake)), Some((4, 8)));
        // The mock keys statuses by the signature's first base58 character.
        let sig_starting = |ch: u8| loop {
            let s = Signature::from(rand_bytes());
            if s.to_string().as_bytes()[0] == ch {
                return s;
            }
        };
        let cases = [
            (b'2', TxStatus::Ok),
            (b'3', TxStatus::Failed(None)),
            (b'7', TxStatus::Failed(Some(25))),
            (b'4', TxStatus::Pending),
            (b'5', TxStatus::Pending),
            // Failed on a fork that may be dropped: not failed yet.
            (b'6', TxStatus::Pending),
        ];
        // One call for all of them, answers in order; more than one call's
        // worth (256) is split.
        let sigs: Vec<Signature> = cases
            .iter()
            .cycle()
            .take(300)
            .map(|(ch, _)| sig_starting(*ch))
            .collect();
        let want: Vec<TxStatus> = cases.iter().cycle().take(300).map(|c| c.1).collect();
        assert_eq!(c.confirm(&sigs).await.unwrap(), want);
        assert_eq!(c.confirm(&[]).await.unwrap(), vec![]);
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
        let err = c.latest().await.unwrap_err();
        assert!(!format!("{err:#}").contains("SECRET"));
        assert!(!format!("{err:?}").contains("SECRET"));
    }
}
