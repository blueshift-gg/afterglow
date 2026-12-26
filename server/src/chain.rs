//! What the server reads from (and sends to) the cluster.
//!
//! [`Chain`] is the seam between the server's logic and JSON-RPC:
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
    /// `vote`'s registered Falcon key: the prepared key and the counter.
    fn falcon_key(
        &self,
        vote: &Pubkey,
    ) -> impl Future<Output = Result<Option<([u8; PREPARED_LEN], u64)>>> + Send;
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
    /// A recent (confirmed) blockhash for new transactions.
    fn latest_blockhash(&self) -> impl Future<Output = Result<[u8; 32]>> + Send;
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
struct WithContext<T> {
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

    async fn falcon_key(&self, vote: &Pubkey) -> Result<Option<([u8; PREPARED_LEN], u64)>> {
        let addr = afterglow_client::ix::falcon_key_address(vote);
        let Some((owner, data)) = self.account(&addr).await? else {
            return Ok(None);
        };
        let fk = FalconKey::parse(&owner, &data).map_err(|e| anyhow!("bad FalconKey: {e:?}"))?;
        Ok(Some((*fk.prepared_key(), fk.counter())))
    }

    async fn latest(&self) -> Result<Option<LatestInfo>> {
        let Some((owner, data)) = self
            .account(&afterglow_client::ix::latest_address())
            .await?
        else {
            return Ok(None);
        };
        let l = Latest::parse(&owner, &data).map_err(|e| anyhow!("bad Latest: {e:?}"))?;
        Ok(Some(LatestInfo {
            slot: l.slot(),
            quorum: Pubkey::new_from_array(*l.quorum()),
            message_hash: *l.message_hash(),
        }))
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
            Some(Some(st)) if !st["err"].is_null() => TxStatus::Failed,
            Some(Some(st))
                if matches!(
                    st["confirmationStatus"].as_str(),
                    Some("confirmed" | "finalized")
                ) =>
            {
                TxStatus::Ok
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

    async fn latest_blockhash(&self) -> Result<[u8; 32]> {
        #[derive(Deserialize)]
        struct Wire {
            blockhash: String,
        }
        let r: WithContext<Wire> = self
            .call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))
            .await?;
        decode32(&r.value.blockhash).context("getLatestBlockhash")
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

// ---------------------------------------------------------------- FakeChain

#[cfg(test)]
pub use fake::*;

#[cfg(test)]
mod fake {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Mutex;

    use afterglow::*;
    use afterglow_client::quorum::signature_valid;
    use sha2::{Digest, Sha256};

    /// In-memory [`Chain`] for tests. Epochs are `slot / slots_per_epoch`.
    /// Sent transactions are decoded and run against a model of the
    /// program (`init_latest`, `open`, `verify`, `close`; key-management
    /// instructions just succeed), atomically per transaction.
    #[derive(Default)]
    pub struct FakeChain {
        pub inner: Mutex<FakeState>,
    }

    /// One decoded instruction of a sent transaction.
    #[derive(Clone, Debug)]
    pub struct FakeIx {
        pub program: Pubkey,
        pub accounts: Vec<Pubkey>,
        pub data: Vec<u8>,
    }

    impl FakeIx {
        pub fn tag(&self) -> u8 {
            self.data[0]
        }

        /// The ranks of a `verify` instruction.
        pub fn verify_ranks(&self) -> Vec<u16> {
            self.data[1..]
                .chunks(2 + FALCON_SIG_LEN)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect()
        }
    }

    #[derive(Clone, Debug)]
    pub struct SentTx {
        pub payer: Pubkey,
        pub ixs: Vec<FakeIx>,
        pub cu_limit: Option<u32>,
        pub priority_fee: Option<u64>,
        /// Whether the program model accepted it.
        pub ok: bool,
    }

    impl SentTx {
        /// The program instruction tags, in order.
        pub fn tags(&self) -> Vec<u8> {
            self.ixs.iter().map(FakeIx::tag).collect()
        }
    }

    #[derive(Default)]
    pub struct FakeState {
        pub slot: u64,
        pub slots_per_epoch: u64,
        pub genesis: [u8; 32],
        /// Stake-set account data by epoch.
        pub stake_sets: HashMap<u64, Vec<u8>>,
        pub falcon_keys: HashMap<Pubkey, ([u8; PREPARED_LEN], u64)>,
        pub latest: Option<LatestInfo>,
        pub sent: Vec<SentTx>,
        /// Program-owned accounts (quorums).
        pub accounts: HashMap<Pubkey, Vec<u8>>,
        pub statuses: HashMap<Signature, TxStatus>,
        /// Instructions with these tags fail.
        pub fail_tags: HashSet<u8>,
        pub balance: u64,
        /// `falcon_key` fails (RPC error) while set.
        pub fail_falcon_key: bool,
        /// Number of `falcon_key` calls (to observe caching).
        pub falcon_key_fetches: usize,
        /// Number of `stake_set` calls.
        pub stake_set_fetches: usize,
    }

    impl FakeChain {
        pub fn new(genesis: [u8; 32], slots_per_epoch: u64) -> Self {
            Self {
                inner: Mutex::new(FakeState {
                    genesis,
                    slots_per_epoch,
                    ..Default::default()
                }),
            }
        }

        pub fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
            f(&mut self.inner.lock().unwrap())
        }
    }

    pub const FAKE_BLOCKHASH: [u8; 32] = [0xbb; 32];

    fn u64_at(d: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
    }

    /// Decodes a `build_v1` transaction: version byte ‖ message ‖ signature.
    fn decode(tx: &[u8]) -> (SentTx, Signature) {
        use solana_message::v1;
        assert_eq!(tx[0], v1::V1_PREFIX);
        let m = v1::deserialize(&tx[1..tx.len() - 64]).expect("decodes");
        let keys: Vec<Pubkey> = m
            .account_keys
            .iter()
            .map(|k| Pubkey::new_from_array(k.to_bytes()))
            .collect();
        let ixs = m
            .instructions
            .iter()
            .map(|ix| FakeIx {
                program: keys[ix.program_id_index as usize],
                accounts: ix.accounts.iter().map(|i| keys[*i as usize]).collect(),
                data: ix.data.clone(),
            })
            .collect();
        let sig: [u8; 64] = tx[tx.len() - 64..].try_into().unwrap();
        (
            SentTx {
                payer: keys[0],
                ixs,
                cu_limit: m.config.compute_unit_limit,
                priority_fee: m.config.priority_fee,
                ok: false,
            },
            Signature::from(sig),
        )
    }

    impl FakeState {
        fn epoch_of(&self, slot: u64) -> u64 {
            slot / self.slots_per_epoch
        }

        /// Runs one instruction against `accounts` / `latest`.
        fn exec(
            &self,
            ix: &FakeIx,
            accounts: &mut HashMap<Pubkey, Vec<u8>>,
            latest: &mut Option<LatestInfo>,
        ) -> Result<(), &'static str> {
            if ix.program.to_bytes() != ID {
                return Err("unknown program");
            }
            let tag = *ix.data.first().ok_or("empty")?;
            if self.fail_tags.contains(&tag) {
                return Err("injected failure");
            }
            let a = &ix.accounts;
            match tag {
                INIT_LATEST => {
                    if latest.is_some() {
                        return Err("AlreadyInitialized");
                    }
                    *latest = Some(LatestInfo {
                        slot: 0,
                        quorum: Pubkey::default(),
                        message_hash: [0; 32],
                    });
                }
                OPEN => {
                    let message: [u8; MESSAGE_LEN] =
                        ix.data[1..].try_into().map_err(|_| "BadInstruction")?;
                    let slot = afterglow_client::ix::message_slot(&message);
                    if a[1] != afterglow_client::ix::quorum_address(slot, &message) {
                        return Err("WrongPda");
                    }
                    if accounts.contains_key(&a[1]) {
                        return Err("AlreadyInitialized");
                    }
                    let epoch = self.epoch_of(slot);
                    let data = self.stake_sets.get(&epoch).ok_or("WrongEpoch")?;
                    let set = StakeSet::parse_data(data).unwrap();
                    let mut q = vec![0u8; quorum_len(set.len())];
                    q[..8].copy_from_slice(&QUORUM_DISC);
                    q[Q_SLOT..Q_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
                    q[Q_EPOCH..Q_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
                    q[Q_TABLE..Q_TABLE + 32].copy_from_slice(a[2].as_ref());
                    q[Q_TOTAL..Q_TOTAL + 8].copy_from_slice(&set.total_stake().to_le_bytes());
                    q[Q_OPENER..Q_OPENER + 32].copy_from_slice(a[0].as_ref());
                    q[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].copy_from_slice(&message);
                    q[Q_BITMAP_LEN..Q_BITMAP_LEN + 4]
                        .copy_from_slice(&(set.len() as u32).to_le_bytes());
                    accounts.insert(a[1], q);
                }
                VERIFY => {
                    let items = &ix.data[1..];
                    let n = items.len() / (2 + FALCON_SIG_LEN);
                    if items.is_empty()
                        || !items.len().is_multiple_of(2 + FALCON_SIG_LEN)
                        || n > MAX_VERIFY
                        || a.len() != 3 + n
                    {
                        return Err("BadInstruction");
                    }
                    if latest.is_none() {
                        return Err("WrongPda");
                    }
                    let q = accounts.get_mut(&a[0]).ok_or("NotOwned")?;
                    let slot = u64_at(q, Q_SLOT);
                    let data = self
                        .stake_sets
                        .get(&u64_at(q, Q_EPOCH))
                        .ok_or("WrongEpoch")?;
                    let set = StakeSet::parse_data(data).unwrap();
                    let message: [u8; MESSAGE_LEN] =
                        q[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].try_into().unwrap();
                    let mut signed = u64_at(q, Q_SIGNED);
                    let mut signers =
                        u32::from_le_bytes(q[Q_SIGNERS..Q_SIGNERS + 4].try_into().unwrap());
                    for (i, item) in items.chunks(2 + FALCON_SIG_LEN).enumerate() {
                        let rank = u16::from_le_bytes([item[0], item[1]]) as usize;
                        let sig: [u8; FALCON_SIG_LEN] = item[2..].try_into().unwrap();
                        let (vote, stake) = set.entry(rank).ok_or("BadRank")?;
                        let vote = Pubkey::new_from_array(*vote);
                        if a[3 + i] != afterglow_client::ix::falcon_key_address(&vote) {
                            return Err("WrongPda");
                        }
                        let (prepared, _) = self.falcon_keys.get(&vote).ok_or("NotRegistered")?;
                        if !signature_valid(prepared, &message, &sig) {
                            return Err("BadFalconSignature");
                        }
                        let bit = &mut q[Q_BITMAP + rank / 8];
                        if *bit >> (rank % 8) & 1 == 0 {
                            *bit |= 1 << (rank % 8);
                            signed += stake;
                            signers += 1;
                        }
                    }
                    q[Q_SIGNED..Q_SIGNED + 8].copy_from_slice(&signed.to_le_bytes());
                    q[Q_SIGNERS..Q_SIGNERS + 4].copy_from_slice(&signers.to_le_bytes());
                    if q[Q_STATUS] == 0 && set.meets(signed, THRESHOLD_BPS) {
                        q[Q_STATUS] = 1;
                        if latest.is_some_and(|l| slot > l.slot) {
                            *latest = Some(LatestInfo {
                                slot,
                                quorum: a[0],
                                message_hash: Sha256::digest(message).into(),
                            });
                        }
                    }
                }
                CLOSE => {
                    let q = accounts.get(&a[0]).ok_or("NotOwned")?;
                    if latest.is_none_or(|l| l.slot <= u64_at(q, Q_SLOT)) {
                        return Err("NotSuperseded");
                    }
                    if q[Q_OPENER..Q_OPENER + 32] != a[1].to_bytes() {
                        return Err("WrongOpener");
                    }
                    accounts.remove(&a[0]);
                }
                REGISTER | ROTATE | REQUEST_REREGISTER | CANCEL_REREGISTER | FINISH_REREGISTER
                | SET_BLS_RECOVERY => {}
                _ => return Err("BadInstruction"),
            }
            Ok(())
        }
    }

    impl Chain for FakeChain {
        async fn slot(&self) -> Result<u64> {
            Ok(self.with(|s| s.slot))
        }

        async fn epoch_of(&self, slot: u64) -> Result<u64> {
            Ok(self.with(|s| slot / s.slots_per_epoch))
        }

        async fn stake_set(&self, epoch: u64) -> Result<Option<OwnedStakeSet>> {
            let data = self.with(|s| {
                s.stake_set_fetches += 1;
                s.stake_sets.get(&epoch).cloned()
            });
            data.map(|d| OwnedStakeSet::new(Pubkey::new_from_array(STAKES_CURRENT), d))
                .transpose()
        }

        async fn falcon_key(&self, vote: &Pubkey) -> Result<Option<([u8; PREPARED_LEN], u64)>> {
            self.with(|s| {
                s.falcon_key_fetches += 1;
                if s.fail_falcon_key {
                    bail!("injected RPC failure");
                }
                Ok(s.falcon_keys.get(vote).copied())
            })
        }

        async fn latest(&self) -> Result<Option<LatestInfo>> {
            Ok(self.with(|s| s.latest))
        }

        async fn genesis(&self) -> Result<[u8; 32]> {
            Ok(self.with(|s| s.genesis))
        }

        async fn send_v1(&self, tx: Vec<u8>) -> Result<Signature> {
            let (mut sent, sig) = decode(&tx);
            self.with(|s| {
                let mut accounts = s.accounts.clone();
                let mut latest = s.latest;
                sent.ok = sent
                    .ixs
                    .iter()
                    .all(|ix| s.exec(ix, &mut accounts, &mut latest).is_ok());
                if sent.ok {
                    s.accounts = accounts;
                    s.latest = latest;
                }
                let status = if sent.ok {
                    TxStatus::Ok
                } else {
                    TxStatus::Failed
                };
                s.statuses.insert(sig, status);
                s.sent.push(sent);
            });
            Ok(sig)
        }

        async fn confirm(&self, sig: &Signature) -> Result<TxStatus> {
            Ok(self.with(|s| s.statuses.get(sig).copied().unwrap_or(TxStatus::Pending)))
        }

        async fn quorum_account(&self, addr: &Pubkey) -> Result<Option<Vec<u8>>> {
            Ok(self.with(|s| s.accounts.get(addr).cloned()))
        }

        async fn latest_blockhash(&self) -> Result<[u8; 32]> {
            Ok(FAKE_BLOCKHASH)
        }

        async fn balance(&self, _addr: &Pubkey) -> Result<u64> {
            Ok(self.with(|s| s.balance))
        }
    }

    /// Builds epoch-stakes account data: `entries` must be ordered by stake desc.
    pub fn stake_set_data(epoch: u64, entries: &[(Pubkey, u64)]) -> Vec<u8> {
        use afterglow::stakes::*;
        let n = entries.len();
        let total: u64 = entries.iter().map(|e| e.1).sum();
        let mut d = vec![0u8; STAKES_HEADER_LEN + n * STAKES_ENTRY_LEN];
        d[SE_EPOCH..SE_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
        d[SE_TOTAL_STAKE..SE_TOTAL_STAKE + 8].copy_from_slice(&total.to_le_bytes());
        d[SE_COUNT..SE_COUNT + 2].copy_from_slice(&(n as u16).to_le_bytes());
        for (i, (vote, stake)) in entries.iter().enumerate() {
            let s = STAKES_HEADER_LEN + i * 8;
            d[s..s + 8].copy_from_slice(&stake.to_le_bytes());
            let a = STAKES_HEADER_LEN + n * 8 + i * 32;
            d[a..a + 32].copy_from_slice(vote.as_ref());
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fk[afterglow::FK_COUNTER..afterglow::FK_COUNTER + 8].copy_from_slice(&3u64.to_le_bytes());
        fk[afterglow::FK_PREPARED..afterglow::FK_PREPARED + PREPARED_LEN].fill(7);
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
        ])
        .await;
        let c = RpcChain::new(url);
        assert_eq!(c.slot().await.unwrap(), 1234);
        assert_eq!(c.genesis().await.unwrap(), [9; 32]);
        assert_eq!(c.epoch_of(432_000 * 5 + 1).await.unwrap(), 5);
        assert_eq!(c.stake_set(5).await.unwrap().unwrap().total_stake(), 10);
        assert_eq!(c.stake_set(4).await.unwrap().unwrap().total_stake(), 8);
        assert!(c.stake_set(6).await.unwrap().is_none());
        assert_eq!(
            c.falcon_key(&vote).await.unwrap(),
            Some(([7; PREPARED_LEN], 3))
        );
        assert_eq!(c.falcon_key(&Pubkey::new_unique()).await.unwrap(), None);
        let l = c.latest().await.unwrap().unwrap();
        assert_eq!((l.slot, l.message_hash), (99, [4; 32]));
        assert_eq!(
            c.stake_set(5).await.unwrap().unwrap().table,
            Pubkey::new_from_array(STAKES_CURRENT)
        );
        assert_eq!(
            c.stake_set(4).await.unwrap().unwrap().table,
            Pubkey::new_from_array(STAKES_PREVIOUS)
        );
        assert_eq!(c.latest_blockhash().await.unwrap(), [3; 32]);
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
