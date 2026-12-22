#![allow(dead_code)]
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use afterglow_aggregator::{
    blobs,
    config::{Config, ObjectStoreConfig},
    epoch::{ChainView, EpochClock},
    registry,
    state::{AppState, Inner, KeyCache},
};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::message::Attestation;
use afterglow_core::registration::Registration;
use afterglow_core::token::ApiToken;
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    ObjectStoreExt, PutMultipartOptions, PutOptions, PutPayload, PutResult, memory::InMemory,
};
use sha2::{Digest, Sha256};
use solana_keypair::Keypair;
use solana_signer::Signer;
use sqlx::PgPool;

pub const GENESIS: [u8; 32] = [9; 32];
pub const EPOCH_LEN: u64 = 432_000;
pub const STAKES: [u64; 5] = [30, 20, 15, 10, 5];
pub const MSG_A: ([u8; 32], [u8; 32]) = ([0xA1; 32], [0xA2; 32]);
pub const MSG_B: ([u8; 32], [u8; 32]) = ([0xB1; 32], [0xB2; 32]);

pub fn config() -> Config {
    Config {
        listen_addr: "127.0.0.1:0".into(),
        database_url: String::new(),
        genesis_hash: GENESIS,
        rpc_url: String::new(),
        threshold_bps: 6000,
        conflict_threshold_bps: 2000,
        hot_window_secs: 604_800,
        workers: 1,
        claim_batch: 512,
        max_batch_items: 256,
        rate_limit_per_sec: 50,
        rate_limit_burst: 20_000,
        min_rotation_interval_secs: 600,
        max_clock_skew_secs: 300,
        stake_poll_secs: 30,
        prune_interval_secs: 300,
        db_max_connections: 4,
        verify_wait_ms: 1000,
        upload_interval_ms: 500,
        object_store: ObjectStoreConfig::Local {
            path: "/tmp/x".into(),
        },
    }
}

pub struct Signer5 {
    pub kp: Keypair,
    pub identity: [u8; 32],
    pub key: AttestationSigner,
    pub reg_id: i64,
}

/// An object store that delegates to an [`InMemory`] store but fails every
/// write while `fail_puts` is set, and never completes a write while
/// `hang_puts` is set. Reads, lists and deletes always work.
#[derive(Debug)]
pub struct FlakyStore {
    pub inner: Arc<InMemory>,
    fail_puts: AtomicBool,
    hang_puts: AtomicBool,
}

impl FlakyStore {
    pub fn new(inner: Arc<InMemory>) -> Self {
        FlakyStore {
            inner,
            fail_puts: AtomicBool::new(false),
            hang_puts: AtomicBool::new(false),
        }
    }

    pub fn hang_puts(&self, hang: bool) {
        self.hang_puts.store(hang, Ordering::SeqCst);
    }

    pub fn fail_puts(&self, fail: bool) {
        self.fail_puts.store(fail, Ordering::SeqCst);
    }

    async fn check(&self, location: &Path) -> object_store::Result<()> {
        if self.hang_puts.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(object_store::Error::Generic {
                store: "flaky",
                source: format!("injected put failure for {location}").into(),
            });
        }
        Ok(())
    }
}

impl std::fmt::Display for FlakyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FlakyStore({})", self.inner)
    }
}

#[async_trait::async_trait]
impl ObjectStore for FlakyStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        self.check(location).await?;
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.check(location).await?;
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures_util::stream::BoxStream<'static, object_store::Result<Path>>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.check(to).await?;
        self.inner.copy_opts(from, to, options).await
    }
}

pub struct Fx {
    pub st: AppState,
    /// The backing store: read and write it directly, bypassing `flaky`.
    pub store: Arc<InMemory>,
    /// The store the state uses; `flaky.fail_puts(true)` makes its writes fail.
    pub flaky: Arc<FlakyStore>,
    pub signers: Vec<Signer5>,
}

pub fn slot_in(epoch: u64, off: u64) -> u64 {
    epoch * EPOCH_LEN + off
}

/// Insert a real, signed registration and add it to the key cache.
pub async fn register(
    db: &PgPool,
    st: &AppState,
    kp: &Keypair,
    seed: u8,
) -> (i64, AttestationSigner) {
    let key = AttestationSigner::from_seed([seed; 32]);
    let reg = Registration {
        genesis_hash: GENESIS,
        identity: kp.pubkey().to_bytes(),
        mldsa44_public_key: key.public_key(),
        api_token_sha256: ApiToken::from_seed(&[seed; 32]).sha256(),
        timestamp: 1_700_000_000 + u64::from(seed),
    };
    let msg = reg.to_message();
    let om = solana_offchain_message::OffchainMessage::new(0, msg.as_bytes()).unwrap();
    let sig: [u8; 64] = om.sign(kp).unwrap().into();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(reg.identity.to_vec())
    .bind(key.public_key())
    .bind(&msg)
    .bind(sig.to_vec())
    .bind(reg.timestamp as i64)
    .fetch_one(db)
    .await
    .unwrap();
    st.keys.insert(
        reg.identity,
        id,
        Arc::new(key.public_key()),
        reg.api_token_sha256,
    );
    (id, key)
}

/// epochs + epoch_stakes rows and one registry entry per (registration, stake), in order.
pub async fn snapshot(db: &PgPool, epoch: u64, identities: &[([u8; 32], i64, u64)]) {
    let total: u64 = 100;
    sqlx::query("INSERT INTO epochs (epoch, total_stake) VALUES ($1, $2)")
        .bind(epoch as i64)
        .bind(total as i64)
        .execute(db)
        .await
        .unwrap();
    for (id, _, stake) in identities {
        sqlx::query("INSERT INTO epoch_stakes (epoch, identity, stake) VALUES ($1, $2, $3)")
            .bind(epoch as i64)
            .bind(id.to_vec())
            .bind(*stake as i64)
            .execute(db)
            .await
            .unwrap();
    }
    for (_, reg_id, stake) in identities {
        append(db, epoch, *reg_id, *stake).await;
    }
}

pub async fn append(db: &PgPool, epoch: u64, reg_id: i64, stake: u64) -> u32 {
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(1)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let idx = registry::append(&mut tx, &GENESIS, epoch, reg_id, stake)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    idx
}

pub async fn fixture_with(db: &PgPool, snapshot_epoch: Option<u64>) -> Fx {
    let store = Arc::new(InMemory::new());
    let flaky = Arc::new(FlakyStore::new(store.clone()));
    let chain = Arc::new(ChainView::new(EpochClock::new(
        solana_epoch_schedule::EpochSchedule::without_warmup(),
    )));
    chain.set_current(10);
    let st = Inner::new(
        db.clone(),
        config(),
        chain,
        KeyCache::new(),
        flaky.clone() as Arc<dyn ObjectStore>,
    );
    let mut signers = Vec::new();
    for i in 0..5u8 {
        let kp = Keypair::new();
        let (reg_id, key) = register(db, &st, &kp, i + 1).await;
        signers.push(Signer5 {
            identity: kp.pubkey().to_bytes(),
            kp,
            key,
            reg_id,
        });
    }
    if let Some(e) = snapshot_epoch {
        let ids: Vec<_> = signers
            .iter()
            .zip(STAKES)
            .map(|(s, stake)| (s.identity, s.reg_id, stake))
            .collect();
        snapshot(db, e, &ids).await;
    }
    Fx {
        st,
        store,
        flaky,
        signers,
    }
}

pub async fn fixture(db: &PgPool) -> Fx {
    fixture_with(db, Some(10)).await
}

pub fn att(slot: u64, msg: ([u8; 32], [u8; 32])) -> Attestation {
    Attestation {
        slot,
        block_id: msg.0,
        bank_hash: msg.1,
    }
}

pub async fn insert_row(
    db: &PgPool,
    identity: [u8; 32],
    reg_id: i64,
    slot: u64,
    msg: ([u8; 32], [u8; 32]),
    sig: &[u8],
) -> i64 {
    let epoch = slot / EPOCH_LEN;
    sqlx::query_scalar(
        "INSERT INTO attestations
           (identity, registration_id, slot, epoch, block_id, bank_hash, signature, sig_sha256)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(identity.to_vec())
    .bind(reg_id)
    .bind(slot as i64)
    .bind(epoch as i64)
    .bind(msg.0.to_vec())
    .bind(msg.1.to_vec())
    .bind(sig.to_vec())
    .bind(Sha256::digest(sig).to_vec())
    .fetch_one(db)
    .await
    .unwrap()
}

impl Fx {
    /// Signer `i` signs `msg` for `slot` with its registered key; returns the row id.
    pub async fn sign(&self, i: usize, slot: u64, msg: ([u8; 32], [u8; 32])) -> i64 {
        let s = &self.signers[i];
        let sig = s.key.sign(&att(slot, msg), &GENESIS);
        insert_row(&self.st.db, s.identity, s.reg_id, slot, msg, &sig).await
    }

    /// The slot's stored `bundle_sha256`, if any.
    pub async fn bundle_sha(&self, slot: u64) -> Option<[u8; 32]> {
        let sha: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT bundle_sha256 FROM slots WHERE slot = $1")
                .bind(slot as i64)
                .fetch_optional(&self.st.db)
                .await
                .unwrap()
                .flatten();
        sha.map(|s| s.try_into().unwrap())
    }

    /// The bytes the bundle endpoint would serve for the slot's stored
    /// `bundle_sha256`: the outbox row if present, else the object at its key.
    /// `None` when the slot has no bundle or neither exists.
    pub async fn bundle_bytes(&self, slot: u64) -> Option<Vec<u8>> {
        let sha = self.bundle_sha(slot).await?;
        if let Some(b) = self.outbox_bytes(slot, &sha).await {
            return Some(b);
        }
        self.object_bytes(slot, &sha).await
    }

    /// The outbox row's bytes for (slot, sha), if the row exists.
    pub async fn outbox_bytes(&self, slot: u64, sha: &[u8; 32]) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT bytes FROM bundle_outbox WHERE slot = $1 AND sha256 = $2")
            .bind(slot as i64)
            .bind(sha.to_vec())
            .fetch_optional(&self.st.db)
            .await
            .unwrap()
    }

    /// Every outbox row as (slot, sha256, attempts, last_error), ordered.
    pub async fn outbox(&self) -> Vec<(i64, Vec<u8>, i32, Option<String>)> {
        sqlx::query_as(
            "SELECT slot, sha256, attempts, last_error FROM bundle_outbox ORDER BY slot, sha256",
        )
        .fetch_all(&self.st.db)
        .await
        .unwrap()
    }

    /// Make every outbox row due for upload now, skipping its backoff.
    pub async fn make_outbox_due(&self) {
        sqlx::query("UPDATE bundle_outbox SET next_attempt_at = now() - interval '1 second'")
            .execute(&self.st.db)
            .await
            .unwrap();
    }

    /// Seconds until each outbox row is next due, ordered like [`Fx::outbox`].
    pub async fn outbox_due_in_secs(&self) -> Vec<f64> {
        sqlx::query_scalar(
            "SELECT extract(epoch FROM next_attempt_at - now())::float8 FROM bundle_outbox
             ORDER BY slot, sha256",
        )
        .fetch_all(&self.st.db)
        .await
        .unwrap()
    }

    /// The object at `bundle_key(slot, sha)` in the backing store, if any.
    pub async fn object_bytes(&self, slot: u64, sha: &[u8; 32]) -> Option<Vec<u8>> {
        match self.store.get(&blobs::bundle_key(slot, sha)).await {
            Ok(r) => Some(r.bytes().await.unwrap().to_vec()),
            Err(object_store::Error::NotFound { .. }) => None,
            Err(e) => panic!("{e}"),
        }
    }

    pub fn stakes(&self) -> HashMap<[u8; 32], u64> {
        self.signers
            .iter()
            .zip(STAKES)
            .map(|(s, st)| (s.identity, st))
            .collect()
    }
}
