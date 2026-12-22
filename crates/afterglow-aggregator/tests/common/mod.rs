#![allow(dead_code)]
use std::collections::HashMap;
use std::sync::Arc;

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
use object_store::{ObjectStore, ObjectStoreExt, memory::InMemory};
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

pub struct Fx {
    pub st: AppState,
    pub store: Arc<InMemory>,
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
    let chain = Arc::new(ChainView::new(EpochClock::new(
        solana_epoch_schedule::EpochSchedule::without_warmup(),
    )));
    chain.set_current(10);
    let st = Inner::new(
        db.clone(),
        config(),
        chain,
        KeyCache::new(),
        store.clone() as Arc<dyn ObjectStore>,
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
    Fx { st, store, signers }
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

    /// The object named by the slot's stored `bundle_sha256`, or `None` when the
    /// slot has no bundle (or no object exists at that key).
    pub async fn bundle_bytes(&self, slot: u64) -> Option<Vec<u8>> {
        let sha: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT bundle_sha256 FROM slots WHERE slot = $1")
                .bind(slot as i64)
                .fetch_optional(&self.st.db)
                .await
                .unwrap()
                .flatten();
        let sha: [u8; 32] = sha?.try_into().unwrap();
        match self.store.get(&blobs::bundle_key(slot, &sha)).await {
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
