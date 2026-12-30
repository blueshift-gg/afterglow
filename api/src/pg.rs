//! [`Store`] on Postgres (one database per network). The schema is
//! `migrations/`, applied by [`PgStore::connect`].

use std::collections::HashMap;
use std::str::FromStr;

use anyhow::{Context, Result};
use async_trait::async_trait;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::decode::{Decoded, KeyChange, Record};
use crate::keys::{KeyHistory, KeyState};
use crate::store::{CheckpointRow, StakeSetRow, Store};

pub struct PgStore {
    pool: PgPool,
}

/// Postgres BIGINT is signed; slots, epochs and lamports fit.
fn i(v: u64) -> i64 {
    i64::try_from(v).expect("fits in BIGINT")
}

fn u(v: i64) -> u64 {
    v as u64
}

fn pubkey(s: &str) -> Result<Pubkey> {
    Pubkey::from_str(s).with_context(|| format!("bad pubkey in database: {s}"))
}

fn signature(s: &str) -> Result<Signature> {
    Signature::from_str(s).with_context(|| format!("bad signature in database: {s}"))
}

impl PgStore {
    /// Connects and applies pending migrations.
    pub async fn connect(url: &str) -> Result<Self> {
        let options = PgConnectOptions::from_str(url).context("DATABASE_URL")?;
        Self::connect_with(options).await
    }

    pub async fn connect_with(options: PgConnectOptions) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect_with(options)
            .await
            .context("connecting to Postgres")?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .context("running migrations")?;
        Ok(Self { pool })
    }

    /// Credits the signers of the checkpoint of `quorum` to their votes'
    /// `last_signed`: only `ranks` if given, else every signer.
    async fn credit(
        t: &mut Transaction<'_, Postgres>,
        quorum: &str,
        ranks: Option<&[i32]>,
    ) -> Result<()> {
        match ranks {
            Some(ranks) => {
                sqlx::query(
                    "INSERT INTO last_signed (vote, slot)
                     SELECT ss.vote, c.slot FROM checkpoints c
                     JOIN stake_sets ss ON ss.epoch = c.epoch AND ss.rank = ANY($2)
                     WHERE c.quorum = $1
                     ON CONFLICT (vote) DO UPDATE SET slot = GREATEST(last_signed.slot, EXCLUDED.slot)",
                )
                .bind(quorum)
                .bind(ranks)
                .execute(&mut **t)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO last_signed (vote, slot)
                     SELECT ss.vote, c.slot FROM checkpoints c
                     JOIN quorum_signers qs ON qs.quorum = c.quorum
                     JOIN stake_sets ss ON ss.epoch = c.epoch AND ss.rank = qs.rank
                     WHERE c.quorum = $1
                     ON CONFLICT (vote) DO UPDATE SET slot = GREATEST(last_signed.slot, EXCLUDED.slot)",
                )
                .bind(quorum)
                .execute(&mut **t)
                .await?;
            }
        }
        Ok(())
    }

    async fn rows(&self, cps: Vec<sqlx::postgres::PgRow>) -> Result<Vec<CheckpointRow>> {
        let quorums: Vec<String> = cps.iter().map(|r| r.get::<String, _>("quorum")).collect();
        let mut signers: HashMap<String, Vec<u16>> = HashMap::new();
        for r in sqlx::query(
            "SELECT quorum, rank FROM quorum_signers WHERE quorum = ANY($1) ORDER BY quorum, rank",
        )
        .bind(&quorums)
        .fetch_all(&self.pool)
        .await?
        {
            signers
                .entry(r.get("quorum"))
                .or_default()
                .push(r.get::<i32, _>("rank") as u16);
        }
        let mut updates: HashMap<String, Vec<(String, u64)>> = HashMap::new();
        for r in sqlx::query(
            "SELECT quorum, tx, signed_stake FROM quorum_updates WHERE quorum = ANY($1)
             ORDER BY slot, tx",
        )
        .bind(&quorums)
        .fetch_all(&self.pool)
        .await?
        {
            updates
                .entry(r.get("quorum"))
                .or_default()
                .push((r.get("tx"), u(r.get("signed_stake"))));
        }
        cps.into_iter()
            .map(|r| {
                let q: String = r.get("quorum");
                let ups = updates.remove(&q).unwrap_or_default();
                let message: Vec<u8> = r.get("message");
                let mut txs = vec![signature(r.get::<&str, _>("finalized_tx"))?];
                for (t, _) in &ups {
                    txs.push(signature(t)?);
                }
                Ok(CheckpointRow {
                    slot: u(r.get("slot")),
                    quorum: pubkey(&q)?,
                    message: message
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("bad message length in database"))?,
                    epoch: u(r.get("epoch")),
                    signed_stake: ups
                        .iter()
                        .map(|(_, s)| *s)
                        .fold(u(r.get("signed_stake")), u64::max),
                    total_stake: u(r.get("total_stake")),
                    signers: signers.remove(&q).unwrap_or_default(),
                    txs,
                })
            })
            .collect()
    }
}

const CHECKPOINT_COLUMNS: &str =
    "slot, quorum, message, epoch, signed_stake, total_stake, finalized_tx";

#[async_trait]
impl Store for PgStore {
    async fn apply(&self, tx: &Decoded) -> Result<bool> {
        let sig = tx.signature.to_string();
        let mut t = self.pool.begin().await?;
        let new =
            sqlx::query("INSERT INTO txs (signature, slot) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(&sig)
                .bind(i(tx.slot))
                .execute(&mut *t)
                .await?
                .rows_affected()
                == 1;
        if !new {
            return Ok(false);
        }
        for r in &tx.records {
            match r {
                Record::Finalized(f) => {
                    let q = f.quorum.to_string();
                    let inserted = sqlx::query(
                        "INSERT INTO checkpoints (slot, quorum, message, epoch, signed_stake, total_stake, finalized_tx)
                         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
                    )
                    .bind(i(f.slot))
                    .bind(&q)
                    .bind(&f.message[..])
                    .bind(i(f.epoch))
                    .bind(i(f.signed_stake))
                    .bind(i(f.total_stake))
                    .bind(&sig)
                    .execute(&mut *t)
                    .await?
                    .rows_affected()
                        == 1;
                    if !inserted {
                        continue;
                    }
                    let ranks: Vec<i32> = f.ranks().map(i32::from).collect();
                    sqlx::query(
                        "INSERT INTO quorum_signers (quorum, rank) SELECT $1, unnest($2::int[])
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(&q)
                    .bind(&ranks)
                    .execute(&mut *t)
                    .await?;
                    Self::credit(&mut t, &q, None).await?;
                }
                Record::Signed {
                    quorum,
                    ranks,
                    signed_stake,
                } => {
                    let q = quorum.to_string();
                    let ranks: Vec<i32> = ranks.iter().map(|r| i32::from(*r)).collect();
                    sqlx::query(
                        "INSERT INTO quorum_updates (quorum, tx, slot, signed_stake) VALUES ($1, $2, $3, $4)
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(&q)
                    .bind(&sig)
                    .bind(i(tx.slot))
                    .bind(i(*signed_stake))
                    .execute(&mut *t)
                    .await?;
                    sqlx::query(
                        "INSERT INTO quorum_signers (quorum, rank) SELECT $1, unnest($2::int[])
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(&q)
                    .bind(&ranks)
                    .execute(&mut *t)
                    .await?;
                    Self::credit(&mut t, &q, Some(&ranks)).await?;
                }
                Record::Key(k) => {
                    sqlx::query(
                        "INSERT INTO key_events (key, vote, slot, tx, change) VALUES ($1, $2, $3, $4, $5)",
                    )
                    .bind(k.key.to_string())
                    .bind(k.vote.map(|v| v.to_string()))
                    .bind(i(k.slot))
                    .bind(&sig)
                    .bind(Json(k.change))
                    .execute(&mut *t)
                    .await?;
                }
            }
        }
        t.commit().await?;
        Ok(true)
    }

    async fn cursor(&self) -> Result<Option<(u64, Signature)>> {
        let row = sqlx::query("SELECT slot, signature FROM cursor")
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| Ok((u(r.get("slot")), signature(r.get::<&str, _>("signature"))?)))
            .transpose()
    }

    async fn set_cursor(&self, slot: u64, sig: &Signature) -> Result<()> {
        sqlx::query(
            "INSERT INTO cursor (id, slot, signature) VALUES (TRUE, $1, $2)
             ON CONFLICT (id) DO UPDATE SET slot = EXCLUDED.slot, signature = EXCLUDED.signature",
        )
        .bind(i(slot))
        .bind(sig.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn put_stake_set(&self, epoch: u64, entries: &[(Pubkey, u64)]) -> Result<()> {
        let mut t = self.pool.begin().await?;
        let exists = sqlx::query("SELECT 1 FROM stake_sets WHERE epoch = $1 LIMIT 1")
            .bind(i(epoch))
            .fetch_optional(&mut *t)
            .await?
            .is_some();
        if exists {
            return Ok(());
        }
        let ranks: Vec<i32> = (0..entries.len() as i32).collect();
        let votes: Vec<String> = entries.iter().map(|(v, _)| v.to_string()).collect();
        let stakes: Vec<i64> = entries.iter().map(|(_, s)| i(*s)).collect();
        sqlx::query(
            "INSERT INTO stake_sets (epoch, rank, vote, stake)
             SELECT $1, r, v, s FROM unnest($2::int[], $3::text[], $4::bigint[]) AS t(r, v, s)
             ON CONFLICT DO NOTHING",
        )
        .bind(i(epoch))
        .bind(&ranks)
        .bind(&votes)
        .bind(&stakes)
        .execute(&mut *t)
        .await?;
        // Checkpoints of this epoch indexed before its set was known.
        sqlx::query(
            "INSERT INTO last_signed (vote, slot)
             SELECT ss.vote, max(c.slot) FROM checkpoints c
             JOIN quorum_signers qs ON qs.quorum = c.quorum
             JOIN stake_sets ss ON ss.epoch = c.epoch AND ss.rank = qs.rank
             WHERE c.epoch = $1
             GROUP BY ss.vote
             ON CONFLICT (vote) DO UPDATE SET slot = GREATEST(last_signed.slot, EXCLUDED.slot)",
        )
        .bind(i(epoch))
        .execute(&mut *t)
        .await?;
        t.commit().await?;
        Ok(())
    }

    async fn stake_set(&self, epoch: u64) -> Result<Option<StakeSetRow>> {
        let rows = sqlx::query("SELECT vote, stake FROM stake_sets WHERE epoch = $1 ORDER BY rank")
            .bind(i(epoch))
            .fetch_all(&self.pool)
            .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let entries = rows
            .iter()
            .map(|r| Ok((pubkey(r.get::<&str, _>("vote"))?, u(r.get("stake")))))
            .collect::<Result<_>>()?;
        Ok(Some(StakeSetRow { epoch, entries }))
    }

    async fn stake_set_epochs(&self) -> Result<Vec<u64>> {
        let rows = sqlx::query("SELECT DISTINCT epoch FROM stake_sets ORDER BY epoch")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| u(r.get("epoch"))).collect())
    }

    async fn key_history(&self) -> Result<KeyHistory> {
        let rows = sqlx::query("SELECT key, slot, change FROM key_events ORDER BY key, slot, id")
            .fetch_all(&self.pool)
            .await?;
        let mut h = KeyHistory::default();
        for r in rows {
            let Json(change): Json<KeyChange> = r.get("change");
            h.events
                .entry(pubkey(r.get::<&str, _>("key"))?)
                .or_default()
                .push((u(r.get("slot")), change));
        }
        Ok(h)
    }

    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()> {
        sqlx::query("INSERT INTO key_events (key, slot, change) VALUES ($1, $2, $3)")
            .bind(key.to_string())
            .bind(i(slot))
            .bind(Json(KeyChange::Baseline(state)))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn last_signed(&self) -> Result<HashMap<Pubkey, u64>> {
        let rows = sqlx::query("SELECT vote, slot FROM last_signed")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| Ok((pubkey(r.get::<&str, _>("vote"))?, u(r.get("slot")))))
            .collect()
    }

    async fn checkpoints(&self, before: Option<u64>, limit: u32) -> Result<Vec<CheckpointRow>> {
        let cps = sqlx::query(&format!(
            "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE slot < $1 ORDER BY slot DESC LIMIT $2"
        ))
        .bind(before.map(i).unwrap_or(i64::MAX))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        self.rows(cps).await
    }

    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>> {
        let cps = sqlx::query(&format!(
            "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE slot = $1"
        ))
        .bind(i(slot))
        .fetch_all(&self.pool)
        .await?;
        Ok(self.rows(cps).await?.pop())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A [`PgStore`] on a new, empty database of the server at `url`
    /// (`TEST_DATABASE_URL`). The databases are left behind: point it at a
    /// throwaway server.
    pub async fn fresh(url: &str) -> PgStore {
        static N: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "afterglow_api_test_{}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        );
        let admin = PgPool::connect(url)
            .await
            .expect("TEST_DATABASE_URL reachable");
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
        let options = PgConnectOptions::from_str(url).unwrap().database(&name);
        PgStore::connect_with(options).await.unwrap()
    }
}
