//! [`Store`] on Postgres (one database per network). The schema is
//! `migrations/`, applied by [`PgStore::connect`].

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use anyhow::{Context, Result};
use async_trait::async_trait;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::decode::{Decoded, KeyChange, OpenQuorum, Record, BASELINE_ORDER};
use crate::keys::{KeyHistory, KeyState};
use crate::locked::Derived;
use crate::store::{CheckpointRow, FinalizedQuorum, StakeSetRow, Store};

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

fn decode_ranks(ranks: Vec<i32>) -> Result<BTreeSet<u16>> {
    ranks
        .into_iter()
        .map(|x| u16::try_from(x).context("bad rank in database"))
        .collect()
}

fn pubkey(s: &str) -> Result<Pubkey> {
    Pubkey::from_str(s).with_context(|| format!("bad pubkey in database: {s}"))
}

fn signature(s: &str) -> Result<Signature> {
    Signature::from_str(s).with_context(|| format!("bad signature in database: {s}"))
}

fn message(bytes: Vec<u8>) -> Result<[u8; afterglow::MESSAGE_LEN]> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad message length in database"))
}

const CHECKPOINT_COLUMNS: &str = "slot, quorum, message, epoch, signed_stake, total_stake, \
     finalized_tx, signer_count, locked_stake, unknown_stake, pq_final";

/// Marks dirty every checkpoint whose derived values a key event at
/// `slot` can change.
const DIRTY_FROM_SLOT: &str = "UPDATE checkpoints SET dirty = TRUE WHERE slot >= $1 AND NOT dirty";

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
        let q = match ranks {
            Some(_) => {
                "INSERT INTO last_signed (vote, slot)
                 SELECT ss.vote, c.slot FROM checkpoints c
                 JOIN stake_sets ss ON ss.epoch = c.epoch AND ss.rank = ANY($2)
                 WHERE c.quorum = $1
                 ON CONFLICT (vote) DO UPDATE SET slot = GREATEST(last_signed.slot, EXCLUDED.slot)"
            }
            None => {
                "INSERT INTO last_signed (vote, slot)
                 SELECT ss.vote, c.slot FROM checkpoints c
                 JOIN quorum_signers qs ON qs.quorum = c.quorum
                 JOIN stake_sets ss ON ss.epoch = c.epoch AND ss.rank = qs.rank
                 WHERE c.quorum = $1
                 ON CONFLICT (vote) DO UPDATE SET slot = GREATEST(last_signed.slot, EXCLUDED.slot)"
            }
        };
        let mut query = sqlx::query(q).bind(quorum);
        if let Some(r) = ranks {
            query = query.bind(r);
        }
        query.execute(&mut **t).await?;
        Ok(())
    }

    /// Sets the checkpoint of `quorum`'s signer count from its signers, and
    /// marks it dirty.
    async fn recount(t: &mut Transaction<'_, Postgres>, quorum: &str) -> Result<()> {
        sqlx::query(
            "UPDATE checkpoints SET dirty = TRUE,
             signer_count = (SELECT count(*) FROM quorum_signers WHERE quorum = $1)
             WHERE quorum = $1",
        )
        .bind(quorum)
        .execute(&mut **t)
        .await?;
        Ok(())
    }

    async fn add_signers(
        t: &mut Transaction<'_, Postgres>,
        quorum: &str,
        ranks: &[i32],
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO quorum_signers (quorum, rank) SELECT $1, unnest($2::int[])
             ON CONFLICT DO NOTHING",
        )
        .bind(quorum)
        .bind(ranks)
        .execute(&mut **t)
        .await?;
        Ok(())
    }

    async fn delete_open(t: &mut Transaction<'_, Postgres>, quorum: &str) -> Result<()> {
        sqlx::query("DELETE FROM open_quorums WHERE quorum = $1")
            .bind(quorum)
            .execute(&mut **t)
            .await?;
        Ok(())
    }

    /// Rows from `cps` (selected with [`CHECKPOINT_COLUMNS`]), with signer
    /// lists when `with_signers`.
    async fn rows(&self, cps: Vec<PgRow>, with_signers: bool) -> Result<Vec<CheckpointRow>> {
        let quorums: Vec<String> = cps.iter().map(|r| r.get::<String, _>("quorum")).collect();
        let mut signers: HashMap<String, Vec<u16>> = HashMap::new();
        if with_signers {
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
                let message = message(r.get("message"))?;
                let mut txs = vec![signature(r.get::<&str, _>("finalized_tx"))?];
                for (t, _) in &ups {
                    txs.push(signature(t)?);
                }
                Ok(CheckpointRow {
                    slot: u(r.get("slot")),
                    quorum: pubkey(&q)?,
                    message,
                    epoch: u(r.get("epoch")),
                    signed_stake: ups
                        .iter()
                        .map(|(_, s)| *s)
                        .fold(u(r.get("signed_stake")), u64::max),
                    total_stake: u(r.get("total_stake")),
                    signer_count: r.get::<i32, _>("signer_count") as u32,
                    signers: signers.remove(&q).unwrap_or_default(),
                    txs,
                    derived: Derived {
                        locked_stake: r.get::<Option<i64>, _>("locked_stake").map(u),
                        unknown_stake: r.get::<Option<i64>, _>("unknown_stake").map(u),
                        pq_final: r.get("pq_final"),
                    },
                })
            })
            .collect()
    }

    async fn history(&self, keys: Option<&[Pubkey]>, until: u64) -> Result<KeyHistory> {
        let rows = match keys {
            None => {
                sqlx::query(
                    "SELECT key, slot, change FROM key_events WHERE slot <= $1
                     ORDER BY key, slot, tx_index, ix_index, id",
                )
                .bind(i(until))
                .fetch_all(&self.pool)
                .await?
            }
            Some(keys) => {
                let keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
                sqlx::query(
                    "SELECT key, slot, change FROM key_events WHERE slot <= $1 AND key = ANY($2)
                     ORDER BY key, slot, tx_index, ix_index, id",
                )
                .bind(i(until))
                .bind(&keys)
                .fetch_all(&self.pool)
                .await?
            }
        };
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
}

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
                    Self::delete_open(&mut t, &q).await?;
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
                    Self::add_signers(&mut t, &q, &ranks).await?;
                    Self::recount(&mut t, &q).await?;
                    Self::credit(&mut t, &q, None).await?;
                }
                Record::Signed {
                    quorum,
                    ranks,
                    signed_stake,
                } => {
                    let q = quorum.to_string();
                    // Clear any open_quorums row left when a CPI finalized this quorum while innerInstructions was null.
                    Self::delete_open(&mut t, &q).await?;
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
                    Self::add_signers(&mut t, &q, &ranks).await?;
                    Self::recount(&mut t, &q).await?;
                    Self::credit(&mut t, &q, Some(&ranks)).await?;
                }
                Record::Key(k) => {
                    sqlx::query(
                        "INSERT INTO key_events (key, vote, slot, tx_index, ix_index, tx, change)
                         VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    )
                    .bind(k.key.to_string())
                    .bind(k.vote.map(|v| v.to_string()))
                    .bind(i(k.slot))
                    .bind(i64::from(k.tx_index))
                    .bind(i64::from(k.ix_index))
                    .bind(&sig)
                    .bind(Json(k.change))
                    .execute(&mut *t)
                    .await?;
                    sqlx::query(DIRTY_FROM_SLOT)
                        .bind(i(k.slot))
                        .execute(&mut *t)
                        .await?;
                }
                Record::Open(o) => {
                    let ranks: Vec<i32> = o.ranks.iter().map(|r| i32::from(*r)).collect();
                    sqlx::query(
                        "INSERT INTO open_quorums (quorum, slot, epoch, message, ranks)
                         VALUES ($1, $2, $3, $4, $5)
                         ON CONFLICT (quorum) DO UPDATE SET
                             slot = EXCLUDED.slot,
                             epoch = EXCLUDED.epoch,
                             message = EXCLUDED.message,
                             ranks = EXCLUDED.ranks",
                    )
                    .bind(o.quorum.to_string())
                    .bind(i(o.slot))
                    .bind(i(o.epoch))
                    .bind(&o.message[..])
                    .bind(&ranks)
                    .execute(&mut *t)
                    .await?;
                }
                Record::Close { quorum } => {
                    Self::delete_open(&mut t, &quorum.to_string()).await?;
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
        sqlx::query("UPDATE checkpoints SET dirty = TRUE WHERE epoch = $1")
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
        let rows = sqlx::query("SELECT epoch FROM stake_sets WHERE rank = 0 ORDER BY epoch")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| u(r.get("epoch"))).collect())
    }

    async fn open_quorum(&self, quorum: &Pubkey) -> Result<Option<OpenQuorum>> {
        let row =
            sqlx::query("SELECT slot, epoch, message, ranks FROM open_quorums WHERE quorum = $1")
                .bind(quorum.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        let message = message(r.get("message"))?;
        Ok(Some(OpenQuorum {
            quorum: *quorum,
            slot: u(r.get("slot")),
            epoch: u(r.get("epoch")),
            message,
            ranks: decode_ranks(r.get("ranks"))?,
        }))
    }

    async fn finalized_signers(&self, quorum: &Pubkey) -> Result<Option<FinalizedQuorum>> {
        let row = sqlx::query(
            "SELECT epoch,
                    GREATEST(signed_stake, (SELECT MAX(signed_stake) FROM quorum_updates WHERE quorum = $1)) AS signed_stake,
                    ARRAY(SELECT rank FROM quorum_signers WHERE quorum = $1 ORDER BY rank) AS ranks
             FROM checkpoints WHERE quorum = $1",
        )
        .bind(quorum.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else {
            return Ok(None);
        };
        Ok(Some(FinalizedQuorum {
            epoch: u(r.get("epoch")),
            signed_stake: u(r.get("signed_stake")),
            signers: decode_ranks(r.get("ranks"))?,
        }))
    }

    async fn key_history(&self) -> Result<KeyHistory> {
        self.history(None, u64::MAX >> 1).await
    }

    async fn key_history_for(&self, keys: &[Pubkey], until: u64) -> Result<KeyHistory> {
        self.history(Some(keys), until.min(u64::MAX >> 1)).await
    }

    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()> {
        let mut t = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO key_events (key, slot, tx_index, ix_index, change) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(key.to_string())
        .bind(i(slot))
        .bind(i64::from(BASELINE_ORDER.0))
        .bind(i64::from(BASELINE_ORDER.1))
        .bind(Json(KeyChange::Baseline(state)))
        .execute(&mut *t)
        .await?;
        sqlx::query(DIRTY_FROM_SLOT)
            .bind(i(slot))
            .execute(&mut *t)
            .await?;
        t.commit().await?;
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
        .bind(before.map(|b| i(b.min(u64::MAX >> 1))).unwrap_or(i64::MAX))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        self.rows(cps, false).await
    }

    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>> {
        let Ok(slot) = i64::try_from(slot) else {
            return Ok(None);
        };
        let cps = sqlx::query(&format!(
            "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE slot = $1"
        ))
        .bind(slot)
        .fetch_all(&self.pool)
        .await?;
        Ok(self.rows(cps, true).await?.pop())
    }

    async fn dirty_checkpoints(&self, limit: u32) -> Result<Vec<CheckpointRow>> {
        let cps = sqlx::query(&format!(
            "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE dirty ORDER BY slot LIMIT $1"
        ))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        self.rows(cps, true).await
    }

    async fn set_derived(&self, slot: u64, d: Derived) -> Result<()> {
        sqlx::query(
            "UPDATE checkpoints SET locked_stake = $2, unknown_stake = $3, pq_final = $4, dirty = FALSE
             WHERE slot = $1",
        )
        .bind(i(slot))
        .bind(d.locked_stake.map(i))
        .bind(d.unknown_stake.map(i))
        .bind(d.pq_final)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn latest_pq_final(&self) -> Result<Option<u64>> {
        let r = sqlx::query("SELECT max(slot) AS slot FROM checkpoints WHERE pq_final")
            .fetch_one(&self.pool)
            .await?;
        Ok(r.get::<Option<i64>, _>("slot").map(u))
    }

    async fn recent_for_vote(&self, vote: &Pubkey, limit: u32) -> Result<Vec<(u64, Option<bool>)>> {
        let rows = sqlx::query(
            "SELECT c.slot,
                    EXISTS (SELECT 1 FROM stake_sets s WHERE s.epoch = c.epoch AND s.rank = 0) AS has_set,
                    EXISTS (SELECT 1 FROM stake_sets r
                            JOIN quorum_signers qs ON qs.quorum = c.quorum AND qs.rank = r.rank
                            WHERE r.epoch = c.epoch AND r.vote = $1) AS signed
             FROM (SELECT slot, quorum, epoch FROM checkpoints ORDER BY slot DESC LIMIT $2) c
             ORDER BY c.slot DESC",
        )
        .bind(vote.to_string())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let has: bool = r.get("has_set");
                (u(r.get("slot")), has.then(|| r.get("signed")))
            })
            .collect())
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
