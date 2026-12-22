//! Shared application state.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use object_store::ObjectStore;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::epoch::ChainView;
use crate::ratelimit::RateLimiter;

pub type AppState = Arc<Inner>;

pub struct Inner {
    pub db: PgPool,
    pub config: Config,
    pub chain: Arc<ChainView>,
    pub keys: KeyCache,
    pub store: Arc<dyn ObjectStore>,
    pub limiter: RateLimiter,
    /// Bounds concurrent ingest verification: one permit per batch being verified.
    pub verify_permits: Arc<Semaphore>,
    /// Identities with an ingest request past the pre-verification filter.
    pub in_flight: InFlight,
}

impl Inner {
    pub fn new(
        db: PgPool,
        config: Config,
        chain: Arc<ChainView>,
        keys: KeyCache,
        store: Arc<dyn ObjectStore>,
    ) -> AppState {
        let limiter = RateLimiter::new(config.rate_limit_per_sec, config.rate_limit_burst);
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        Arc::new(Inner {
            db,
            config,
            chain,
            keys,
            store,
            limiter,
            verify_permits: Arc::new(Semaphore::new(cpus)),
            in_flight: InFlight::default(),
        })
    }
}

/// At most one ingest request per identity may be verifying (and storing) at a
/// time. Locks are never held across `.await`.
#[derive(Default)]
pub struct InFlight {
    set: Mutex<HashSet<[u8; 32]>>,
}

impl InFlight {
    /// Claim `identity`'s slot, or `None` if another request holds it. The slot
    /// is released when the guard drops.
    pub fn try_acquire(&self, identity: [u8; 32]) -> Option<InFlightGuard<'_>> {
        let inserted = self
            .set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(identity);
        // Build the guard only on success: dropping one releases the slot.
        if inserted {
            Some(InFlightGuard {
                owner: self,
                identity,
            })
        } else {
            None
        }
    }

    pub fn contains(&self, identity: &[u8; 32]) -> bool {
        self.set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(identity)
    }
}

pub struct InFlightGuard<'a> {
    owner: &'a InFlight,
    identity: [u8; 32],
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.owner
            .set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.identity);
    }
}

#[derive(Clone, Debug)]
pub struct CurrentKey {
    pub registration_id: i64,
    pub public_key: Arc<Vec<u8>>,
    /// SHA-256 of the validator's API token, from its registration message.
    pub api_token_sha256: [u8; 32],
}

/// In-memory view of registered ML-DSA keys. Locks are never held across `.await`.
#[derive(Default)]
pub struct KeyCache {
    current: RwLock<HashMap<[u8; 32], CurrentKey>>,
    by_id: RwLock<HashMap<i64, Arc<Vec<u8>>>>,
}

impl KeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load every registration from the database.
    pub async fn load(db: &PgPool) -> anyhow::Result<KeyCache> {
        let rows: Vec<(Vec<u8>, i64, Vec<u8>, String)> = sqlx::query_as(
            "SELECT identity, id, mldsa44_public_key, message FROM registrations ORDER BY id",
        )
        .fetch_all(db)
        .await?;
        let cache = KeyCache::new();
        // Ascending id: the last row per identity wins as current.
        for (identity, id, pk, message) in rows {
            let identity: [u8; 32] = identity
                .try_into()
                .map_err(|_| anyhow::anyhow!("stored identity is not 32 bytes"))?;
            let reg = afterglow_core::registration::parse(&message, pk.clone())
                .map_err(|e| anyhow::anyhow!("stored registration {id} does not parse: {e}"))?;
            if reg.identity != identity {
                anyhow::bail!("stored registration {id}: message identity does not match its row");
            }
            cache.insert(identity, id, Arc::new(pk), reg.api_token_sha256);
        }
        Ok(cache)
    }

    pub fn current(&self, identity: &[u8; 32]) -> Option<CurrentKey> {
        self.current.read().unwrap().get(identity).cloned()
    }

    pub fn key_for(&self, registration_id: i64) -> Option<Arc<Vec<u8>>> {
        self.by_id.read().unwrap().get(&registration_id).cloned()
    }

    /// Record a registration. It becomes the identity's current key unless the
    /// cache already holds a newer (higher id) registration for that identity.
    pub fn insert(
        &self,
        identity: [u8; 32],
        registration_id: i64,
        public_key: Arc<Vec<u8>>,
        api_token_sha256: [u8; 32],
    ) {
        self.insert_by_id(registration_id, public_key.clone());
        let mut current = self.current.write().unwrap();
        let newer = current
            .get(&identity)
            .is_none_or(|c| registration_id > c.registration_id);
        if newer {
            current.insert(
                identity,
                CurrentKey {
                    registration_id,
                    public_key,
                    api_token_sha256,
                },
            );
        }
    }

    /// Record a registration's key for lookups by id only; the identity's
    /// current key is not touched.
    pub fn insert_by_id(&self, registration_id: i64, public_key: Arc<Vec<u8>>) {
        self.by_id
            .write()
            .unwrap()
            .insert(registration_id, public_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_cache_insert_never_regresses() {
        let c = KeyCache::new();
        let id = [1u8; 32];
        c.insert(id, 5, Arc::new(vec![5]), [5; 32]);
        c.insert(id, 3, Arc::new(vec![3]), [3; 32]);
        let cur = c.current(&id).unwrap();
        assert_eq!(cur.registration_id, 5);
        assert_eq!(*cur.public_key, vec![5]);
        assert_eq!(cur.api_token_sha256, [5; 32]);
        // The older key is still available by id.
        assert_eq!(c.key_for(3).as_deref(), Some(&vec![3]));
        c.insert(id, 5, Arc::new(vec![5]), [5; 32]);
        assert_eq!(c.current(&id).unwrap().registration_id, 5);
        c.insert(id, 7, Arc::new(vec![7]), [7; 32]);
        assert_eq!(c.current(&id).unwrap().registration_id, 7);
        c.insert_by_id(9, Arc::new(vec![9]));
        assert_eq!(c.current(&id).unwrap().registration_id, 7);
        assert_eq!(c.key_for(9).as_deref(), Some(&vec![9]));
    }

    #[test]
    fn in_flight_is_exclusive_per_identity_and_released_on_drop() {
        let f = InFlight::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let g = f.try_acquire(a).unwrap();
        assert!(f.contains(&a));
        assert!(f.try_acquire(a).is_none());
        let h = f.try_acquire(b).unwrap();
        drop(g);
        assert!(!f.contains(&a));
        assert!(f.try_acquire(a).is_some());
        drop(h);
        assert!(!f.contains(&b));
    }

    #[sqlx::test(migrator = "crate::db::MIGRATOR")]
    async fn load_recovers_token_hash_from_message(db: PgPool) {
        use afterglow_core::crypto::AttestationSigner;
        use afterglow_core::registration::Registration;
        use afterglow_core::token::ApiToken;

        let key = AttestationSigner::from_seed([4; 32]);
        let token = ApiToken::from_seed(&[4; 32]);
        let reg = Registration {
            genesis_hash: [9; 32],
            identity: [3; 32],
            mldsa44_public_key: key.public_key(),
            api_token_sha256: token.sha256(),
            timestamp: 1_700_000_000,
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(reg.identity.to_vec())
        .bind(key.public_key())
        .bind(reg.to_message())
        .bind(vec![0u8; 64])
        .bind(reg.timestamp as i64)
        .fetch_one(&db)
        .await
        .unwrap();
        let cache = KeyCache::load(&db).await.unwrap();
        let cur = cache.current(&reg.identity).unwrap();
        assert_eq!(cur.registration_id, id);
        assert_eq!(cur.api_token_sha256, token.sha256());

        // An unparseable stored message is a load error naming the registration.
        let bad: i64 = sqlx::query_scalar(
            "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
             VALUES ($1, $2, 'garbage', $3, 2) RETURNING id",
        )
        .bind([5u8; 32].to_vec())
        .bind(key.public_key())
        .bind(vec![0u8; 64])
        .fetch_one(&db)
        .await
        .unwrap();
        let err = KeyCache::load(&db).await.err().unwrap().to_string();
        assert!(err.contains(&bad.to_string()), "{err}");
        sqlx::query("DELETE FROM registrations WHERE id = $1")
            .bind(bad)
            .execute(&db)
            .await
            .unwrap();

        // A message naming a different identity than its row is a load error
        // naming the registration.
        let other = Registration {
            identity: [6; 32],
            ..reg
        };
        let mismatched: i64 = sqlx::query_scalar(
            "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind([5u8; 32].to_vec())
        .bind(key.public_key())
        .bind(other.to_message())
        .bind(vec![0u8; 64])
        .bind(other.timestamp as i64)
        .fetch_one(&db)
        .await
        .unwrap();
        let err = KeyCache::load(&db).await.err().unwrap().to_string();
        assert!(err.contains(&mismatched.to_string()), "{err}");
        assert!(err.contains("identity"), "{err}");
    }
}
