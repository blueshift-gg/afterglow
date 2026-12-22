//! Shared application state.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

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
        })
    }
}

#[derive(Clone, Debug)]
pub struct CurrentKey {
    pub registration_id: i64,
    pub public_key: Arc<Vec<u8>>,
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
        let rows: Vec<(Vec<u8>, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT identity, id, mldsa44_public_key FROM registrations ORDER BY id",
        )
        .fetch_all(db)
        .await?;
        let cache = KeyCache::new();
        // Ascending id: the last row per identity wins as current.
        for (identity, id, pk) in rows {
            let identity: [u8; 32] = identity
                .try_into()
                .map_err(|_| anyhow::anyhow!("stored identity is not 32 bytes"))?;
            cache.insert(identity, id, Arc::new(pk));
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
    pub fn insert(&self, identity: [u8; 32], registration_id: i64, public_key: Arc<Vec<u8>>) {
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
        c.insert(id, 5, Arc::new(vec![5]));
        c.insert(id, 3, Arc::new(vec![3]));
        let cur = c.current(&id).unwrap();
        assert_eq!(cur.registration_id, 5);
        assert_eq!(*cur.public_key, vec![5]);
        // The older key is still available by id.
        assert_eq!(c.key_for(3).as_deref(), Some(&vec![3]));
        c.insert(id, 5, Arc::new(vec![5]));
        assert_eq!(c.current(&id).unwrap().registration_id, 5);
        c.insert(id, 7, Arc::new(vec![7]));
        assert_eq!(c.current(&id).unwrap().registration_id, 7);
        c.insert_by_id(9, Arc::new(vec![9]));
        assert_eq!(c.current(&id).unwrap().registration_id, 7);
        assert_eq!(c.key_for(9).as_deref(), Some(&vec![9]));
    }
}
