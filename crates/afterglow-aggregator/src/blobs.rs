//! Object store access for frozen bundles. Bundle objects are content-addressed,
//! written once and never rewritten or deleted; a slot whose bundle is rebuilt
//! (a bundled signer equivocated) gets a new object next to the old one.

use std::sync::Arc;

use anyhow::Context;
use bytes::Bytes;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload};

use crate::config::ObjectStoreConfig;

/// `bundles/{slot:020}/{sha256 lowercase hex}.bin`, where `sha256` is the digest
/// of the encoded bundle.
pub fn bundle_key(slot: u64, sha256: &[u8; 32]) -> Path {
    Path::from(format!("bundles/{slot:020}/{}.bin", hex::encode(sha256)))
}

#[derive(Debug)]
pub enum PutOutcome {
    Created,
    /// An object was already present; these are its bytes.
    AlreadyExists(Bytes),
}

/// Create `path` with `bytes` unless it already exists, in which case return the
/// existing object's bytes. Never overwrites.
pub async fn put_once(
    store: &dyn ObjectStore,
    path: &Path,
    bytes: Bytes,
) -> anyhow::Result<PutOutcome> {
    let opts = PutOptions {
        mode: PutMode::Create,
        ..Default::default()
    };
    match store.put_opts(path, PutPayload::from(bytes), opts).await {
        Ok(_) => Ok(PutOutcome::Created),
        Err(object_store::Error::AlreadyExists { .. }) => {
            let existing = store
                .get(path)
                .await
                .with_context(|| format!("reading existing object {path}"))?
                .bytes()
                .await
                .with_context(|| format!("reading existing object {path}"))?;
            Ok(PutOutcome::AlreadyExists(existing))
        }
        Err(e) => Err(e).with_context(|| format!("writing object {path}")),
    }
}

pub fn from_config(cfg: &ObjectStoreConfig) -> anyhow::Result<Arc<dyn ObjectStore>> {
    match cfg {
        ObjectStoreConfig::Local { path } => {
            std::fs::create_dir_all(path)
                .with_context(|| format!("creating object store dir {}", path.display()))?;
            let fs = LocalFileSystem::new_with_prefix(path)
                .with_context(|| format!("opening object store dir {}", path.display()))?;
            Ok(Arc::new(fs))
        }
        ObjectStoreConfig::S3 {
            bucket,
            region,
            endpoint,
            allow_http,
        } => {
            let mut b = AmazonS3Builder::from_env()
                .with_bucket_name(bucket)
                .with_region(region);
            if let Some(ep) = endpoint {
                b = b.with_endpoint(ep);
            }
            if *allow_http {
                b = b.with_allow_http(true);
            }
            Ok(Arc::new(b.build().context("building S3 object store")?))
        }
    }
}
