//! Falcon-512 key files and attestation signing.
//!
//! Key files come in two forms, told apart by content (see [`crate::keyfile`]):
//! a JSON array of the 1281 secret key bytes (any file name; the public key is
//! derived), or the raw PQClean pair, the secret key (1281 B) at `<path>` and
//! optionally the public key (897 B) at `<path>.pub`.

use std::path::{Path, PathBuf};

use afterglow_core::api::AttestationPost;
use afterglow_core::{Attestation, Cadence};
use anyhow::{bail, Context, Result};
use pqcrypto_falcon::falcon512::{self, SecretKey};
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _};
use solana_pubkey::Pubkey;

/// A Falcon-512 keypair loaded from disk.
pub struct FalconKeypair {
    pub secret: SecretKey,
    /// Raw 897-byte public key.
    pub public: Vec<u8>,
}

pub use crate::keyfile::public_path;

/// The newest slot this vote account has signed, kept on disk at
/// `<vote>.slot` beside the key file so a restart (or a validator that came
/// back on another fork) can never sign in that window again, or an older one.
/// It is per vote, not per key: a rotated key must not sign them either.
pub struct HighWater {
    path: PathBuf,
    slot: Option<u64>,
    /// Locks the key file and `<vote>.slot.lock` while a real sidecar runs;
    /// `None` in `--dry-run` mode, which never writes or locks anything.
    _locks: Option<(std::fs::File, std::fs::File)>,
}

impl HighWater {
    pub fn load(key: &Path, vote: &solana_pubkey::Pubkey) -> Result<Self> {
        let locked =
            std::fs::File::open(key).with_context(|| format!("opening {}", key.display()))?;
        if locked.try_lock().is_err() {
            bail!("{} is in use by another Afterglow sidecar", key.display());
        }
        let path = key.with_file_name(format!("{vote}.slot"));
        // Taken before anything is written beside the key. Creating it also
        // fails now, not at the first checkpoint, if the directory is
        // read-only.
        let lock = path.with_extension("slot.lock");
        let vote_lock = std::fs::File::create(&lock).with_context(|| {
            format!(
                "{}: the sidecar records each slot it signs beside the key, so that directory must be writable",
                lock.display()
            )
        })?;
        if vote_lock.try_lock().is_err() {
            bail!("{vote} is in use by another Afterglow sidecar");
        }
        let slot = Self::read_slot(&path)?;
        Ok(HighWater {
            path,
            slot,
            _locks: Some((locked, vote_lock)),
        })
    }

    /// In-memory high-water mark for `--dry-run`: reads `<vote>.slot` if one
    /// exists, takes no locks, and never writes to disk.
    pub fn dry_run(key: &Path, vote: &solana_pubkey::Pubkey) -> Result<Self> {
        let path = key.with_file_name(format!("{vote}.slot"));
        let slot = Self::read_slot(&path)?;
        Ok(HighWater {
            path,
            slot,
            _locks: None,
        })
    }

    fn read_slot(path: &Path) -> Result<Option<u64>> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                Ok(Some(s.trim().parse().with_context(|| {
                    format!("{}: not a slot", path.display())
                })?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// The newest slot signed, if any.
    pub fn slot(&self) -> Option<u64> {
        self.slot
    }

    /// Records `slot` durably (or in memory only for [`HighWater::dry_run`])
    /// and returns true if its window of `cadence` starts after that of the
    /// newest slot signed before; false, with nothing written, if not. Call
    /// it before signing. Both windows are taken on the cadence in force now,
    /// so a schedule that changed while the sidecar was down still allows one
    /// signature per window of it.
    pub fn advance(&mut self, slot: u64, cadence: &Cadence) -> Result<bool> {
        use std::io::Write;
        if self
            .slot
            .is_some_and(|s| cadence.window_start(slot) <= cadence.window_start(s))
        {
            return Ok(false);
        }
        if self._locks.is_none() {
            self.slot = Some(slot);
            return Ok(true);
        }
        let tmp = self.path.with_extension("slot.tmp");
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(slot.to_string().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
            // The rename is durable once the directory is.
            let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
            std::fs::File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
        };
        write().with_context(|| format!("writing {}", self.path.display()))?;
        self.slot = Some(slot);
        Ok(true)
    }
}

impl FalconKeypair {
    pub fn generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        FalconKeypair {
            secret: sk,
            public: pk.as_bytes().to_vec(),
        }
    }

    /// Write the raw PQClean pair: `<path>` (secret, mode 0600) and
    /// `<path>.pub`. Refuses to overwrite an existing secret key.
    #[cfg(test)]
    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .with_context(|| format!("creating {} (refusing to overwrite)", path.display()))?;
        f.write_all(self.secret.as_bytes())?;
        f.sync_all()?;
        std::fs::write(public_path(path), &self.public)
            .with_context(|| format!("writing {}", public_path(path).display()))?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let (secret, public) = match crate::keyfile::read(path)? {
            crate::keyfile::KeyFile::Secret { secret, public, .. } => (secret, public),
            crate::keyfile::KeyFile::Public(_) => {
                bail!(
                    "{} is a public key export, not a secret key",
                    path.display()
                )
            }
        };
        let secret = SecretKey::from_bytes(&secret)
            .map_err(|e| anyhow::anyhow!("{}: not a Falcon-512 secret key: {e}", path.display()))?;
        // Catch a bad key before it signs anything.
        let probe = [0xA5u8; afterglow::MESSAGE_LEN];
        let sig = afterglow_client::registration::falcon_sign(&secret, &probe);
        if !afterglow_client::quorum::signature_valid(&prepared_key(&public)?, &probe, &sig) {
            bail!("{} is not a valid Falcon-512 keypair", path.display());
        }
        Ok(FalconKeypair { secret, public })
    }

    /// The program's 1024-byte prepared form of the public key, as stored in
    /// `FalconKey::prepared_key`.
    pub fn prepared(&self) -> Result<[u8; afterglow::PREPARED_LEN]> {
        prepared_key(&self.public)
    }
}

/// Prepared form of a raw Falcon-512 public key.
pub fn prepared_key(public: &[u8]) -> Result<[u8; afterglow::PREPARED_LEN]> {
    let p = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(public)
        .map_err(|e| anyhow::anyhow!("bad Falcon public key: {e:?}"))?
        .try_prepare_pubkey()
        .map_err(|e| anyhow::anyhow!("bad Falcon public key: {e:?}"))?;
    let mut out = [0u8; afterglow::PREPARED_LEN];
    out.copy_from_slice(p.as_bytes());
    Ok(out)
}

/// Signs attestations for one vote account on one cluster.
pub struct Signer {
    pub falcon_sk: SecretKey,
    pub vote: Pubkey,
    pub genesis: [u8; 32],
}

impl Signer {
    /// Standard (randomized) Falcon-512 over the message, in the
    /// 666-byte padded format.
    pub fn sign(&self, a: &Attestation) -> AttestationPost {
        let message = a.message_bytes(&self.genesis);
        let sig = afterglow_client::registration::falcon_sign(&self.falcon_sk, &message);
        AttestationPost {
            vote: self.vote.to_string(),
            slot: a.slot,
            message: hex::encode(message),
            signature: hex::encode(sig),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterglow_client::quorum::signature_valid;
    use afterglow_core::Cadence;

    fn mark_in(dir: &tempfile::TempDir, vote: &Pubkey) -> HighWater {
        let key = dir.path().join("falcon.key");
        if !key.exists() {
            std::fs::write(&key, b"").unwrap();
        }
        HighWater::load(&key, vote).unwrap()
    }

    /// The cadence changes from 64 to 128 between two signatures: windows
    /// are judged on the cadence in force.
    #[test]
    fn guard_holds_when_the_cadence_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = mark_in(&dir, &Pubkey::new_unique());
        assert!(m.advance(5119, &Cadence::DEFAULT).unwrap());
        let c = Cadence { modulo: 128 };
        assert!(m.advance(5180, &c).unwrap()); // window 5120..5248
                                               // The same 128-slot window: 5183, and 5200 (another 64-slot one).
        assert!(!m.advance(5183, &c).unwrap());
        assert!(!m.advance(5200, &c).unwrap());
        assert!(!m.advance(5119, &c).unwrap());
        assert!(m.advance(5375, &c).unwrap());
    }

    #[test]
    fn guard_after_restart_on_a_new_cadence() {
        let dir = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let mut m = mark_in(&dir, &vote);
        assert!(m.advance(5119, &Cadence::DEFAULT).unwrap());
        drop(m);
        let mut m = mark_in(&dir, &vote);
        let c = Cadence { modulo: 128 };
        // 5100 shares 5119's 128-slot window (4992..5120).
        assert!(!m.advance(5100, &c).unwrap());
        assert!(!m.advance(5119, &c).unwrap());
        assert!(m.advance(5247, &c).unwrap());
    }

    #[test]
    fn signed_post_verifies_against_prepared_key() {
        let kp = FalconKeypair::generate();
        let s = Signer {
            falcon_sk: kp.secret,
            vote: Pubkey::new_unique(),
            genesis: [7; 32],
        };
        let a = Attestation {
            slot: 63,
            bank_hash: [2; 32],
        };
        let p = s.sign(&a);
        assert_eq!(p.slot, 63);
        assert_eq!(p.vote, s.vote.to_string());
        let msg: [u8; afterglow::MESSAGE_LEN] =
            hex::decode(&p.message).unwrap().try_into().unwrap();
        assert_eq!(msg, a.message_bytes(&[7; 32]));
        let sig: [u8; 666] = hex::decode(&p.signature).unwrap().try_into().unwrap();
        assert!(signature_valid(&kp.prepared().unwrap(), &msg, &sig));
    }

    #[test]
    fn key_files_roundtrip_and_refuse_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.key");
        let kp = FalconKeypair::generate();
        kp.save(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), 1281);
        assert_eq!(std::fs::read(public_path(&path)).unwrap().len(), 897);
        let back = FalconKeypair::load(&path).unwrap();
        assert_eq!(back.public, kp.public);
        assert!(kp.save(&path).is_err());
        // A mismatched public key is rejected.
        std::fs::write(public_path(&path), FalconKeypair::generate().public).unwrap();
        assert!(FalconKeypair::load(&path).is_err());
    }
}
