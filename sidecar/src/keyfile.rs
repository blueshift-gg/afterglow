//! Falcon-512 key files, in two forms told apart by their content:
//!
//! * JSON: a single array of byte values. 1281 values starting `0x59` are a
//!   secret key (the public key is derived from it); 897 starting `0x09` are
//!   a public key export. Any file name will do; `keygen` defaults to
//!   `<base58(sha256(pk))>.json`.
//! * Raw PQClean: the 1281-byte secret key at `<file>`, and optionally the
//!   897-byte public key at `<file>.pub`, which must match the secret key.
//!
//! A file whose first non-whitespace byte is `[` is JSON, anything else raw.

use std::io::Write;
use std::path::{Path, PathBuf};

use afterglow_client::falcon_key::{public_from_secret, PUBLIC_LEN, SECRET_LEN};
use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

const SECRET_HEADER: u8 = 0x59;
const PUBLIC_HEADER: u8 = 0x09;

/// What a key file holds.
pub enum KeyFile {
    Secret {
        secret: Zeroizing<Vec<u8>>,
        public: Vec<u8>,
        /// Whether it was the JSON form.
        json: bool,
    },
    /// A public key export (JSON, 897 values).
    Public(Vec<u8>),
}

/// Path of the public key belonging to raw secret key file `path`.
pub fn public_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

/// Reads the key file at `path`, whichever form it is. For a raw key,
/// `<file>.pub` is read if present and must equal the public key derived
/// from the secret key; if absent the public key is derived.
pub fn read(path: &Path) -> Result<KeyFile> {
    let bytes =
        Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    let is_json = bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'[');
    if is_json {
        return parse_json(&bytes).with_context(|| format!("{}", path.display()));
    }
    // A raw `<file>.pub`, given on its own, is a public key.
    if bytes.len() == PUBLIC_LEN && bytes[0] == PUBLIC_HEADER {
        return Ok(KeyFile::Public(bytes.to_vec()));
    }
    let public = derive(&bytes).with_context(|| format!("{}", path.display()))?;
    let pp = public_path(path);
    match std::fs::read(&pp) {
        Ok(on_disk) => {
            if on_disk != public {
                bail!(
                    "{} and {} do not match: the public key file is not this secret key's",
                    path.display(),
                    pp.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("reading {}", pp.display())),
    }
    Ok(KeyFile::Secret {
        secret: bytes,
        public: public.to_vec(),
        json: false,
    })
}

/// The public key of the key file at `path`, any form. The form is found by
/// peeking at the first non-whitespace byte only. A JSON key is parsed (its
/// public key is derived or exported; a sibling `.pub` is ignored). For a raw
/// key whose `<file>.pub` exists, only that file is read: the secret is not
/// parsed, and its first byte is the public header 0x59.
pub fn read_public(path: &Path) -> Result<Vec<u8>> {
    if !first_byte_is_bracket(path)? {
        let pp = public_path(path);
        match std::fs::read(&pp) {
            Ok(public) => {
                crate::signer::prepared_key(&public)
                    .with_context(|| format!("{}", pp.display()))?;
                return Ok(public);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", pp.display())),
        }
    }
    match read(path)? {
        KeyFile::Secret { public, .. } | KeyFile::Public(public) => Ok(public),
    }
}

/// Whether the file's first non-whitespace byte is `[`, reading no further.
fn first_byte_is_bracket(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        // A raw key's `.pub` can stand alone; `read` reports a truly missing key.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut byte = [0u8; 1];
    loop {
        if f.read(&mut byte)
            .with_context(|| format!("reading {}", path.display()))?
            == 0
        {
            return Ok(false);
        }
        if !byte[0].is_ascii_whitespace() {
            return Ok(byte[0] == b'[');
        }
    }
}

fn derive(secret: &[u8]) -> Result<[u8; PUBLIC_LEN]> {
    if secret.len() != SECRET_LEN {
        bail!(
            "not a Falcon-512 secret key: {} bytes, expected {SECRET_LEN}",
            secret.len()
        );
    }
    Ok(public_from_secret(secret)?)
}

fn parse_json(bytes: &[u8]) -> Result<KeyFile> {
    // Errors never echo file content: it may be a secret key.
    let values: Zeroizing<Vec<u16>> =
        Zeroizing::new(serde_json::from_slice(bytes).map_err(|e| {
            anyhow::anyhow!(
                "not a JSON array of byte values (line {}, column {})",
                e.line(),
                e.column()
            )
        })?);
    let mut raw = Zeroizing::new(Vec::with_capacity(values.len()));
    for &v in values.iter() {
        match u8::try_from(v) {
            Ok(b) => raw.push(b),
            Err(_) => bail!("value out of range: byte values are 0..=255"),
        }
    }
    match (raw.len(), raw.first().copied()) {
        (SECRET_LEN, Some(SECRET_HEADER)) => {
            let public = derive(&raw)?.to_vec();
            Ok(KeyFile::Secret {
                secret: raw,
                public,
                json: true,
            })
        }
        (PUBLIC_LEN, Some(PUBLIC_HEADER)) => Ok(KeyFile::Public(raw.to_vec())),
        (n, _) => bail!(
            "not a Falcon-512 key: {n} values; expected {SECRET_LEN} (secret key, starting {SECRET_HEADER}) or {PUBLIC_LEN} (public key, starting {PUBLIC_HEADER})"
        ),
    }
}

fn write_json(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let json = Zeroizing::new(serde_json::to_vec(bytes)?);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {} (refusing to overwrite)", path.display()))?;
    f.write_all(&json)?;
    f.sync_all()?;
    Ok(())
}

/// Writes the JSON secret key at exactly `path`: compact, mode 0600, never
/// over an existing file.
pub fn write_json_secret(path: &Path, secret: &[u8]) -> Result<()> {
    write_json(path, secret, 0o600)
}

/// Writes a JSON public key export at exactly `path`, never over an existing
/// file.
pub fn write_json_public(path: &Path, public: &[u8]) -> Result<()> {
    write_json(path, public, 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::FalconKeypair;
    use pqcrypto_traits::sign::SecretKey as _;

    fn secret_of(kp: &FalconKeypair) -> Vec<u8> {
        kp.secret.as_bytes().to_vec()
    }

    #[test]
    fn json_and_raw_forms_of_one_key_agree() {
        let dir = tempfile::tempdir().unwrap();
        let kp = FalconKeypair::generate();
        let raw = dir.path().join("a.key");
        kp.save(&raw).unwrap();
        let js = dir.path().join("a.json");
        write_json_secret(&js, &secret_of(&kp)).unwrap();
        match (read(&raw).unwrap(), read(&js).unwrap()) {
            (
                KeyFile::Secret {
                    public: p1,
                    json: j1,
                    secret: s1,
                },
                KeyFile::Secret {
                    public: p2,
                    json: j2,
                    secret: s2,
                },
            ) => {
                assert_eq!(p1, kp.public);
                assert_eq!(p1, p2);
                assert_eq!(*s1, *s2);
                assert!(!j1);
                assert!(j2);
            }
            _ => panic!("expected secret keys"),
        }
    }

    #[test]
    fn json_key_with_whitespace_and_newline_loads() {
        let dir = tempfile::tempdir().unwrap();
        let kp = FalconKeypair::generate();
        let body: Vec<String> = secret_of(&kp).iter().map(|b| format!("  {b}")).collect();
        let text = format!("\n [\n{}\n]\n\n", body.join(",\n"));
        let path = dir.path().join("pretty.json");
        std::fs::write(&path, text).unwrap();
        let back = FalconKeypair::load(&path).unwrap();
        assert_eq!(back.public, kp.public);
    }

    #[test]
    fn raw_public_key_file_is_a_public_key_not_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.key");
        let kp = FalconKeypair::generate();
        kp.save(&path).unwrap();
        let pub_path = public_path(&path);
        assert_eq!(read_public(&pub_path).unwrap(), kp.public);
        assert!(matches!(read(&pub_path).unwrap(), KeyFile::Public(p) if p == kp.public));
        assert!(FalconKeypair::load(&pub_path).is_err());
    }

    #[test]
    fn raw_key_without_pub_derives() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.key");
        let kp = FalconKeypair::generate();
        kp.save(&path).unwrap();
        std::fs::remove_file(public_path(&path)).unwrap();
        assert_eq!(read_public(&path).unwrap(), kp.public);
        assert_eq!(FalconKeypair::load(&path).unwrap().public, kp.public);
    }

    #[test]
    fn raw_pair_with_mismatched_pub_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.key");
        FalconKeypair::generate().save(&path).unwrap();
        std::fs::write(public_path(&path), FalconKeypair::generate().public).unwrap();
        let err = read(&path).err().unwrap();
        assert!(format!("{err:#}").contains("do not match"), "{err:#}");
    }

    #[test]
    fn export_is_refused_as_a_secret_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.pub.json");
        write_json_public(&path, &FalconKeypair::generate().public).unwrap();
        let err = FalconKeypair::load(&path).err().unwrap();
        assert!(
            format!("{err:#}").contains("is a public key export, not a secret key"),
            "{err:#}"
        );
    }

    #[test]
    fn export_is_accepted_by_read_public() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.pub.json");
        let kp = FalconKeypair::generate();
        write_json_public(&path, &kp.public).unwrap();
        assert_eq!(read_public(&path).unwrap(), kp.public);
    }

    #[test]
    fn bad_json_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let kp = FalconKeypair::generate();
        let sk = secret_of(&kp);
        let check = |name: &str, text: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            let err = format!("{:#}", read(&path).err().unwrap());
            assert!(!err.contains("\"x\""), "{err}");
            err
        };
        let arr = |v: &[String]| format!("[{}]", v.join(","));
        let nums: Vec<String> = sk.iter().map(|b| b.to_string()).collect();
        check("short.json", arr(&nums[..1280]));
        let mut big = nums.clone();
        big[5] = "256".into();
        assert!(check("big.json", arr(&big)).contains("out of range"));
        let mut s = nums.clone();
        s[5] = "\"x\"".into();
        check("str.json", arr(&s));
        let mut pk: Vec<String> = kp.public.iter().map(|b| b.to_string()).collect();
        pk[0] = "89".into();
        check("pk89.json", arr(&pk));
        let mut zero = nums.clone();
        zero[0] = "0".into();
        check("header.json", arr(&zero));
    }

    #[test]
    fn json_key_under_any_name_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.json");
        let kp = FalconKeypair::generate();
        write_json_secret(&path, &secret_of(&kp)).unwrap();
        assert_eq!(FalconKeypair::load(&path).unwrap().public, kp.public);
    }

    #[test]
    fn written_json_key_is_0600_compact_and_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.json");
        let kp = FalconKeypair::generate();
        write_json_secret(&path, &secret_of(&kp)).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let body = std::fs::read(&path).unwrap();
        assert!(!body.contains(&b' '));
        assert!(write_json_secret(&path, &secret_of(&kp)).is_err());
    }

    #[test]
    fn json_key_ignores_a_stray_pub_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.json");
        let kp = FalconKeypair::generate();
        write_json_secret(&path, &secret_of(&kp)).unwrap();
        std::fs::write(public_path(&path), FalconKeypair::generate().public).unwrap();
        assert_eq!(read_public(&path).unwrap(), kp.public);
    }

    #[test]
    fn json_export_ignores_a_stray_pub_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.pub.json");
        let kp = FalconKeypair::generate();
        write_json_public(&path, &kp.public).unwrap();
        std::fs::write(public_path(&path), FalconKeypair::generate().public).unwrap();
        assert_eq!(read_public(&path).unwrap(), kp.public);
    }

    #[test]
    fn raw_read_public_does_not_parse_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("falcon.key");
        let kp = FalconKeypair::generate();
        kp.save(&path).unwrap();
        let mut sk = secret_of(&kp);
        sk[1..].fill(0xFF);
        std::fs::write(&path, sk).unwrap();
        assert_eq!(read_public(&path).unwrap(), kp.public);
    }
}
