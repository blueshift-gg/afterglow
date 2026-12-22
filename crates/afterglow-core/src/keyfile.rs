//! 32-byte ML-DSA seed key file, mode 0600.

use rand::{RngCore, rngs::OsRng};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

#[derive(Debug)]
pub enum KeyFileError {
    Io(io::Error),
    WrongLength(usize),
    InsecurePermissions(u32),
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::WrongLength(n) => write!(f, "key file has {n} bytes, expected 32"),
            Self::InsecurePermissions(m) => {
                write!(f, "key file mode {m:o} is too permissive, expected 600")
            }
        }
    }
}

impl std::error::Error for KeyFileError {}

impl From<io::Error> for KeyFileError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Create a new seed file (fails if the path exists) and return the seed.
pub fn generate(path: &Path) -> io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&seed)?;
    f.sync_all()?;
    Ok(seed)
}

pub fn load(path: &Path) -> Result<[u8; 32], KeyFileError> {
    let mut f = OpenOptions::new().read(true).open(path)?;
    let mode = f.metadata()?.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyFileError::InsecurePermissions(mode));
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    buf.try_into()
        .map_err(|v: Vec<u8>| KeyFileError::WrongLength(v.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn generate_then_load() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        let seed = generate(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load(&p).unwrap(), seed);
    }

    #[test]
    fn generate_refuses_existing_path() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        generate(&p).unwrap();
        assert_eq!(
            generate(&p).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn load_rejects_wrong_length() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        std::fs::write(&p, [1u8; 31]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(load(&p), Err(KeyFileError::WrongLength(31))));
    }

    #[test]
    fn load_rejects_mode_0644() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        std::fs::write(&p, [1u8; 32]).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load(&p),
            Err(KeyFileError::InsecurePermissions(0o644))
        ));
    }
}
