//! Ingest API token derived from the ML-DSA key-file seed.
//!
//! `api_token = SHA-256("afterglow-api-token" || 0x01 || seed)`. The aggregator
//! stores only `SHA-256(api_token)`, bound into the identity-signed registration.

use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"afterglow-api-token";
const BEARER_PREFIX: &str = "Bearer ";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApiToken([u8; 32]);

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiToken(..)")
    }
}

impl ApiToken {
    pub fn from_seed(seed: &[u8; 32]) -> ApiToken {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update([0x01]);
        h.update(seed);
        ApiToken(h.finalize().into())
    }

    pub fn sha256(&self) -> [u8; 32] {
        token_sha256(&self.0)
    }

    /// `Authorization` header value: `Bearer <lowercase hex>`.
    pub fn bearer(&self) -> String {
        format!("{BEARER_PREFIX}{}", hex::encode(self.0))
    }
}

pub fn token_sha256(token: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Accepts exactly `Bearer ` plus 64 lowercase hex chars; returns the raw token bytes.
pub fn parse_bearer(header: &str) -> Option<[u8; 32]> {
    let h = header.strip_prefix(BEARER_PREFIX)?;
    if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(h).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_derivation_is_domain_separated_and_stable() {
        let t = ApiToken::from_seed(&[7u8; 32]);
        let mut h = Sha256::new();
        h.update(b"afterglow-api-token");
        h.update([0x01]);
        h.update([7u8; 32]);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(t.bearer(), format!("Bearer {}", hex::encode(expected)));
        assert_eq!(t.sha256(), <[u8; 32]>::from(Sha256::digest(expected)));
        assert_ne!(ApiToken::from_seed(&[8u8; 32]), t);
    }

    #[test]
    fn debug_does_not_leak() {
        let t = ApiToken::from_seed(&[7u8; 32]);
        let hex_tok = t.bearer().trim_start_matches("Bearer ").to_string();
        assert!(!format!("{t:?}").contains(&hex_tok));
        assert_eq!(format!("{t:?}"), "ApiToken(..)");
    }

    #[test]
    fn parse_bearer_strict() {
        let t = ApiToken::from_seed(&[7u8; 32]);
        let raw = parse_bearer(&t.bearer()).unwrap();
        assert_eq!(token_sha256(&raw), t.sha256());
        for bad in [
            "",
            "Bearer",
            "Bearer ",
            "bearer 00",
            "Basic abc",
            &t.bearer().to_uppercase().replace("BEARER", "Bearer"),
            &format!("{} ", t.bearer()),
            &t.bearer()[..70],
        ] {
            assert!(parse_bearer(bad).is_none(), "{bad:?}");
        }
    }
}
