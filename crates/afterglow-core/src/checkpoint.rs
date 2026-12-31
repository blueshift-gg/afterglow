//! The checkpoint cadence: which slots a sidecar signs.
//!
//! A coordinator announces its [`Cadence`] (`GET /v1/cadence`) and the
//! sidecars pointed at it sign on it, so their signatures land on the same
//! slots. The program does not care: it accepts any slot in `SlotHashes`.
//!
//! A checkpoint is a slot that is a multiple of `modulo`, exactly. A skipped
//! multiple has no checkpoint: the next multiple is the next chance. The
//! cadence is set once and rarely changed; a change takes effect when the
//! coordinator restarts with it, and sidecars refetch when they see that.

use serde::{Deserialize, Serialize};

/// The smallest modulo a sidecar or coordinator accepts: below it, the
/// verifier's load grows quickly.
pub const MIN_MODULO: u64 = 32;
/// The largest modulo accepted: 4096 slots is over 27 minutes at 400 ms.
pub const MAX_MODULO: u64 = 4096;

/// Checkpoints are the slots `s` with `s % modulo == 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Cadence {
    pub modulo: u64,
}

/// Why a cadence is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum CadenceError {
    /// A modulo outside `MIN_MODULO..=MAX_MODULO`.
    ModuloOutOfBounds(u64),
    /// Not a number of slots.
    BadFormat(String),
}

impl std::fmt::Display for CadenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CadenceError::ModuloOutOfBounds(m) => {
                write!(f, "modulo {m} is outside {MIN_MODULO}..={MAX_MODULO} slots")
            }
            CadenceError::BadFormat(s) => write!(f, "{s:?}: expected a modulo in slots"),
        }
    }
}

impl std::error::Error for CadenceError {}

impl Default for Cadence {
    fn default() -> Self {
        Cadence::DEFAULT
    }
}

impl Cadence {
    /// Every 64th slot, and what a coordinator without `/v1/cadence` means.
    pub const DEFAULT: Cadence = Cadence { modulo: 64 };

    /// The modulo is within `MIN_MODULO..=MAX_MODULO`.
    pub fn validate(&self) -> Result<(), CadenceError> {
        if (MIN_MODULO..=MAX_MODULO).contains(&self.modulo) {
            Ok(())
        } else {
            Err(CadenceError::ModuloOutOfBounds(self.modulo))
        }
    }

    /// `slot` is a checkpoint: a multiple of `modulo`.
    pub fn is_checkpoint(&self, slot: u64) -> bool {
        slot.is_multiple_of(self.modulo)
    }

    /// The checkpoint at or before `slot`: the start of its window, the
    /// `modulo` slots that share it. A vote's candidate allowance and the
    /// sidecar's double-sign guard count these windows.
    pub fn window_start(&self, slot: u64) -> u64 {
        slot - slot % self.modulo
    }

    /// The first slot after `slot`'s window: the next checkpoint.
    pub fn window_end(&self, slot: u64) -> u64 {
        self.window_start(slot) + self.modulo
    }

    /// From the coordinator's `CADENCE` (a modulo in slots), validated.
    pub fn parse_env(cadence: &str) -> Result<Cadence, CadenceError> {
        let modulo = cadence
            .trim()
            .parse()
            .map_err(|_| CadenceError::BadFormat(cadence.to_string()))?;
        let c = Cadence { modulo };
        c.validate()?;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_are_exact_multiples() {
        let c = Cadence::DEFAULT;
        for s in [0, 64, 128, 539_120_128] {
            assert!(c.is_checkpoint(s), "{s}");
        }
        for s in [1, 63, 65, 127, 539_120_127] {
            assert!(!c.is_checkpoint(s), "{s}");
        }
        assert!(Cadence { modulo: 100 }.is_checkpoint(300));
        assert!(!Cadence { modulo: 100 }.is_checkpoint(256));
    }

    #[test]
    fn windows_start_at_checkpoints() {
        for modulo in [32, 64, 100, 128, 4096] {
            let c = Cadence { modulo };
            for slot in 0..20_000u64 {
                let (s, e) = (c.window_start(slot), c.window_end(slot));
                assert!(s <= slot && slot < e, "{modulo}: {slot} not in {s}..{e}");
                assert!(c.is_checkpoint(s) && c.is_checkpoint(e));
                assert_eq!(e - s, modulo);
            }
        }
    }

    #[test]
    fn validate_enforces_bounds() {
        assert_eq!(
            Cadence { modulo: 31 }.validate(),
            Err(CadenceError::ModuloOutOfBounds(31))
        );
        assert_eq!(
            Cadence { modulo: 4097 }.validate(),
            Err(CadenceError::ModuloOutOfBounds(4097))
        );
        assert!(Cadence { modulo: 32 }.validate().is_ok());
        assert!(Cadence { modulo: 4096 }.validate().is_ok());
    }

    #[test]
    fn parse_env_reads_the_modulo() {
        assert_eq!(Cadence::parse_env(" 128 "), Ok(Cadence { modulo: 128 }));
        assert_eq!(
            Cadence::parse_env("8"),
            Err(CadenceError::ModuloOutOfBounds(8))
        );
        assert!(matches!(
            Cadence::parse_env("64@0"),
            Err(CadenceError::BadFormat(_))
        ));
    }

    #[test]
    fn json_shape() {
        assert_eq!(
            serde_json::to_value(Cadence { modulo: 128 }).unwrap(),
            serde_json::json!({"modulo": 128})
        );
        // A 0.2.0 coordinator's `{"window": 64}` meant the last block of a
        // window, not a multiple: it is refused, not misread.
        assert!(serde_json::from_value::<Cadence>(serde_json::json!({"window": 64})).is_err());
    }
}
