//! The checkpoint cadence: which slot of each window a sidecar signs.
//!
//! A coordinator announces its [`Cadence`] (`GET /v1/cadence`) and the
//! sidecars pointed at it sign on it, so their signatures land on the same
//! slots. The program does not care: it accepts any slot in `SlotHashes`.
//!
//! A cadence is set once and rarely changed. A change takes effect when the
//! coordinator restarts with it; sidecars notice the restart (a new boot id)
//! and refetch, and also refetch every minute. Windows count from genesis,
//! so the grid needs no history: what is in flight across a change costs at
//! most a window's checkpoint, which the next one supersedes.

use serde::{Deserialize, Serialize};

/// The smallest window a sidecar or coordinator accepts: below it, the
/// verifier's load grows quickly.
pub const MIN_WINDOW: u64 = 32;
/// The largest window accepted: 4096 slots is over 27 minutes at 400 ms.
pub const MAX_WINDOW: u64 = 4096;

/// Windows of `window` slots from genesis: slot `s` is in window
/// `s / window`. A window's checkpoint is its last block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Cadence {
    pub window: u64,
}

/// Why a cadence is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum CadenceError {
    /// A window outside `MIN_WINDOW..=MAX_WINDOW`.
    WindowOutOfBounds(u64),
    /// Not a number of slots.
    BadFormat(String),
}

impl std::fmt::Display for CadenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CadenceError::WindowOutOfBounds(w) => {
                write!(f, "window {w} is outside {MIN_WINDOW}..={MAX_WINDOW} slots")
            }
            CadenceError::BadFormat(s) => write!(f, "{s:?}: expected a window in slots"),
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
    /// Windows of 64 slots: the cadence before it was configurable, and the
    /// one a coordinator without `/v1/cadence` uses.
    pub const DEFAULT: Cadence = Cadence { window: 64 };

    /// The window is within `MIN_WINDOW..=MAX_WINDOW`.
    pub fn validate(&self) -> Result<(), CadenceError> {
        if (MIN_WINDOW..=MAX_WINDOW).contains(&self.window) {
            Ok(())
        } else {
            Err(CadenceError::WindowOutOfBounds(self.window))
        }
    }

    /// The first slot of `slot`'s window.
    pub fn window_start(&self, slot: u64) -> u64 {
        slot - slot % self.window
    }

    /// The first slot after `slot`'s window.
    pub fn window_end(&self, slot: u64) -> u64 {
        self.window_start(slot) + self.window
    }

    /// On a direct edge of the rooted chain, the parent is the last block
    /// of its window exactly when the child is in a later window.
    pub fn closes_window(&self, parent: u64, child: u64) -> bool {
        parent / self.window < child / self.window
    }

    /// From the coordinator's `CADENCE` (a window in slots), validated.
    pub fn parse_env(cadence: &str) -> Result<Cadence, CadenceError> {
        let window = cadence
            .trim()
            .parse()
            .map_err(|_| CadenceError::BadFormat(cadence.to_string()))?;
        let c = Cadence { window };
        c.validate()?;
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matches_the_old_rule() {
        let c = Cadence::DEFAULT;
        for (p, ch) in [(62, 65), (63, 64), (0, 63), (127, 130), (60, 61)] {
            assert_eq!(c.closes_window(p, ch), p / 64 < ch / 64, "{p}->{ch}");
        }
        assert_eq!(c.window_start(130), 128);
        assert_eq!(c.window_end(130), 192);
    }

    #[test]
    fn skipped_boundary_slots_still_close_the_window() {
        let c = Cadence { window: 128 };
        // 126 and 127 skipped: 125 is the last block of window 0.
        assert!(c.closes_window(125, 128));
        assert!(!c.closes_window(125, 126));
        assert!(c.closes_window(255, 256));
    }

    #[test]
    fn a_larger_window_keeps_boundaries_of_the_default() {
        // From 64 to 128: every 128-slot boundary was a 64-slot one.
        let c = Cadence { window: 128 };
        for s in (0..10_000).step_by(128) {
            assert!(Cadence::DEFAULT.closes_window(s + 127, s + 128));
            assert!(c.closes_window(s + 127, s + 128));
            assert!(!c.closes_window(s + 63, s + 64));
        }
    }

    #[test]
    fn windows_partition_the_slots() {
        for window in [32, 64, 100, 128, 4096] {
            let c = Cadence { window };
            for slot in 0..20_000u64 {
                let (s, e) = (c.window_start(slot), c.window_end(slot));
                assert!(s <= slot && slot < e, "{window}: {slot} not in {s}..{e}");
                assert_eq!(e - s, window);
                assert_eq!(c.window_start(e), e, "{window}: windows are contiguous");
            }
        }
    }

    #[test]
    fn validate_enforces_bounds() {
        assert_eq!(
            Cadence { window: 31 }.validate(),
            Err(CadenceError::WindowOutOfBounds(31))
        );
        assert_eq!(
            Cadence { window: 4097 }.validate(),
            Err(CadenceError::WindowOutOfBounds(4097))
        );
        assert!(Cadence { window: 32 }.validate().is_ok());
        assert!(Cadence { window: 4096 }.validate().is_ok());
    }

    #[test]
    fn parse_env_reads_the_window() {
        assert_eq!(Cadence::parse_env(" 128 "), Ok(Cadence { window: 128 }));
        assert_eq!(
            Cadence::parse_env("8"),
            Err(CadenceError::WindowOutOfBounds(8))
        );
        assert!(matches!(
            Cadence::parse_env("64@0"),
            Err(CadenceError::BadFormat(_))
        ));
    }

    #[test]
    fn json_shape() {
        assert_eq!(
            serde_json::to_value(Cadence { window: 128 }).unwrap(),
            serde_json::json!({"window": 128})
        );
    }
}
