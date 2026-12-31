//! The checkpoint cadence: which slot of each window a sidecar signs.
//!
//! A coordinator announces its [`Cadence`] (`GET /v1/cadence`) and the
//! sidecars pointed at it sign on it, so their signatures land on the same
//! slots. The program does not care: it accepts any slot in `SlotHashes`.

use serde::{Deserialize, Serialize};

/// Slots per checkpoint window, starting at genesis.
pub const WINDOW: u64 = 64;

/// On a direct edge of the rooted chain, the parent is the last produced
/// block of its window exactly when the child is in a later window.
pub fn closes_window(parent: u64, child: u64) -> bool {
    parent / WINDOW < child / WINDOW
}

/// The smallest window a sidecar or coordinator accepts: below it, the
/// verifier's load grows quickly.
pub const MIN_WINDOW: u64 = 32;
/// The largest window accepted: 4096 slots is over 27 minutes at 400 ms.
pub const MAX_WINDOW: u64 = 4096;
/// A scheduled change must be at least this many slots ahead of the
/// coordinator's tip when it starts (about 10 minutes at 400 ms, two
/// sidecar refreshes with room), so every sidecar switches at its slot.
pub const MIN_NOTICE_SLOTS: u64 = 1500;

/// A scheduled change of window: from `from_slot` on, windows are `window`
/// slots long, counted from `from_slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Change {
    pub window: u64,
    pub from_slot: u64,
}

/// Windows of `window` slots counted from `from_slot`, then, if `next` is
/// set, windows of `next.window` counted from `next.from_slot`. A window's
/// checkpoint is its last block. Slots before `from_slot` sit on the same
/// grid extended backwards (the schedule before it is not kept): they are
/// older than the switch, and `window_start` stays monotone in the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Cadence {
    pub window: u64,
    pub from_slot: u64,
    pub next: Option<Change>,
}

/// Why a cadence is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum CadenceError {
    /// A window outside `MIN_WINDOW..=MAX_WINDOW`.
    WindowOutOfBounds(u64),
    /// `next.from_slot` is not after `from_slot`.
    NextNotAfter,
    /// `next.from_slot` does not start a window of the current schedule.
    NextNotOnBoundary,
    /// `next.from_slot` is ahead of the tip, but by less than
    /// `MIN_NOTICE_SLOTS`.
    NoticeTooShort { from_slot: u64, tip: u64 },
    /// Not `<window>@<from_slot>` (or `none` for the next change).
    BadFormat(String),
}

impl std::fmt::Display for CadenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CadenceError::WindowOutOfBounds(w) => {
                write!(f, "window {w} is outside {MIN_WINDOW}..={MAX_WINDOW} slots")
            }
            CadenceError::NextNotAfter => {
                write!(
                    f,
                    "the next change's from_slot is not after the current from_slot"
                )
            }
            CadenceError::NextNotOnBoundary => write!(
                f,
                "the next change's from_slot does not start a window of the current cadence"
            ),
            CadenceError::NoticeTooShort { from_slot, tip } => write!(
                f,
                "the next change starts at slot {from_slot}, only {} slots after the tip {tip}: \
                 schedule it at least {MIN_NOTICE_SLOTS} slots ahead",
                from_slot - tip
            ),
            CadenceError::BadFormat(s) => {
                write!(
                    f,
                    "{s:?}: expected <window>@<from_slot> (or none for the next change)"
                )
            }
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
    /// Windows of 64 slots from genesis: the cadence before it was
    /// configurable, and the one a coordinator without `/v1/cadence` uses.
    pub const DEFAULT: Cadence = Cadence {
        window: 64,
        from_slot: 0,
        next: None,
    };

    /// Bounds on both windows, and a next change after `from_slot` that
    /// starts a window of the current schedule.
    pub fn validate(&self) -> Result<(), CadenceError> {
        let bounded = |w: u64| {
            if (MIN_WINDOW..=MAX_WINDOW).contains(&w) {
                Ok(())
            } else {
                Err(CadenceError::WindowOutOfBounds(w))
            }
        };
        bounded(self.window)?;
        if let Some(n) = self.next {
            bounded(n.window)?;
            if n.from_slot <= self.from_slot {
                return Err(CadenceError::NextNotAfter);
            }
            if !(n.from_slot - self.from_slot).is_multiple_of(self.window) {
                return Err(CadenceError::NextNotOnBoundary);
            }
        }
        Ok(())
    }

    /// Refuses a next change ahead of `tip` by less than `MIN_NOTICE_SLOTS`.
    /// One already passed is allowed: a restart after the switch.
    pub fn check_notice(&self, tip: u64) -> Result<(), CadenceError> {
        match self.next {
            Some(n) if tip < n.from_slot && n.from_slot - tip < MIN_NOTICE_SLOTS => {
                Err(CadenceError::NoticeTooShort {
                    from_slot: n.from_slot,
                    tip,
                })
            }
            _ => Ok(()),
        }
    }

    /// The (window, from_slot) in force at `slot`.
    fn schedule_at(&self, slot: u64) -> (u64, u64) {
        match self.next {
            Some(n) if slot >= n.from_slot => (n.window, n.from_slot),
            _ => (self.window, self.from_slot),
        }
    }

    /// The first slot of `slot`'s window.
    pub fn window_start(&self, slot: u64) -> u64 {
        let (window, from) = self.schedule_at(slot);
        if slot >= from {
            from + (slot - from) / window * window
        } else {
            // Backwards from `from`; the first window is cut at genesis.
            from.saturating_sub((from - slot).div_ceil(window) * window)
        }
    }

    /// The first slot after `slot`'s window.
    pub fn window_end(&self, slot: u64) -> u64 {
        let (window, from) = self.schedule_at(slot);
        if slot >= from {
            self.window_start(slot) + window
        } else {
            from - ((from - slot).div_ceil(window) - 1) * window
        }
    }

    /// On a direct edge of the rooted chain, the parent is the last block
    /// of its window exactly when the child is in a later window.
    pub fn closes_window(&self, parent: u64, child: u64) -> bool {
        self.window_start(parent) < self.window_start(child)
    }

    /// From the coordinator's `CADENCE` (`<window>@<from_slot>`) and
    /// `NEXT_CADENCE` (the same, or `none`), validated.
    pub fn parse_env(cadence: &str, next: &str) -> Result<Cadence, CadenceError> {
        let pair = |s: &str| -> Result<(u64, u64), CadenceError> {
            let bad = || CadenceError::BadFormat(s.to_string());
            let (w, f) = s.trim().split_once('@').ok_or_else(bad)?;
            Ok((w.parse().map_err(|_| bad())?, f.parse().map_err(|_| bad())?))
        };
        let (window, from_slot) = pair(cadence)?;
        let next = match next.trim() {
            "none" => None,
            n => {
                let (window, from_slot) = pair(n)?;
                Some(Change { window, from_slot })
            }
        };
        let c = Cadence {
            window,
            from_slot,
            next,
        };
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
            assert_eq!(c.closes_window(p, ch), closes_window(p, ch), "{p}->{ch}");
        }
        assert_eq!(c.window_start(130), 128);
        assert_eq!(c.window_end(130), 192);
    }

    #[test]
    fn skipped_boundary_slots_still_close_the_window() {
        let c = Cadence {
            window: 128,
            from_slot: 0,
            next: None,
        };
        assert!(c.closes_window(120, 131)); // 121..=130 skipped
        assert!(!c.closes_window(120, 127));
    }

    #[test]
    fn a_scheduled_change_switches_at_its_slot() {
        let c = Cadence {
            window: 64,
            from_slot: 0,
            next: Some(Change {
                window: 128,
                from_slot: 5120,
            }),
        };
        assert_eq!(c.window_start(5119), 5056);
        assert_eq!(c.window_start(5120), 5120);
        assert_eq!(c.window_start(5247), 5120);
        assert_eq!(c.window_start(5248), 5248);
        assert_eq!(c.window_end(5119), 5120);
        assert_eq!(c.window_end(5120), 5248);
        assert!(c.closes_window(5119, 5120)); // old window's last block
        assert!(!c.closes_window(5183, 5184)); // old grid boundary, mid new window
        assert!(c.closes_window(5247, 5248));
    }

    #[test]
    fn slots_before_from_slot_extend_the_grid_backwards() {
        let c = Cadence {
            window: 128,
            from_slot: 5120,
            next: None,
        };
        assert_eq!(c.window_start(5119), 4992);
        assert_eq!(c.window_start(4992), 4992);
        assert_eq!(c.window_start(4991), 4864);
        assert_eq!(c.window_start(0), 0);
        assert!(c.closes_window(5119, 5120));
        assert!(c.window_start(5000) <= c.window_start(5200));
        // from_slot not a multiple of the window: the grid still ends there.
        let odd = Cadence {
            window: 100,
            from_slot: 150,
            next: None,
        };
        assert_eq!(odd.window_start(149), 50);
        assert_eq!(odd.window_start(49), 0);
        assert_eq!(odd.window_start(10), 0);
        assert_eq!(odd.window_end(149), 150);
        assert_eq!(odd.window_end(49), 50);
        assert_eq!(c.window_end(5119), 5120);
        assert_eq!(c.window_end(4991), 4992);
    }

    #[test]
    fn windows_partition_the_slots() {
        for c in [
            Cadence::DEFAULT,
            Cadence {
                window: 64,
                from_slot: 0,
                next: Some(Change {
                    window: 128,
                    from_slot: 5120,
                }),
            },
            Cadence {
                window: 100,
                from_slot: 150,
                next: Some(Change {
                    window: 40,
                    from_slot: 550,
                }),
            },
        ] {
            let mut prev = 0;
            for s in 0..8000 {
                let (a, b) = (c.window_start(s), c.window_end(s));
                assert!(a <= s && s < b, "{c:?} {s}: {a}..{b}");
                assert!(a >= prev, "{c:?} not monotone at {s}");
                if a != prev {
                    assert_eq!(c.window_end(s - 1), a, "{c:?} gap before {s}");
                }
                prev = a;
            }
        }
    }

    #[test]
    fn validate_enforces_bounds_and_boundary() {
        assert!(Cadence::DEFAULT.validate().is_ok());
        assert_eq!(
            Cadence {
                window: 31,
                from_slot: 0,
                next: None
            }
            .validate(),
            Err(CadenceError::WindowOutOfBounds(31))
        );
        assert_eq!(
            Cadence {
                window: 4097,
                from_slot: 0,
                next: None
            }
            .validate(),
            Err(CadenceError::WindowOutOfBounds(4097))
        );
        let next = |w, f| Cadence {
            window: 64,
            from_slot: 0,
            next: Some(Change {
                window: w,
                from_slot: f,
            }),
        };
        assert_eq!(
            next(128, 5100).validate(),
            Err(CadenceError::NextNotOnBoundary)
        );
        assert_eq!(
            next(16, 5120).validate(),
            Err(CadenceError::WindowOutOfBounds(16))
        );
        assert_eq!(
            Cadence {
                window: 64,
                from_slot: 6400,
                next: Some(Change {
                    window: 128,
                    from_slot: 6400
                })
            }
            .validate(),
            Err(CadenceError::NextNotAfter)
        );
        assert!(next(128, 5120).validate().is_ok());
    }

    #[test]
    fn notice_allows_a_switch_already_passed() {
        let c = Cadence {
            window: 64,
            from_slot: 0,
            next: Some(Change {
                window: 128,
                from_slot: 5120,
            }),
        };
        assert!(c.check_notice(5120).is_ok()); // passed: a restart after the switch
        assert!(c.check_notice(9000).is_ok());
        assert!(c.check_notice(3000).is_ok()); // 2120 ahead
        assert_eq!(
            c.check_notice(4000),
            Err(CadenceError::NoticeTooShort {
                from_slot: 5120,
                tip: 4000
            })
        );
        assert!(Cadence::DEFAULT.check_notice(0).is_ok());
    }

    #[test]
    fn parse_env_reads_both_variables() {
        assert_eq!(Cadence::parse_env("64@0", "none"), Ok(Cadence::DEFAULT));
        assert_eq!(
            Cadence::parse_env("64@0", "128@5120"),
            Ok(Cadence {
                window: 64,
                from_slot: 0,
                next: Some(Change {
                    window: 128,
                    from_slot: 5120
                })
            })
        );
        assert!(matches!(
            Cadence::parse_env("64", "none"),
            Err(CadenceError::BadFormat(_))
        ));
        assert!(matches!(
            Cadence::parse_env("64@0", "x@1"),
            Err(CadenceError::BadFormat(_))
        ));
        assert!(matches!(
            Cadence::parse_env("64@0", "128@5100"),
            Err(CadenceError::NextNotOnBoundary)
        ));
    }

    #[test]
    fn json_shape() {
        let c = Cadence {
            window: 64,
            from_slot: 0,
            next: Some(Change {
                window: 128,
                from_slot: 5120,
            }),
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"window":64,"from_slot":0,"next":{"window":128,"from_slot":5120}}"#
        );
        assert_eq!(
            serde_json::to_string(&Cadence::DEFAULT).unwrap(),
            r#"{"window":64,"from_slot":0,"next":null}"#
        );
        let back: Cadence = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }
}
