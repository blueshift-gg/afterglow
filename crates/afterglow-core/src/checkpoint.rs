//! The checkpoint rule: which block validators attest for each 64-slot window.
//!
//! Window `w` covers slots `64w ..= 64w + 63`; its boundary is
//! `B = 64w + 63`. Walking finalized blocks in slot order, the checkpoint of
//! window `w` is the block named by the **first** block-final certificate
//! recorded in a finalized block whose slot is `>= B`. The certified slot is
//! usually `< B` (a certificate is recorded after the block it certifies) and
//! may lie in an earlier window.
//!
//! Edge cases (deliberate):
//! - Certificates recorded in blocks with slot `< B` never count for window `w`.
//! - If one recording block is the first certificate-carrying block at or
//!   after several boundaries (a long run of blocks without certificates), it
//!   resolves all those windows to the same block.
//! - A certificate may name a slot in an earlier window, or the same block as
//!   the previous window's checkpoint. The window's checkpoint is still that
//!   block. Because the resulting [`Attestation`] is identical to the one
//!   already emitted, it is not emitted again: the window is resolved and
//!   covered by the earlier attestation. (Only an attestation equal to the
//!   most recently emitted one is suppressed.)
//! - The tracker needs the certified block's `bank_hash`, which it only knows
//!   from a footer it was pushed. If that footer was never seen (or has been
//!   pruned), the window is skipped and counted in [`CheckpointTracker::skipped`].
//! - Footers must arrive in increasing slot order. A footer whose slot is not
//!   greater than the last accepted one (duplicate or out of order) is ignored.
//! - Determinism across restarts and stream loss: the first footer a tracker
//!   accepts, and any footer whose `parent_slot` is not the last accepted
//!   slot (a lost footer), may follow missed blocks. Windows before that
//!   footer's own window are then skipped (counted in `skipped`), so the
//!   tracker never resolves a window from a partial view and picks a
//!   different checkpoint than its peers.
//! - A certificate naming the recording block itself or a later slot is
//!   invalid; the window is skipped.

use std::collections::BTreeMap;

use crate::message::Attestation;

/// Slots per checkpoint window.
pub const WINDOW: u64 = 64;
/// Bank hashes are remembered for at least this many slots behind the newest
/// footer (requirement: >= 640).
pub const RETAIN_SLOTS: u64 = 1024;
/// Length of an encoded [`FinalizedFooter`] frame.
pub const FRAME_LEN: usize = 89;

/// What the tracker needs from one finalized block: its slot, its bank hash
/// and the block-final certificate it records, if any, as
/// `(certified_slot, certified_block_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedFooter {
    pub slot: u64,
    /// Slot of the previous finalized block (the chain is linear).
    pub parent_slot: u64,
    pub bank_hash: [u8; 32],
    pub cert: Option<(u64, [u8; 32])>,
}

/// Boundary slot of window `w`.
pub fn boundary(window: u64) -> u64 {
    window.saturating_mul(WINDOW).saturating_add(WINDOW - 1)
}

/// Encode a footer as the plugin's 89-byte frame:
/// `slot LE(8) ‖ parent_slot LE(8) ‖ bank_hash(32) ‖ has_cert(1) ‖ cert_slot LE(8) ‖ cert_block_id(32)`.
/// Without a certificate the cert fields are zero.
pub fn encode_frame(f: &FinalizedFooter) -> [u8; FRAME_LEN] {
    let mut out = [0u8; FRAME_LEN];
    out[..8].copy_from_slice(&f.slot.to_le_bytes());
    out[8..16].copy_from_slice(&f.parent_slot.to_le_bytes());
    out[16..48].copy_from_slice(&f.bank_hash);
    if let Some((cs, bid)) = f.cert {
        out[48] = 1;
        out[49..57].copy_from_slice(&cs.to_le_bytes());
        out[57..89].copy_from_slice(&bid);
    }
    out
}

/// Inverse of [`encode_frame`]. `None` if `has_cert` is not 0 or 1, or if it
/// is 0 and the cert fields are not all zero.
pub fn decode_frame(b: &[u8; FRAME_LEN]) -> Option<FinalizedFooter> {
    let cert = match b[48] {
        0 if b[49..].iter().all(|&x| x == 0) => None,
        1 => Some((
            u64::from_le_bytes(b[49..57].try_into().unwrap()),
            b[57..89].try_into().unwrap(),
        )),
        _ => return None,
    };
    Some(FinalizedFooter {
        slot: u64::from_le_bytes(b[..8].try_into().unwrap()),
        parent_slot: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        bank_hash: b[16..48].try_into().unwrap(),
        cert,
    })
}

/// Applies the checkpoint rule to a stream of finalized footers.
#[derive(Debug)]
pub struct CheckpointTracker {
    /// Next window whose checkpoint is undetermined.
    next_window: u64,
    /// Slot of the last accepted footer.
    last_slot: Option<u64>,
    /// bank_hash of recently seen slots.
    bank_hashes: BTreeMap<u64, [u8; 32]>,
    last_emitted: Option<Attestation>,
    skipped: u64,
}

impl CheckpointTracker {
    /// Track windows starting with the one containing `start_slot`.
    pub fn new(start_slot: u64) -> Self {
        CheckpointTracker {
            next_window: start_slot / WINDOW,
            last_slot: None,
            bank_hashes: BTreeMap::new(),
            last_emitted: None,
            skipped: 0,
        }
    }

    /// Feed the next finalized footer. Returns the checkpoints this footer
    /// determines (usually none or one), each window at most once.
    pub fn push(&mut self, f: FinalizedFooter) -> Vec<Attestation> {
        match self.last_slot {
            Some(last) if f.slot <= last => return Vec::new(),
            // Contiguous: f's parent is the last footer we accepted.
            Some(last) if f.parent_slot == last => {}
            // First footer after start/restart, or a footer was lost: we may
            // have missed a block at or after an earlier window's boundary,
            // so only windows from f's own window on can be decided safely.
            _ => self.clamp_to(f.slot / WINDOW),
        }
        self.last_slot = Some(f.slot);
        self.bank_hashes.insert(f.slot, f.bank_hash);
        if let Some(cutoff) = f.slot.checked_sub(RETAIN_SLOTS) {
            while self
                .bank_hashes
                .first_key_value()
                .is_some_and(|(&k, _)| k < cutoff)
            {
                self.bank_hashes.pop_first();
            }
        }

        let Some((cert_slot, block_id)) = f.cert else {
            return Vec::new();
        };
        // This is the first certificate-carrying block at or after the
        // boundary of every still-open window whose boundary is <= f.slot.
        let first = boundary(self.next_window);
        if first > f.slot {
            return Vec::new();
        }
        let resolved = (f.slot - first) / WINDOW + 1;
        self.next_window += resolved;
        // A block cannot certify itself or a later block.
        let known = (cert_slot < f.slot)
            .then(|| self.bank_hashes.get(&cert_slot))
            .flatten();
        let Some(&bank_hash) = known else {
            self.skipped += resolved;
            return Vec::new();
        };
        let a = Attestation {
            slot: cert_slot,
            block_id,
            bank_hash,
        };
        if self.last_emitted == Some(a) {
            return Vec::new();
        }
        self.last_emitted = Some(a);
        vec![a]
    }

    /// Skip (and count) every open window before `window`.
    fn clamp_to(&mut self, window: u64) {
        if window > self.next_window {
            self.skipped += window - self.next_window;
            self.next_window = window;
        }
    }

    /// Windows whose checkpoint could not be emitted because the certified
    /// block's footer was unknown.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bh(slot: u64) -> [u8; 32] {
        let mut h = [0xB0; 32];
        h[..8].copy_from_slice(&slot.to_le_bytes());
        h
    }

    fn bid(slot: u64) -> [u8; 32] {
        let mut h = [0x1D; 32];
        h[..8].copy_from_slice(&slot.to_le_bytes());
        h
    }

    /// A footer whose parent is `slot - 1` (only for frame tests).
    fn footer(slot: u64, cert: Option<u64>) -> FinalizedFooter {
        footer_with_parent(slot.saturating_sub(1), slot, cert)
    }

    fn footer_with_parent(parent_slot: u64, slot: u64, cert: Option<u64>) -> FinalizedFooter {
        FinalizedFooter {
            slot,
            parent_slot,
            bank_hash: bh(slot),
            cert: cert.map(|c| (c, bid(c))),
        }
    }

    /// Push the next block of a linear chain: its parent is the last
    /// accepted footer (slots in between had no block).
    fn feed(t: &mut CheckpointTracker, slot: u64, cert: Option<u64>) -> Vec<Attestation> {
        let parent = t.last_slot.unwrap_or(slot.saturating_sub(1));
        t.push(footer_with_parent(parent, slot, cert))
    }

    fn att(slot: u64) -> Attestation {
        Attestation {
            slot,
            block_id: bid(slot),
            bank_hash: bh(slot),
        }
    }

    /// Block `64k` (k > 0) records the cert for `64k - 1`; no other certs.
    fn first_of_window_certifies_parent(s: u64) -> Option<u64> {
        (s > 0 && s.is_multiple_of(WINDOW)).then(|| s - 1)
    }

    /// Push footers for every slot in `slots` (cert per `cert_of`), collecting output.
    fn run(
        t: &mut CheckpointTracker,
        slots: impl IntoIterator<Item = u64>,
        cert_of: impl Fn(u64) -> Option<u64>,
    ) -> Vec<Attestation> {
        slots
            .into_iter()
            .flat_map(|s| feed(t, s, cert_of(s)))
            .collect()
    }

    #[test]
    fn boundary_block_certified_in_own_window() {
        let mut t = CheckpointTracker::new(0);
        // The cert for 63 lands in 64; 63 itself records none.
        let out = run(&mut t, 0..=70, first_of_window_certifies_parent);
        assert_eq!(out, vec![att(63)]);
        assert_eq!(t.skipped(), 0);
    }

    #[test]
    fn cert_recorded_in_boundary_block_counts() {
        let mut t = CheckpointTracker::new(0);
        // Every block certifies its parent: block 63 (>= B) records cert 62.
        let out = run(&mut t, 0..=64 * 2 + 5, |s| s.checked_sub(1));
        assert_eq!(out, vec![att(62), att(126)]);
    }

    #[test]
    fn skipped_boundary_uses_first_cert_after() {
        let mut t = CheckpointTracker::new(0);
        // No blocks at 63 or 64.
        let mut out = run(&mut t, 0..=62, |_| None);
        out.extend(feed(&mut t, 65, Some(61)));
        out.extend(feed(&mut t, 66, Some(65)));
        assert_eq!(out, vec![att(61)]);
    }

    #[test]
    fn cert_order_is_by_recording_block() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=63, |_| None);
        out.extend(feed(&mut t, 64, Some(60)));
        out.extend(feed(&mut t, 66, Some(63)));
        assert_eq!(out, vec![att(60)]);
    }

    #[test]
    fn blocks_without_cert_are_skipped_over() {
        let mut t = CheckpointTracker::new(0);
        let out = run(&mut t, 0..=66, |s| (s == 66).then_some(62));
        assert_eq!(out, vec![att(62)]);
    }

    #[test]
    fn certs_before_boundary_do_not_count() {
        let mut t = CheckpointTracker::new(0);
        // Certs recorded at 10..=62 are ignored; first cert at >= 63 is in 64.
        let out = run(&mut t, 0..=64, |s| match s {
            10..=62 => Some(s - 1),
            64 => Some(50),
            _ => None,
        });
        assert_eq!(out, vec![att(50)]);
    }

    #[test]
    fn emits_each_window_once_across_many_windows() {
        let mut t = CheckpointTracker::new(0);
        let out = run(&mut t, 0..=64 * 3 + 10, first_of_window_certifies_parent);
        assert_eq!(out, vec![att(63), att(127), att(191)]);
    }

    #[test]
    fn start_slot_selects_first_window() {
        let mut t = CheckpointTracker::new(130); // window 2
        let out = run(&mut t, 0..=64 * 4, first_of_window_certifies_parent);
        assert_eq!(out, vec![att(191), att(255)]);
    }

    #[test]
    fn missing_certified_footer_skips_window() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, (0..=63).filter(|&s| s != 40), |_| None);
        out.extend(feed(&mut t, 64, Some(40)));
        assert!(out.is_empty());
        assert_eq!(t.skipped(), 1);
        // The next window proceeds normally.
        out.extend(run(&mut t, 65..=128, first_of_window_certifies_parent));
        assert_eq!(out, vec![att(127)]);
        assert_eq!(t.skipped(), 1);
    }

    #[test]
    fn cert_for_future_slot_skips_window() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=63, |_| None);
        out.extend(feed(&mut t, 64, Some(99)));
        assert!(out.is_empty());
        assert_eq!(t.skipped(), 1);
    }

    #[test]
    fn duplicate_and_out_of_order_pushes_are_ignored() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=64, |s| (s == 64).then_some(63));
        assert_eq!(out, vec![att(63)]);
        // Replaying the recording block, or an older one with a different
        // cert/bank_hash, changes nothing.
        out = feed(&mut t, 64, Some(63));
        out.extend(feed(&mut t, 30, Some(20)));
        out.extend(t.push(FinalizedFooter {
            slot: 63,
            parent_slot: 62,
            bank_hash: [0xEE; 32],
            cert: None,
        }));
        assert!(out.is_empty());
        // Window 1 still uses the original bank hash of 63 if certified again.
        let out = run(&mut t, 65..=127, |_| None);
        assert!(out.is_empty());
        assert_eq!(feed(&mut t, 128, Some(127)), vec![att(127)]);
        assert_eq!(t.skipped(), 0);
    }

    #[test]
    fn cert_naming_earlier_window_slot_is_still_the_checkpoint() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=64, |s| (s == 64).then_some(63));
        // Window 1's first cert at >= 127 names slot 20 (window 0).
        out.extend(run(&mut t, 65..=127, |_| None));
        out.extend(feed(&mut t, 128, Some(20)));
        assert_eq!(out, vec![att(63), att(20)]);
    }

    #[test]
    fn cert_naming_previous_checkpoint_is_not_re_emitted() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=64, |s| (s == 64).then_some(63));
        out.extend(run(&mut t, 65..=127, |_| None));
        out.extend(feed(&mut t, 128, Some(63))); // window 1 → 63 again
        out.extend(run(&mut t, 129..=192, |s| (s == 192).then_some(191)));
        assert_eq!(out, vec![att(63), att(191)]);
        assert_eq!(t.skipped(), 0);
    }

    #[test]
    fn one_cert_resolving_several_windows_emits_once() {
        let mut t = CheckpointTracker::new(0);
        // No certs at all until slot 200 (past boundaries 63, 127, 191).
        let mut out = run(&mut t, 0..=200, |s| (s == 200).then_some(199));
        // Window 3 (boundary 255) is then resolved by the next cert.
        out.extend(run(&mut t, 201..=256, |s| (s == 256).then_some(255)));
        assert_eq!(out, vec![att(199), att(255)]);
    }

    #[test]
    fn huge_gap_is_constant_time_and_counts_each_window() {
        let mut t = CheckpointTracker::new(0);
        assert!(feed(&mut t, 0, None).is_empty());
        // Block 300_000_000's parent is block 0 (no blocks in between), so
        // this is not a stream gap; the cert names an unseen slot.
        assert!(feed(&mut t, 300_000_000, Some(299_999_999)).is_empty());
        assert_eq!(t.skipped(), (300_000_000 - 63) / 64 + 1);
        let out = run(&mut t, 300_000_001..=300_000_100, |s| s.checked_sub(1));
        assert_eq!(out, vec![att(300_000_062)]);
    }

    #[test]
    fn restarted_tracker_does_not_resolve_window_from_partial_stream() {
        let cert_of = |s: u64| match s {
            64 => Some(63),
            101 => Some(100),
            _ => None,
        };
        let mut long = CheckpointTracker::new(0);
        assert_eq!(run(&mut long, 0..=101, cert_of), vec![att(63)]);
        // Restarted with new(0) but the stream begins at slot 100.
        let mut restarted = CheckpointTracker::new(0);
        assert!(run(&mut restarted, 100..=101, cert_of).is_empty());
        assert_eq!(restarted.skipped(), 1);
        // Later windows agree with the long-running tracker.
        let tail = |s: u64| (s == 128).then_some(127);
        let a = run(&mut long, 102..=130, tail);
        let b = run(&mut restarted, 102..=130, tail);
        assert_eq!(a, vec![att(127)]);
        assert_eq!(a, b);
    }

    #[test]
    fn first_footer_at_boundary_still_resolves_its_window() {
        let mut t = CheckpointTracker::new(0);
        let out = run(&mut t, 63..=64, |s| (s == 64).then_some(63));
        assert_eq!(out, vec![att(63)]);
        assert_eq!(t.skipped(), 0);
    }

    #[test]
    fn gap_in_stream_skips_affected_windows() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=63, |_| None);
        // Footer 64 (carrying the cert for 63) is lost; 65 names 64 as
        // parent and carries an older cert for 62, which peers never pick.
        out.extend(t.push(footer_with_parent(64, 65, Some(62))));
        assert!(out.is_empty());
        assert_eq!(t.skipped(), 1);
        // Window 1 is not affected by the gap.
        out.extend(run(&mut t, 66..=128, first_of_window_certifies_parent));
        assert_eq!(out, vec![att(127)]);
        assert_eq!(t.skipped(), 1);
    }

    #[test]
    fn gap_spanning_windows_skips_each() {
        let mut t = CheckpointTracker::new(0);
        run(&mut t, 0..=10, |_| None);
        // Lost everything from 11 to 199; 200's parent was 199.
        assert!(t.push(footer_with_parent(199, 200, Some(5))).is_empty());
        assert_eq!(t.skipped(), 3); // windows 0, 1, 2
        let out = run(&mut t, 201..=256, first_of_window_certifies_parent);
        assert_eq!(out, vec![att(255)]);
    }

    #[test]
    fn contiguous_stream_unaffected_by_parent_check() {
        // Chain with skipped slots (no blocks at 63, 64): parents link up.
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=62, |_| None);
        out.extend(t.push(footer_with_parent(62, 65, Some(61))));
        out.extend(run(&mut t, 66..=128, first_of_window_certifies_parent));
        assert_eq!(out, vec![att(61), att(127)]);
        assert_eq!(t.skipped(), 0);
    }

    #[test]
    fn self_cert_is_rejected() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=63, |_| None);
        out.extend(feed(&mut t, 64, Some(64)));
        assert!(out.is_empty());
        assert_eq!(t.skipped(), 1);
    }

    #[test]
    fn bank_hash_retained_for_640_slots() {
        let mut t = CheckpointTracker::new(0);
        let mut out = run(&mut t, 0..=700, |_| None);
        out.extend(feed(&mut t, 701, Some(701 - 640)));
        assert_eq!(out, vec![att(61)]);
        assert_eq!(t.skipped(), 0);
        assert!(t.bank_hashes.len() as u64 <= RETAIN_SLOTS + 1);
    }

    #[test]
    fn bank_hash_store_is_bounded() {
        let mut t = CheckpointTracker::new(0);
        run(&mut t, 0..5000, |_| None);
        assert!(t.bank_hashes.len() as u64 <= RETAIN_SLOTS + 1);
        assert!(t.bank_hashes.contains_key(&(4999 - 640)));
    }

    #[test]
    fn frame_roundtrip() {
        for f in [footer(0x0102030405060708, Some(77)), footer(5, None)] {
            let b = encode_frame(&f);
            assert_eq!(b.len(), 89);
            assert_eq!(decode_frame(&b), Some(f));
        }
        let b = encode_frame(&footer_with_parent(
            0x0A0B,
            0x0102030405060708,
            Some(0x1122),
        ));
        assert_eq!(&b[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&b[8..16], &0x0A0Bu64.to_le_bytes());
        assert_eq!(&b[16..48], &bh(0x0102030405060708));
        assert_eq!(b[48], 1);
        assert_eq!(&b[49..57], &0x1122u64.to_le_bytes());
        assert_eq!(&b[57..89], &bid(0x1122));
    }

    #[test]
    fn decode_frame_rejects_bad_flag_or_stray_cert_bytes() {
        let mut b = encode_frame(&footer(5, Some(4)));
        b[48] = 2;
        assert_eq!(decode_frame(&b), None);
        let mut b = encode_frame(&footer(5, None));
        b[53] = 1;
        assert_eq!(decode_frame(&b), None);
        let mut b = encode_frame(&footer(5, None));
        b[88] = 1;
        assert_eq!(decode_frame(&b), None);
    }
}
