/// Slots per checkpoint window, starting at genesis.
pub const WINDOW: u64 = 64;

/// On a direct edge of the rooted chain, the parent is the last produced
/// block of its window exactly when the child is in a later window.
pub fn closes_window(parent: u64, child: u64) -> bool {
    parent / WINDOW < child / WINDOW
}
