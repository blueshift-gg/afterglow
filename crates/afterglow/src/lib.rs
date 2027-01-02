//! Read `afterglow` accounts and build the exact messages its program verifies.
//!
//! The program registers a Falcon-512 key per vote account (authorized by a
//! BLS signature from the vote account's BLS key) and proves stake-weighted
//! quorums over Afterglow checkpoint messages. This crate is the no_std,
//! dependency-free source of truth for the program id, account layouts,
//! instruction tags and signed-message formats.
#![no_std]
#[cfg(test)]
extern crate std;

/// Program id of `afterglow`: `Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`.
pub const ID: [u8; 32] = [
    143, 175, 168, 47, 92, 218, 0, 21, 3, 7, 13, 192, 136, 152, 53, 121, 55, 106, 40, 210, 187, 84,
    170, 228, 41, 175, 17, 55, 7, 176, 91, 217,
];

pub const FALCON_SEED: &[u8] = b"falcon";
pub const QUORUM_SEED: &[u8] = b"quorum";
pub const LATEST_SEED: &[u8] = b"latest";
pub const EVENT_AUTHORITY_SEED: &[u8] = b"event_authority";

/// The `["event_authority"]` PDA, `HmMBhyVaqibEb64CVtcUfRHbiJERxwQBTnfVjgMrKw2r`:
/// the only signer `EMIT` accepts, so an event inner instruction can only come
/// from the program itself.
pub const EVENT_AUTHORITY: [u8; 32] = [
    249, 23, 94, 132, 208, 43, 85, 173, 83, 141, 129, 155, 90, 140, 110, 252, 61, 115, 179, 212,
    45, 205, 44, 19, 98, 165, 224, 115, 89, 228, 22, 35,
];
pub const EVENT_AUTHORITY_BUMP: u8 = 254;

/// The event authority PDA and its bump (precomputed: this crate has no
/// curve math; the client tests check it against `find_program_address`).
pub const fn event_authority() -> ([u8; 32], u8) {
    (EVENT_AUTHORITY, EVENT_AUTHORITY_BUMP)
}

/// `sha256("account:FalconKey")[..8]`
pub const FALCON_KEY_DISC: [u8; 8] = [0x37, 0x05, 0xb0, 0x38, 0xd5, 0xde, 0xb8, 0x2a];
/// `sha256("account:Quorum")[..8]`
pub const QUORUM_DISC: [u8; 8] = [0x97, 0x1d, 0xc5, 0x6c, 0xe9, 0x93, 0x5c, 0xe7];
/// `sha256("account:Latest")[..8]`
pub const LATEST_DISC: [u8; 8] = [0xee, 0x54, 0x39, 0x5b, 0xde, 0x0a, 0xe5, 0xa7];

// FalconKey layout.
pub const FALCON_KEY_LEN: usize = 1122;
pub const FK_VOTE: usize = 8;
pub const FK_COUNTER: usize = 40;
pub const FK_REGISTERED_SLOT: usize = 48;
pub const FK_PENDING_HASH: usize = 56;
pub const FK_PENDING_EPOCH: usize = 88;
pub const FK_BLS_RECOVERY: usize = 96;
pub const FK_BUMP: usize = 97;
/// Prepared Falcon key: 1024 bytes, `[u16; 512]` little endian.
pub const FK_PREPARED: usize = 98;
pub const PREPARED_LEN: usize = 1024;

// Quorum layout.
pub const Q_SLOT: usize = 8;
pub const Q_EPOCH: usize = 16;
pub const Q_TABLE: usize = 24;
pub const Q_TOTAL: usize = 56;
pub const Q_SIGNED: usize = 64;
pub const Q_SIGNERS: usize = 72;
pub const Q_STATUS: usize = 76;
pub const Q_BUMP: usize = 77;
pub const Q_OPENER: usize = 78;
pub const Q_MESSAGE: usize = 110;
/// u32 LE: number of ranks the bitmap covers.
pub const Q_BITMAP_LEN: usize = Q_MESSAGE + MESSAGE_LEN;
pub const Q_BITMAP: usize = Q_BITMAP_LEN + 4;

/// Account length for a quorum over a table of `table_len` entries.
pub const fn quorum_len(table_len: usize) -> usize {
    Q_BITMAP + table_len.div_ceil(8)
}

// Latest layout.
pub const L_SLOT: usize = 8;
pub const L_QUORUM: usize = 16;
pub const L_MESSAGE_HASH: usize = 48;
pub const L_BUMP: usize = 80;
pub const L_MESSAGE: usize = 81;
pub const LATEST_LEN: usize = L_MESSAGE + MESSAGE_LEN;

// Instruction tags.
pub const REGISTER: u8 = 0;
pub const ROTATE: u8 = 1;
pub const REQUEST_REREGISTER: u8 = 2;
pub const CANCEL_REREGISTER: u8 = 3;
pub const FINISH_REREGISTER: u8 = 4;
pub const SET_BLS_RECOVERY: u8 = 5;
pub const OPEN: u8 = 6;
pub const VERIFY: u8 = 7;
pub const CLOSE: u8 = 8;
pub const INIT_LATEST: u8 = 9;
/// Self-CPI only: `EMIT ‖ event`, signed by the event authority.
pub const EMIT: u8 = 10;

/// `sha256("afterglow:finalized")[..8]`
pub const FINALIZED_EVENT_DISC: [u8; 8] = [0x98, 0x9d, 0x2a, 0xa6, 0x26, 0x42, 0x80, 0x75];
/// `sha256("afterglow:signed")[..8]`
pub const SIGNED_EVENT_DISC: [u8; 8] = [0x6c, 0x4a, 0xf3, 0x3f, 0x76, 0x63, 0xd0, 0xf4];

// FinalizedEvent layout (after `EMIT`): `disc ‖ quorum[32] ‖ slot ‖ epoch ‖
// signed ‖ total ‖ message ‖ bitmap_len u32 (ranks) ‖ bitmap`, little endian.
pub const FE_QUORUM: usize = 8;
pub const FE_SLOT: usize = 40;
pub const FE_EPOCH: usize = 48;
pub const FE_SIGNED: usize = 56;
pub const FE_TOTAL: usize = 64;
pub const FE_MESSAGE: usize = 72;
pub const FE_BITMAP_LEN: usize = FE_MESSAGE + MESSAGE_LEN;
pub const FE_BITMAP: usize = FE_BITMAP_LEN + 4;

/// Length of a `FinalizedEvent` over `bitmap_len` ranks.
pub const fn finalized_event_len(bitmap_len: usize) -> usize {
    FE_BITMAP + bitmap_len.div_ceil(8)
}

// SignedEvent layout: `disc ‖ quorum[32] ‖ signed u64 ‖ signers u32 ‖
// count u16 ‖ ranks[count] u16`, little endian.
pub const SE_QUORUM: usize = 8;
pub const SE_SIGNED: usize = 40;
pub const SE_SIGNERS: usize = 48;
pub const SE_COUNT: usize = 52;
pub const SE_RANKS: usize = 54;

/// Length of a `SignedEvent` with `count` ranks.
pub const fn signed_event_len(count: usize) -> usize {
    SE_RANKS + 2 * count
}

/// Every attestation message starts with this: the domain tag and version 2.
pub const MESSAGE_HEADER: [u8; 22] = *b"afterglow-attestation\x02";
// Where the fields after the header sit in the message.
pub const MESSAGE_GENESIS: usize = MESSAGE_HEADER.len();
pub const MESSAGE_SLOT: usize = MESSAGE_GENESIS + 32;
pub const MESSAGE_BANK_HASH: usize = MESSAGE_SLOT + 8;
pub const MESSAGE_LEN: usize = MESSAGE_BANK_HASH + 32;

/// The program's custom error `UnknownSlotHash`: `open` found no
/// `(slot, bank_hash)` entry for the message in the cluster's SlotHashes
/// sysvar (the newest 512 slots).
pub const ERR_UNKNOWN_SLOT_HASH: u32 = 25;
pub const FALCON_PK_LEN: usize = 897;
pub const FALCON_SIG_LEN: usize = 666;
pub const BLS_SIG_LEN: usize = 96;
pub const HINTS_LEN: usize = 576;
pub const MAX_VERIFY: usize = 5;
/// Slots after a key was installed before `rotate` may replace it, about an
/// hour: bounds how many keys per validator an indexer has to keep.
pub const ROTATE_COOLDOWN: u64 = 10_000;
pub const THRESHOLD_BPS: u64 = 6000;
/// Full epochs between a re-registration request and the earliest finish:
/// a request in epoch `E` can finish from epoch `E + 3`.
pub const REREGISTER_DELAY_EPOCHS: u64 = 2;

/// Whether a re-registration requested in epoch `requested` may finish in
/// epoch `now`.
pub fn reregister_ready(requested: u64, now: u64) -> bool {
    now > requested.saturating_add(REREGISTER_DELAY_EPOCHS)
}
pub const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

fn key_message<const N: usize>(
    tag: &[u8],
    program: &[u8; 32],
    vote: &[u8; 32],
    hash: &[u8; 32],
    counter: u64,
) -> [u8; N] {
    let mut m = [0u8; N];
    let mut o = 0;
    for part in [tag, program, vote, hash, &counter.to_le_bytes()] {
        m[o..o + part.len()].copy_from_slice(part);
        o += part.len();
    }
    debug_assert_eq!(o, N);
    m
}

/// `b"pq-quorum-register-v1" ‖ program ‖ vote ‖ key_hash ‖ counter`
pub fn register_message(
    program: &[u8; 32],
    vote: &[u8; 32],
    key_hash: &[u8; 32],
    counter: u64,
) -> [u8; 125] {
    key_message(b"pq-quorum-register-v1", program, vote, key_hash, counter)
}

/// `b"pq-quorum-reregister-v1" ‖ program ‖ vote ‖ key_hash ‖ counter`
pub fn reregister_message(
    program: &[u8; 32],
    vote: &[u8; 32],
    key_hash: &[u8; 32],
    counter: u64,
) -> [u8; 127] {
    key_message(b"pq-quorum-reregister-v1", program, vote, key_hash, counter)
}

/// `b"pq-quorum-rotate-v1" ‖ program ‖ vote ‖ new_key_hash ‖ counter`
pub fn rotate_message(
    program: &[u8; 32],
    vote: &[u8; 32],
    new_key_hash: &[u8; 32],
    counter: u64,
) -> [u8; 123] {
    key_message(b"pq-quorum-rotate-v1", program, vote, new_key_hash, counter)
}

/// `b"pq-quorum-cancel-v1" ‖ program ‖ vote ‖ pending_hash ‖ counter`
pub fn cancel_message(
    program: &[u8; 32],
    vote: &[u8; 32],
    pending_hash: &[u8; 32],
    counter: u64,
) -> [u8; 123] {
    key_message(b"pq-quorum-cancel-v1", program, vote, pending_hash, counter)
}

/// `b"pq-quorum-recovery-v1" ‖ program ‖ vote ‖ enabled as u8 ‖ counter`
pub fn recovery_message(
    program: &[u8; 32],
    vote: &[u8; 32],
    enabled: bool,
    counter: u64,
) -> [u8; 94] {
    let mut m = [0u8; 94];
    m[..21].copy_from_slice(b"pq-quorum-recovery-v1");
    m[21..53].copy_from_slice(program);
    m[53..85].copy_from_slice(vote);
    m[85] = enabled as u8;
    m[86..].copy_from_slice(&counter.to_le_bytes());
    m
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The account is not owned by the afterglow program.
    WrongOwner,
    BadDiscriminator,
    BadLength,
}

fn u64_at(d: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[off..off + 8]);
    u64::from_le_bytes(b)
}

fn u32_at(d: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&d[off..off + 4]);
    u32::from_le_bytes(b)
}

fn arr32(d: &[u8], off: usize) -> &[u8; 32] {
    d[off..off + 32].try_into().unwrap()
}

/// A zero-copy view of a `FalconKey` account.
#[derive(Clone, Copy)]
pub struct FalconKey<'a>(&'a [u8]);

impl<'a> FalconKey<'a> {
    pub fn parse(owner: &[u8; 32], data: &'a [u8]) -> Result<Self, Error> {
        if owner != &ID {
            return Err(Error::WrongOwner);
        }
        if data.len() != FALCON_KEY_LEN {
            return Err(Error::BadLength);
        }
        if data[..8] != FALCON_KEY_DISC {
            return Err(Error::BadDiscriminator);
        }
        Ok(FalconKey(data))
    }

    pub fn vote(&self) -> &'a [u8; 32] {
        arr32(self.0, FK_VOTE)
    }

    pub fn counter(&self) -> u64 {
        u64_at(self.0, FK_COUNTER)
    }

    pub fn registered_slot(&self) -> u64 {
        u64_at(self.0, FK_REGISTERED_SLOT)
    }

    /// Hash of the key a pending re-registration will install; `None` if none.
    pub fn pending_key_hash(&self) -> Option<&'a [u8; 32]> {
        let h = arr32(self.0, FK_PENDING_HASH);
        if h == &[0u8; 32] {
            None
        } else {
            Some(h)
        }
    }

    pub fn pending_epoch(&self) -> u64 {
        u64_at(self.0, FK_PENDING_EPOCH)
    }

    pub fn bls_recovery(&self) -> bool {
        self.0[FK_BLS_RECOVERY] != 0
    }

    pub fn prepared_key(&self) -> &'a [u8; PREPARED_LEN] {
        self.0[FK_PREPARED..FK_PREPARED + PREPARED_LEN]
            .try_into()
            .unwrap()
    }
}

/// A zero-copy view of a `Quorum` account.
#[derive(Clone, Copy)]
pub struct Quorum<'a>(&'a [u8]);

impl<'a> Quorum<'a> {
    pub fn parse(owner: &[u8; 32], data: &'a [u8]) -> Result<Self, Error> {
        if owner != &ID {
            return Err(Error::WrongOwner);
        }
        if data.len() < Q_BITMAP {
            return Err(Error::BadLength);
        }
        if data[..8] != QUORUM_DISC {
            return Err(Error::BadDiscriminator);
        }
        let n = u32_at(data, Q_BITMAP_LEN) as usize;
        if data.len() != quorum_len(n) {
            return Err(Error::BadLength);
        }
        Ok(Quorum(data))
    }

    pub fn slot(&self) -> u64 {
        u64_at(self.0, Q_SLOT)
    }

    pub fn epoch(&self) -> u64 {
        u64_at(self.0, Q_EPOCH)
    }

    /// The epoch-stakes account (`current` or `previous`) passed at open.
    /// Informational: `verify` accepts either account as long as it holds
    /// this quorum's epoch and total stake (after a rotation the same set
    /// moves from `current` to `previous`).
    pub fn table(&self) -> &'a [u8; 32] {
        arr32(self.0, Q_TABLE)
    }

    pub fn total_stake(&self) -> u64 {
        u64_at(self.0, Q_TOTAL)
    }

    pub fn signed_stake(&self) -> u64 {
        u64_at(self.0, Q_SIGNED)
    }

    pub fn signers(&self) -> u32 {
        u32_at(self.0, Q_SIGNERS)
    }

    pub fn is_final(&self) -> bool {
        self.0[Q_STATUS] != 0
    }

    pub fn opener(&self) -> &'a [u8; 32] {
        arr32(self.0, Q_OPENER)
    }

    pub fn message(&self) -> &'a [u8; MESSAGE_LEN] {
        self.0[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN]
            .try_into()
            .unwrap()
    }

    /// Number of ranks the bitmap covers.
    pub fn bitmap_len(&self) -> usize {
        u32_at(self.0, Q_BITMAP_LEN) as usize
    }

    /// Whether the vote at `rank` has signed; false when out of range.
    pub fn has_signed(&self, rank: usize) -> bool {
        rank < self.bitmap_len() && self.0[Q_BITMAP + rank / 8] >> (rank % 8) & 1 == 1
    }
}

/// A zero-copy view of a `Latest` account.
#[derive(Clone, Copy)]
pub struct Latest<'a>(&'a [u8]);

impl<'a> Latest<'a> {
    pub fn parse(owner: &[u8; 32], data: &'a [u8]) -> Result<Self, Error> {
        if owner != &ID {
            return Err(Error::WrongOwner);
        }
        if data.len() != LATEST_LEN {
            return Err(Error::BadLength);
        }
        if data[..8] != LATEST_DISC {
            return Err(Error::BadDiscriminator);
        }
        Ok(Latest(data))
    }

    pub fn slot(&self) -> u64 {
        u64_at(self.0, L_SLOT)
    }

    pub fn quorum(&self) -> &'a [u8; 32] {
        arr32(self.0, L_QUORUM)
    }

    pub fn message_hash(&self) -> &'a [u8; 32] {
        arr32(self.0, L_MESSAGE_HASH)
    }

    /// The finalized checkpoint's message; all zero before the
    /// first quorum. Everything a consumer needs is in this one account,
    /// so it never has to read a quorum account that may be closed.
    pub fn message(&self) -> &'a [u8; MESSAGE_LEN] {
        self.0[L_MESSAGE..L_MESSAGE + MESSAGE_LEN]
            .try_into()
            .unwrap()
    }

    /// The cluster the checkpoint is from. The program does not know its
    /// cluster, so a consumer must compare this with the genesis hash it
    /// expects.
    pub fn genesis_hash(&self) -> &'a [u8; 32] {
        arr32(self.0, L_MESSAGE + MESSAGE_GENESIS)
    }

    pub fn bank_hash(&self) -> &'a [u8; 32] {
        arr32(self.0, L_MESSAGE + MESSAGE_BANK_HASH)
    }
}

/// The event `verify` emits when its batch makes a quorum final: the
/// quorum's state after the batch, message and bitmap included, so a
/// subscriber needs no account reads.
#[derive(Clone, Copy)]
pub struct FinalizedEvent<'a>(&'a [u8]);

impl<'a> FinalizedEvent<'a> {
    /// `data` is the inner instruction's data after the `EMIT` tag.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < FE_BITMAP {
            return Err(Error::BadLength);
        }
        if data[..8] != FINALIZED_EVENT_DISC {
            return Err(Error::BadDiscriminator);
        }
        if data.len() != finalized_event_len(u32_at(data, FE_BITMAP_LEN) as usize) {
            return Err(Error::BadLength);
        }
        Ok(FinalizedEvent(data))
    }

    pub fn quorum(&self) -> &'a [u8; 32] {
        arr32(self.0, FE_QUORUM)
    }

    pub fn slot(&self) -> u64 {
        u64_at(self.0, FE_SLOT)
    }

    pub fn epoch(&self) -> u64 {
        u64_at(self.0, FE_EPOCH)
    }

    pub fn signed_stake(&self) -> u64 {
        u64_at(self.0, FE_SIGNED)
    }

    pub fn total_stake(&self) -> u64 {
        u64_at(self.0, FE_TOTAL)
    }

    /// The checkpoint message: genesis hash, slot and bank hash.
    pub fn message(&self) -> &'a [u8; MESSAGE_LEN] {
        self.0[FE_MESSAGE..FE_MESSAGE + MESSAGE_LEN]
            .try_into()
            .unwrap()
    }

    /// Number of ranks the bitmap covers.
    pub fn bitmap_len(&self) -> usize {
        u32_at(self.0, FE_BITMAP_LEN) as usize
    }

    pub fn bitmap(&self) -> &'a [u8] {
        &self.0[FE_BITMAP..]
    }

    /// Whether the vote at `rank` had signed; false when out of range.
    pub fn has_signed(&self, rank: usize) -> bool {
        rank < self.bitmap_len() && self.0[FE_BITMAP + rank / 8] >> (rank % 8) & 1 == 1
    }
}

/// The event `verify` emits when its batch adds signers to an already-final
/// quorum: the ranks this batch added and the quorum's totals after it.
#[derive(Clone, Copy)]
pub struct SignedEvent<'a>(&'a [u8]);

impl<'a> SignedEvent<'a> {
    /// `data` is the inner instruction's data after the `EMIT` tag.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < SE_RANKS {
            return Err(Error::BadLength);
        }
        if data[..8] != SIGNED_EVENT_DISC {
            return Err(Error::BadDiscriminator);
        }
        let count = u16::from_le_bytes([data[SE_COUNT], data[SE_COUNT + 1]]) as usize;
        if data.len() != signed_event_len(count) {
            return Err(Error::BadLength);
        }
        Ok(SignedEvent(data))
    }

    pub fn quorum(&self) -> &'a [u8; 32] {
        arr32(self.0, SE_QUORUM)
    }

    pub fn signed_stake(&self) -> u64 {
        u64_at(self.0, SE_SIGNED)
    }

    pub fn signers(&self) -> u32 {
        u32_at(self.0, SE_SIGNERS)
    }

    /// The ranks this batch added, in batch order.
    pub fn ranks(&self) -> impl Iterator<Item = u16> + 'a {
        let d = self.0;
        (SE_RANKS..d.len())
            .step_by(2)
            .map(move |i| u16::from_le_bytes([d[i], d[i + 1]]))
    }
}

/// The compressed BLS key in vote account data: `None` if the data is not a
/// vote state that can hold one, `Some(None)` if it holds none.
///
/// Offsets from solana-vote-interface 10.0.0: `VoteStateV4` (discriminant 3)
/// has an `Option<[u8; 48]>` with its tag at 144; `VoteStateV5` (SIMD-0701,
/// discriminant 4) has the key itself at 152, all zero when unset.
pub fn vote_bls_key(data: &[u8]) -> Option<Option<[u8; 48]>> {
    let key = |at: usize| -> Option<[u8; 48]> { data.get(at..at + 48)?.try_into().ok() };
    match u32::from_le_bytes(data.get(..4)?.try_into().ok()?) {
        3 => key(145).map(|k| (data[144] == 1).then_some(k)),
        4 => key(152).map(|k| (k != [0; 48]).then_some(k)),
        _ => None,
    }
}

pub mod stakes;

#[cfg(test)]
mod tests;
