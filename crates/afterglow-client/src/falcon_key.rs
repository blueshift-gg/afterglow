//! Falcon-512 key helpers: derive the public key from a PQClean secret key,
//! and name a key after its public key.
//!
//! [`public_from_secret`] is a port of PQClean's `compute_public`
//! (`crypto_sign/falcon-512/clean/vrfy.c`) and runs in constant time with
//! respect to the secret key: no branch, table index, loop bound or division
//! depends on f or g. Validity is accumulated into a mask and checked once,
//! after all work is done.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// PQClean Falcon-512 secret key length: header, f, g (6 bits each), F (8 bits).
pub const SECRET_LEN: usize = 1281;
/// PQClean Falcon-512 public key length: header, h (14 bits each).
pub const PUBLIC_LEN: usize = 897;

const N: usize = 512;
const LOGN: u8 = 9;
const SK_HEADER: u8 = 0x50 + LOGN;
const PK_HEADER: u8 = LOGN;
/// Bytes of one 6-bit packed polynomial (512 * 6 / 8).
const SMALL_POLY_LEN: usize = N * 6 / 8;

const Q: u32 = 12289;
/// -1/q mod 2^16.
const Q0I: u32 = 12287;
/// 2^16 mod q.
const R: u32 = 4091;
/// 2^32 mod q.
const R2: u32 = 10952;

/// The secret key is not a valid PQClean Falcon-512 secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSecretKey;

impl std::fmt::Display for InvalidSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a valid Falcon-512 secret key")
    }
}

impl std::error::Error for InvalidSecretKey {}

/// Derives the PQClean-encoded public key from a PQClean-encoded secret key.
///
/// Constant time with respect to the secret key bytes; only the length is
/// checked up front (it is public).
pub fn public_from_secret(sk: &[u8]) -> Result<[u8; PUBLIC_LEN], InvalidSecretKey> {
    if sk.len() != SECRET_LEN {
        return Err(InvalidSecretKey);
    }
    let mut bad = ct_nonzero(u32::from(sk[0] ^ SK_HEADER));

    // f goes into `tt`, g into `h`, both reduced mod q. F is not needed.
    let mut tt = Zeroizing::new([0u16; N]);
    let mut h = Zeroizing::new([0u16; N]);
    bad |= decode_small(&sk[1..1 + SMALL_POLY_LEN], &mut tt);
    bad |= decode_small(&sk[1 + SMALL_POLY_LEN..1 + 2 * SMALL_POLY_LEN], &mut h);

    // h = g / f mod (X^n + 1, q); f must be invertible (no zero NTT slot).
    mq_ntt(&mut h);
    mq_ntt(&mut tt);
    for (hu, &tu) in h.iter_mut().zip(tt.iter()) {
        bad |= ct_is_zero(u32::from(tu));
        *hu = mq_div_12289(u32::from(*hu), u32::from(tu)) as u16;
    }
    mq_intt(&mut h);

    // Whether the key is valid is the one secret-derived bit this function
    // reveals; tell Valgrind so (tests/ct_valgrind.rs).
    #[cfg(feature = "ctgrind")]
    ctgrind::make_mem_defined(&mut bad);
    if core::hint::black_box(bad) != 0 {
        return Err(InvalidSecretKey);
    }
    Ok(modq_encode(&h))
}

/// Valgrind memcheck client requests (`VALGRIND_MAKE_MEM_*` from
/// `valgrind/memcheck.h`), for checking constant-time code: secret bytes
/// marked undefined make memcheck report any branch or memory index that
/// depends on them. Outside Valgrind each request is a no-op.
#[cfg(feature = "ctgrind")]
#[doc(hidden)]
pub mod ctgrind {
    // VG_USERREQ_TOOL_BASE('M', 'C') + 1 and + 2.
    const MAKE_MEM_UNDEFINED: u64 = 0x4d43_0001;
    const MAKE_MEM_DEFINED: u64 = 0x4d43_0002;
    // VG_USERREQ__RUNNING_ON_VALGRIND.
    const RUNNING_ON_VALGRIND: u64 = 0x1001;

    /// Marks `v`'s bytes undefined (secret).
    pub fn make_mem_undefined<T: ?Sized>(v: &mut T) {
        request(MAKE_MEM_UNDEFINED, v, 0);
    }

    /// Marks `v`'s bytes defined (public). Takes `&mut` so the compiler
    /// cannot assume `v` is unchanged across the request.
    pub fn make_mem_defined<T: ?Sized>(v: &mut T) {
        request(MAKE_MEM_DEFINED, v, 0);
    }

    /// `RUNNING_ON_VALGRIND`: nonzero under Valgrind, 0 natively.
    pub fn running_on_valgrind() -> u64 {
        request::<u8>(RUNNING_ON_VALGRIND, core::ptr::null_mut(), 0)
    }

    fn request<T: ?Sized>(code: u64, v: *mut T, default: u64) -> u64 {
        let (addr, len) = if v.is_null() {
            (0, 0)
        } else {
            // SAFETY: callers pass a live `&mut` or null.
            (
                v.cast::<u8>() as u64,
                core::mem::size_of_val(unsafe { &*v }) as u64,
            )
        };
        let args: [u64; 6] = [code, addr, len, 0, 0, 0];
        // SAFETY: the magic sequence from valgrind.h. The rotations total 128
        // bits, so they leave the register as it was; natively the sequence
        // does nothing and the result register keeps `default`. Under
        // Valgrind it reads `args` and changes only memcheck's shadow state
        // (and returns the request's result).
        unsafe { client_request(&args, default) }
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn client_request(args: &[u64; 6], default: u64) -> u64 {
        // SAFETY: see `request`.
        unsafe {
            let mut res = default;
            core::arch::asm!(
                "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") res,
                options(nostack),
            );
            res
        }
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn client_request(args: &[u64; 6], default: u64) -> u64 {
        // SAFETY: see `request`.
        unsafe {
            let mut res = default;
            core::arch::asm!(
                "ror x12, x12, #3", "ror x12, x12, #13",
                "ror x12, x12, #51", "ror x12, x12, #61",
                "orr x10, x10, x10",
                in("x4") args.as_ptr(),
                inout("x3") res,
                options(nostack),
            );
            res
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("the ctgrind feature supports x86_64 and aarch64 only");
}

/// The default name for a key: base58 of SHA-256 of its encoded public key.
pub fn key_name(public: &[u8]) -> String {
    bs58::encode(Sha256::digest(public)).into_string()
}

/// 1 if `x != 0`, else 0, without branching.
#[inline(always)]
fn ct_nonzero(x: u32) -> u32 {
    (x | x.wrapping_neg()) >> 31
}

/// 1 if `x == 0`, else 0, without branching.
#[inline(always)]
fn ct_is_zero(x: u32) -> u32 {
    ct_nonzero(x) ^ 1
}

/// Decodes 512 signed 6-bit coefficients (PQClean `trim_i8_decode`, big-endian
/// bit order) and reduces each mod q into `out`. Returns 1 if any coefficient
/// is the forbidden value -32, else 0; never exits early.
fn decode_small(src: &[u8], out: &mut [u16; N]) -> u32 {
    debug_assert_eq!(src.len(), SMALL_POLY_LEN);
    let mut bad = 0u32;
    // Every 3 bytes hold exactly 4 coefficients.
    for (chunk, coeffs) in src
        .as_chunks::<3>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<4>().0)
    {
        let acc = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for (k, c) in coeffs.iter_mut().enumerate() {
            let mut w = (acc >> (18 - 6 * k)) & 0x3F;
            w |= (w & 0x20).wrapping_neg(); // sign-extend
            bad |= ct_is_zero(w ^ 0xFFFF_FFE0);
            *c = mq_conv_small(w) as u16;
        }
    }
    bad
}

/// Reduces a small signed value (two's complement in a `u32`) mod q.
#[inline(always)]
fn mq_conv_small(y: u32) -> u32 {
    y.wrapping_add(Q & (y >> 31).wrapping_neg())
}

#[inline(always)]
fn mq_add(x: u32, y: u32) -> u32 {
    let d = x.wrapping_add(y).wrapping_sub(Q);
    d.wrapping_add(Q & (d >> 31).wrapping_neg())
}

#[inline(always)]
fn mq_sub(x: u32, y: u32) -> u32 {
    let d = x.wrapping_sub(y);
    d.wrapping_add(Q & (d >> 31).wrapping_neg())
}

#[inline(always)]
fn mq_rshift1(x: u32) -> u32 {
    x.wrapping_add(Q & (x & 1).wrapping_neg()) >> 1
}

/// x * y / 2^16 mod q (Montgomery multiplication); operands in 0..q.
#[inline(always)]
fn mq_montymul(x: u32, y: u32) -> u32 {
    let z = x.wrapping_mul(y);
    let w = (z.wrapping_mul(Q0I) & 0xFFFF).wrapping_mul(Q);
    let z = (z.wrapping_add(w) >> 16).wrapping_sub(Q);
    z.wrapping_add(Q & (z >> 31).wrapping_neg())
}

#[inline(always)]
fn mq_montysqr(x: u32) -> u32 {
    mq_montymul(x, x)
}

/// x / y mod q, via y^(q-2) with PQClean's fixed addition chain. Returns 0
/// when y == 0 (the caller accumulates that case separately).
fn mq_div_12289(x: u32, y: u32) -> u32 {
    let y0 = mq_montymul(y, R2);
    let y1 = mq_montysqr(y0);
    let y2 = mq_montymul(y1, y0);
    let y3 = mq_montymul(y2, y1);
    let y4 = mq_montysqr(y3);
    let y5 = mq_montysqr(y4);
    let y6 = mq_montysqr(y5);
    let y7 = mq_montysqr(y6);
    let y8 = mq_montysqr(y7);
    let y9 = mq_montymul(y8, y2);
    let y10 = mq_montymul(y9, y8);
    let y11 = mq_montysqr(y10);
    let y12 = mq_montysqr(y11);
    let y13 = mq_montymul(y12, y9);
    let y14 = mq_montysqr(y13);
    let y15 = mq_montysqr(y14);
    let y16 = mq_montymul(y15, y10);
    let y17 = mq_montysqr(y16);
    let y18 = mq_montymul(y17, y0);
    mq_montymul(y18, x)
}

fn mq_ntt(a: &mut [u16; N]) {
    let mut t = N;
    let mut m = 1;
    while m < N {
        let ht = t >> 1;
        for i in 0..m {
            let j1 = i * t;
            let s = u32::from(GM[m + i]);
            for j in j1..j1 + ht {
                let u = u32::from(a[j]);
                let v = mq_montymul(u32::from(a[j + ht]), s);
                a[j] = mq_add(u, v) as u16;
                a[j + ht] = mq_sub(u, v) as u16;
            }
        }
        t = ht;
        m <<= 1;
    }
}

fn mq_intt(a: &mut [u16; N]) {
    let mut t = 1;
    let mut m = N;
    while m > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        for i in 0..hm {
            let j1 = i * dt;
            let s = u32::from(IGM[hm + i]);
            for j in j1..j1 + t {
                let u = u32::from(a[j]);
                let v = u32::from(a[j + t]);
                a[j] = mq_add(u, v) as u16;
                a[j + t] = mq_montymul(mq_sub(u, v), s) as u16;
            }
        }
        t = dt;
        m = hm;
    }
    // Divide by n, in Montgomery form: ni = R / n mod q.
    let mut ni = R;
    for _ in 0..LOGN {
        ni = mq_rshift1(ni);
    }
    for x in a.iter_mut() {
        *x = mq_montymul(u32::from(*x), ni) as u16;
    }
}

/// PQClean `modq_encode` with the public-key header: 14 bits per
/// coefficient, big-endian bit order. Coefficients are already in 0..q.
fn modq_encode(h: &[u16; N]) -> [u8; PUBLIC_LEN] {
    let mut out = [0u8; PUBLIC_LEN];
    out[0] = PK_HEADER;
    // Every 4 coefficients (56 bits) fill exactly 7 bytes.
    for (coeffs, bytes) in h
        .as_chunks::<4>()
        .0
        .iter()
        .zip(out[1..].as_chunks_mut::<7>().0)
    {
        let acc = coeffs
            .iter()
            .fold(0u64, |acc, &c| (acc << 14) | u64::from(c));
        bytes.copy_from_slice(&acc.to_be_bytes()[1..]);
    }
    out
}

/// Recovers the 897-byte public key from the 1024-byte prepared form the
/// program stores (512 little-endian u16, each `NTT(h)[k] * N_INV mod q` in
/// `solana-falcon512`'s order: slot j holds `h(psi^(2*bitrev9(j)+1))` with
/// psi the smallest 1024th root of unity whose 512th power is -1). Inverts
/// that transform by direct O(n^2) evaluation. Prepared data is public, so
/// this is neither constant-time nor fast. `None` if any value is >= q.
pub fn public_from_prepared(prepared: &[u8; 1024]) -> Option<[u8; PUBLIC_LEN]> {
    const QQ: u64 = Q as u64;
    fn pow(mut b: u64, mut e: u64) -> u64 {
        let mut r = 1;
        while e > 0 {
            if e & 1 == 1 {
                r = r * b % QQ;
            }
            b = b * b % QQ;
            e >>= 1;
        }
        r
    }
    let mut p = [0u64; N];
    for (v, c) in p.iter_mut().zip(prepared.as_chunks::<2>().0) {
        *v = u64::from(u16::from_le_bytes(*c));
        if *v >= QQ {
            return None;
        }
    }
    let psi = (2..QQ).find(|&x| pow(x, N as u64) == QQ - 1)?;
    let psi_inv = pow(psi, QQ - 2);
    // h_i = sum_j p_j * w_j^-i, w_j = psi^(2*bitrev9(j)+1); the 1/N is
    // already folded into `prepared`.
    let mut h = [0u16; N];
    let mut inv_pow = [0u64; N]; // w_j^-i, advanced per i
    let mut step = [0u64; N]; // w_j^-1
    for j in 0..N {
        let br = (j as u32).reverse_bits() >> (32 - u32::from(LOGN));
        step[j] = pow(psi_inv, 2 * u64::from(br) + 1);
        inv_pow[j] = 1;
    }
    for hi in h.iter_mut() {
        let mut acc = 0u64;
        for j in 0..N {
            acc = (acc + p[j] * inv_pow[j]) % QQ;
            inv_pow[j] = inv_pow[j] * step[j] % QQ;
        }
        *hi = acc as u16;
    }
    Some(modq_encode(&h))
}

/// GMb from PQClean `vrfy.c`: GM[x] = R * 7^rev10(x) mod q.
static GM: [u16; 1024] = [
    4091, 7888, 11060, 11208, 6960, 4342, 6275, 9759, 1591, 6399, 9477, 5266, 586, 5825, 7538,
    9710, 1134, 6407, 1711, 965, 7099, 7674, 3743, 6442, 10414, 8100, 1885, 1688, 1364, 10329,
    10164, 9180, 12210, 6240, 997, 117, 4783, 4407, 1549, 7072, 2829, 6458, 4431, 8877, 7144, 2564,
    5664, 4042, 12189, 432, 10751, 1237, 7610, 1534, 3983, 7863, 2181, 6308, 8720, 6570, 4843,
    1690, 14, 3872, 5569, 9368, 12163, 2019, 7543, 2315, 4673, 7340, 1553, 1156, 8401, 11389, 1020,
    2967, 10772, 7045, 3316, 11236, 5285, 11578, 10637, 10086, 9493, 6180, 9277, 6130, 3323, 883,
    10469, 489, 1502, 2851, 11061, 9729, 2742, 12241, 4970, 10481, 10078, 1195, 730, 1762, 3854,
    2030, 5892, 10922, 9020, 5274, 9179, 3604, 3782, 10206, 3180, 3467, 4668, 2446, 7613, 9386,
    834, 7703, 6836, 3403, 5351, 12276, 3580, 1739, 10820, 9787, 10209, 4070, 12250, 8525, 10401,
    2749, 7338, 10574, 6040, 943, 9330, 1477, 6865, 9668, 3585, 6633, 12145, 4063, 3684, 7680,
    8188, 6902, 3533, 9807, 6090, 727, 10099, 7003, 6945, 1949, 9731, 10559, 6057, 378, 7871, 8763,
    8901, 9229, 8846, 4551, 9589, 11664, 7630, 8821, 5680, 4956, 6251, 8388, 10156, 8723, 2341,
    3159, 1467, 5460, 8553, 7783, 2649, 2320, 9036, 6188, 737, 3698, 4699, 5753, 9046, 3687, 16,
    914, 5186, 10531, 4552, 1964, 3509, 8436, 7516, 5381, 10733, 3281, 7037, 1060, 2895, 7156,
    8887, 5357, 6409, 8197, 2962, 6375, 5064, 6634, 5625, 278, 932, 10229, 8927, 7642, 351, 9298,
    237, 5858, 7692, 3146, 12126, 7586, 2053, 11285, 3802, 5204, 4602, 1748, 11300, 340, 3711,
    4614, 300, 10993, 5070, 10049, 11616, 12247, 7421, 10707, 5746, 5654, 3835, 5553, 1224, 8476,
    9237, 3845, 250, 11209, 4225, 6326, 9680, 12254, 4136, 2778, 692, 8808, 6410, 6718, 10105,
    10418, 3759, 7356, 11361, 8433, 6437, 3652, 6342, 8978, 5391, 2272, 6476, 7416, 8418, 10824,
    11986, 5733, 876, 7030, 2167, 2436, 3442, 9217, 8206, 4858, 5964, 2746, 7178, 1434, 7389, 8879,
    10661, 11457, 4220, 1432, 10832, 4328, 8557, 1867, 9454, 2416, 3816, 9076, 686, 5393, 2523,
    4339, 6115, 619, 937, 2834, 7775, 3279, 2363, 7488, 6112, 5056, 824, 10204, 11690, 1113, 2727,
    9848, 896, 2028, 5075, 2654, 10464, 7884, 12169, 5434, 3070, 6400, 9132, 11672, 12153, 4520,
    1273, 9739, 11468, 9937, 10039, 9720, 2262, 9399, 11192, 315, 4511, 1158, 6061, 6751, 11865,
    357, 7367, 4550, 983, 8534, 8352, 10126, 7530, 9253, 4367, 5221, 3999, 8777, 3161, 6990, 4130,
    11652, 3374, 11477, 1753, 292, 8681, 2806, 10378, 12188, 5800, 11811, 3181, 1988, 1024, 9340,
    2477, 10928, 4582, 6750, 3619, 5503, 5233, 2463, 8470, 7650, 7964, 6395, 1071, 1272, 3474,
    11045, 3291, 11344, 8502, 9478, 9837, 1253, 1857, 6233, 4720, 11561, 6034, 9817, 3339, 1797,
    2879, 6242, 5200, 2114, 7962, 9353, 11363, 5475, 6084, 9601, 4108, 7323, 10438, 9471, 1271,
    408, 6911, 3079, 360, 8276, 11535, 9156, 9049, 11539, 850, 8617, 784, 7919, 8334, 12170, 1846,
    10213, 12184, 7827, 11903, 5600, 9779, 1012, 721, 2784, 6676, 6552, 5348, 4424, 6816, 8405,
    9959, 5150, 2356, 5552, 5267, 1333, 8801, 9661, 7308, 5788, 4910, 909, 11613, 4395, 8238, 6686,
    4302, 3044, 2285, 12249, 1963, 9216, 4296, 11918, 695, 4371, 9793, 4884, 2411, 10230, 2650,
    841, 3890, 10231, 7248, 8505, 11196, 6688, 4059, 6060, 3686, 4722, 11853, 5816, 7058, 6868,
    11137, 7926, 4894, 12284, 4102, 3908, 3610, 6525, 7938, 7982, 11977, 6755, 537, 4562, 1623,
    8227, 11453, 7544, 906, 11816, 9548, 10858, 9703, 2815, 11736, 6813, 6979, 819, 8903, 6271,
    10843, 348, 7514, 8339, 6439, 694, 852, 5659, 2781, 3716, 11589, 3024, 1523, 8659, 4114, 10738,
    3303, 5885, 2978, 7289, 11884, 9123, 9323, 11830, 98, 2526, 2116, 4131, 11407, 1844, 3645,
    3916, 8133, 2224, 10871, 8092, 9651, 5989, 7140, 8480, 1670, 159, 10923, 4918, 128, 7312, 725,
    9157, 5006, 6393, 3494, 6043, 10972, 6181, 11838, 3423, 10514, 7668, 3693, 6658, 6905, 11953,
    10212, 11922, 9101, 8365, 5110, 45, 2400, 1921, 4377, 2720, 1695, 51, 2808, 650, 1896, 9997,
    9971, 11980, 8098, 4833, 4135, 4257, 5838, 4765, 10985, 11532, 590, 12198, 482, 12173, 2006,
    7064, 10018, 3912, 12016, 10519, 11362, 6954, 2210, 284, 5413, 6601, 3865, 10339, 11188, 6231,
    517, 9564, 11281, 3863, 1210, 4604, 8160, 11447, 153, 7204, 5763, 5089, 9248, 12154, 11748,
    1354, 6672, 179, 5532, 2646, 5941, 12185, 862, 3158, 477, 7279, 5678, 7914, 4254, 302, 2893,
    10114, 6890, 9560, 9647, 11905, 4098, 9824, 10269, 1353, 10715, 5325, 6254, 3951, 1807, 6449,
    5159, 1308, 8315, 3404, 1877, 1231, 112, 6398, 11724, 12272, 7286, 1459, 12274, 9896, 3456,
    800, 1397, 10678, 103, 7420, 7976, 936, 764, 632, 7996, 8223, 8445, 7758, 10870, 9571, 2508,
    1946, 6524, 10158, 1044, 4338, 2457, 3641, 1659, 4139, 4688, 9733, 11148, 3946, 2082, 5261,
    2036, 11850, 7636, 12236, 5366, 2380, 1399, 7720, 2100, 3217, 10912, 8898, 7578, 11995, 2791,
    1215, 3355, 2711, 2267, 2004, 8568, 10176, 3214, 2337, 1750, 4729, 4997, 7415, 6315, 12044,
    4374, 7157, 4844, 211, 8003, 10159, 9290, 11481, 1735, 2336, 5793, 9875, 8192, 986, 7527, 1401,
    870, 3615, 8465, 2756, 9770, 2034, 10168, 3264, 6132, 54, 2880, 4763, 11805, 3074, 8286, 9428,
    4881, 6933, 1090, 10038, 2567, 708, 893, 6465, 4962, 10024, 2090, 5718, 10743, 780, 4733, 4623,
    2134, 2087, 4802, 884, 5372, 5795, 5938, 4333, 6559, 7549, 5269, 10664, 4252, 3260, 5917,
    10814, 5768, 9983, 8096, 7791, 6800, 7491, 6272, 1907, 10947, 6289, 11803, 6032, 11449, 1171,
    9201, 7933, 2479, 7970, 11337, 7062, 8911, 6728, 6542, 8114, 8828, 6595, 3545, 4348, 4610,
    2205, 6999, 8106, 5560, 10390, 9321, 2499, 2413, 7272, 6881, 10582, 9308, 9437, 3554, 3326,
    5991, 11969, 3415, 12283, 9838, 12063, 4332, 7830, 11329, 6605, 12271, 2044, 11611, 7353,
    11201, 11582, 3733, 8943, 9978, 1627, 7168, 3935, 5050, 2762, 7496, 10383, 755, 1654, 12053,
    4952, 10134, 4394, 6592, 7898, 7497, 8904, 12029, 3581, 10748, 5674, 10358, 4901, 7414, 8771,
    710, 6764, 8462, 7193, 5371, 7274, 11084, 290, 7864, 6827, 11822, 2509, 6578, 4026, 5807, 1458,
    5721, 5762, 4178, 2105, 11621, 4852, 8897, 2856, 11510, 9264, 2520, 8776, 7011, 2647, 1898,
    7039, 5950, 11163, 5488, 6277, 9182, 11456, 633, 10046, 11554, 5633, 9587, 2333, 7008, 7084,
    5047, 7199, 9865, 8997, 569, 6390, 10845, 9679, 8268, 11472, 4203, 1997, 2, 9331, 162, 6182,
    2000, 3649, 9792, 6363, 7557, 6187, 8510, 9935, 5536, 9019, 3706, 12009, 1452, 3067, 5494,
    9692, 4865, 6019, 7106, 9610, 4588, 10165, 6261, 5887, 2652, 10172, 1580, 10379, 4638, 9949,
];

/// iGMb from PQClean `vrfy.c`: IGM[x] = R * (1/7)^rev10(x) mod q (1/7 = 8778).
static IGM: [u16; 1024] = [
    4091, 4401, 1081, 1229, 2530, 6014, 7947, 5329, 2579, 4751, 6464, 11703, 7023, 2812, 5890,
    10698, 3109, 2125, 1960, 10925, 10601, 10404, 4189, 1875, 5847, 8546, 4615, 5190, 11324, 10578,
    5882, 11155, 8417, 12275, 10599, 7446, 5719, 3569, 5981, 10108, 4426, 8306, 10755, 4679, 11052,
    1538, 11857, 100, 8247, 6625, 9725, 5145, 3412, 7858, 5831, 9460, 5217, 10740, 7882, 7506,
    12172, 11292, 6049, 79, 13, 6938, 8886, 5453, 4586, 11455, 2903, 4676, 9843, 7621, 8822, 9109,
    2083, 8507, 8685, 3110, 7015, 3269, 1367, 6397, 10259, 8435, 10527, 11559, 11094, 2211, 1808,
    7319, 48, 9547, 2560, 1228, 9438, 10787, 11800, 1820, 11406, 8966, 6159, 3012, 6109, 2796,
    2203, 1652, 711, 7004, 1053, 8973, 5244, 1517, 9322, 11269, 900, 3888, 11133, 10736, 4949,
    7616, 9974, 4746, 10270, 126, 2921, 6720, 6635, 6543, 1582, 4868, 42, 673, 2240, 7219, 1296,
    11989, 7675, 8578, 11949, 989, 10541, 7687, 7085, 8487, 1004, 10236, 4703, 163, 9143, 4597,
    6431, 12052, 2991, 11938, 4647, 3362, 2060, 11357, 12011, 6664, 5655, 7225, 5914, 9327, 4092,
    5880, 6932, 3402, 5133, 9394, 11229, 5252, 9008, 1556, 6908, 4773, 3853, 8780, 10325, 7737,
    1758, 7103, 11375, 12273, 8602, 3243, 6536, 7590, 8591, 11552, 6101, 3253, 9969, 9640, 4506,
    3736, 6829, 10822, 9130, 9948, 3566, 2133, 3901, 6038, 7333, 6609, 3468, 4659, 625, 2700, 7738,
    3443, 3060, 3388, 3526, 4418, 11911, 6232, 1730, 2558, 10340, 5344, 5286, 2190, 11562, 6199,
    2482, 8756, 5387, 4101, 4609, 8605, 8226, 144, 5656, 8704, 2621, 5424, 10812, 2959, 11346,
    6249, 1715, 4951, 9540, 1888, 3764, 39, 8219, 2080, 2502, 1469, 10550, 8709, 5601, 1093, 3784,
    5041, 2058, 8399, 11448, 9639, 2059, 9878, 7405, 2496, 7918, 11594, 371, 7993, 3073, 10326, 40,
    10004, 9245, 7987, 5603, 4051, 7894, 676, 11380, 7379, 6501, 4981, 2628, 3488, 10956, 7022,
    6737, 9933, 7139, 2330, 3884, 5473, 7865, 6941, 5737, 5613, 9505, 11568, 11277, 2510, 6689,
    386, 4462, 105, 2076, 10443, 119, 3955, 4370, 11505, 3672, 11439, 750, 3240, 3133, 754, 4013,
    11929, 9210, 5378, 11881, 11018, 2818, 1851, 4966, 8181, 2688, 6205, 6814, 926, 2936, 4327,
    10175, 7089, 6047, 9410, 10492, 8950, 2472, 6255, 728, 7569, 6056, 10432, 11036, 2452, 2811,
    3787, 945, 8998, 1244, 8815, 11017, 11218, 5894, 4325, 4639, 3819, 9826, 7056, 6786, 8670,
    5539, 7707, 1361, 9812, 2949, 11265, 10301, 9108, 478, 6489, 101, 1911, 9483, 3608, 11997,
    10536, 812, 8915, 637, 8159, 5299, 9128, 3512, 8290, 7068, 7922, 3036, 4759, 2163, 3937, 3755,
    11306, 7739, 4922, 11932, 424, 5538, 6228, 11131, 7778, 11974, 1097, 2890, 10027, 2569, 2250,
    2352, 821, 2550, 11016, 7769, 136, 617, 3157, 5889, 9219, 6855, 120, 4405, 1825, 9635, 7214,
    10261, 11393, 2441, 9562, 11176, 599, 2085, 11465, 7233, 6177, 4801, 9926, 9010, 4514, 9455,
    11352, 11670, 6174, 7950, 9766, 6896, 11603, 3213, 8473, 9873, 2835, 10422, 3732, 7961, 1457,
    10857, 8069, 832, 1628, 3410, 4900, 10855, 5111, 9543, 6325, 7431, 4083, 3072, 8847, 9853,
    10122, 5259, 11413, 6556, 303, 1465, 3871, 4873, 5813, 10017, 6898, 3311, 5947, 8637, 5852,
    3856, 928, 4933, 8530, 1871, 2184, 5571, 5879, 3481, 11597, 9511, 8153, 35, 2609, 5963, 8064,
    1080, 12039, 8444, 3052, 3813, 11065, 6736, 8454, 2340, 7651, 1910, 10709, 2117, 9637, 6402,
    6028, 2124, 7701, 2679, 5183, 6270, 7424, 2597, 6795, 9222, 10837, 280, 8583, 3270, 6753, 2354,
    3779, 6102, 4732, 5926, 2497, 8640, 10289, 6107, 12127, 2958, 12287, 10292, 8086, 817, 4021,
    2610, 1444, 5899, 11720, 3292, 2424, 5090, 7242, 5205, 5281, 9956, 2702, 6656, 735, 2243,
    11656, 833, 3107, 6012, 6801, 1126, 6339, 5250, 10391, 9642, 5278, 3513, 9769, 3025, 779, 9433,
    3392, 7437, 668, 10184, 8111, 6527, 6568, 10831, 6482, 8263, 5711, 9780, 467, 5462, 4425,
    11999, 1205, 5015, 6918, 5096, 3827, 5525, 11579, 3518, 4875, 7388, 1931, 6615, 1541, 8708,
    260, 3385, 4792, 4391, 5697, 7895, 2155, 7337, 236, 10635, 11534, 1906, 4793, 9527, 7239, 8354,
    5121, 10662, 2311, 3346, 8556, 707, 1088, 4936, 678, 10245, 18, 5684, 960, 4459, 7957, 226,
    2451, 6, 8874, 320, 6298, 8963, 8735, 2852, 2981, 1707, 5408, 5017, 9876, 9790, 2968, 1899,
    6729, 4183, 5290, 10084, 7679, 7941, 8744, 5694, 3461, 4175, 5747, 5561, 3378, 5227, 952, 4319,
    9810, 4356, 3088, 11118, 840, 6257, 486, 6000, 1342, 10382, 6017, 4798, 5489, 4498, 4193, 2306,
    6521, 1475, 6372, 9029, 8037, 1625, 7020, 4740, 5730, 7956, 6351, 6494, 6917, 11405, 7487,
    10202, 10155, 7666, 7556, 11509, 1546, 6571, 10199, 2265, 7327, 5824, 11396, 11581, 9722, 2251,
    11199, 5356, 7408, 2861, 4003, 9215, 484, 7526, 9409, 12235, 6157, 9025, 2121, 10255, 2519,
    9533, 3824, 8674, 11419, 10888, 4762, 11303, 4097, 2414, 6496, 9953, 10554, 808, 2999, 2130,
    4286, 12078, 7445, 5132, 7915, 245, 5974, 4874, 7292, 7560, 10539, 9952, 9075, 2113, 3721,
    10285, 10022, 9578, 8934, 11074, 9498, 294, 4711, 3391, 1377, 9072, 10189, 4569, 10890, 9909,
    6923, 53, 4653, 439, 10253, 7028, 10207, 8343, 1141, 2556, 7601, 8150, 10630, 8648, 9832, 7951,
    11245, 2131, 5765, 10343, 9781, 2718, 1419, 4531, 3844, 4066, 4293, 11657, 11525, 11353, 4313,
    4869, 12186, 1611, 10892, 11489, 8833, 2393, 15, 10830, 5003, 17, 565, 5891, 12177, 11058,
    10412, 8885, 3974, 10981, 7130, 5840, 10482, 8338, 6035, 6964, 1574, 10936, 2020, 2465, 8191,
    384, 2642, 2729, 5399, 2175, 9396, 11987, 8035, 4375, 6611, 5010, 11812, 9131, 11427, 104,
    6348, 9643, 6757, 12110, 5617, 10935, 541, 135, 3041, 7200, 6526, 5085, 12136, 842, 4129, 7685,
    11079, 8426, 1008, 2725, 11772, 6058, 1101, 1950, 8424, 5688, 6876, 12005, 10079, 5335, 927,
    1770, 273, 8377, 2271, 5225, 10283, 116, 11807, 91, 11699, 757, 1304, 7524, 6451, 8032, 8154,
    7456, 4191, 309, 2318, 2292, 10393, 11639, 9481, 12238, 10594, 9569, 7912, 10368, 9889, 12244,
    7179, 3924, 3188, 367, 2077, 336, 5384, 5631, 8596, 4621, 1775, 8866, 451, 6108, 1317, 6246,
    8795, 5896, 7283, 3132, 11564, 4977, 12161, 7371, 1366, 12130, 10619, 3809, 5149, 6300, 2638,
    4197, 1418, 10065, 4156, 8373, 8644, 10445, 882, 8158, 10173, 9763, 12191, 459, 2966, 3166,
    405, 5000, 9311, 6404, 8986, 1551, 8175, 3630, 10766, 9265, 700, 8573, 9508, 6630, 11437,
    11595, 5850, 3950, 4775, 11941, 1446, 6018, 3386, 11470, 5310, 5476, 553, 9474, 2586, 1431,
    2741, 473, 11383, 4745, 836, 4062, 10666, 7727, 11752, 5534, 312, 4307, 4351, 5764, 8679, 8381,
    8187, 5, 7395, 4363, 1152, 5421, 5231, 6473, 436, 7567, 8603, 6229, 8230,
];

#[cfg(test)]
mod tests {
    use super::*;
    use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _};

    /// Rewrites coefficient `idx` of the 6-bit packed f field (bytes 1..385,
    /// big-endian bit order as in PQClean `trim_i8_encode`).
    fn set_f_coeff(sk: &mut [u8], idx: usize, v: u8) {
        for b in 0..6 {
            let p = 8 + idx * 6 + b;
            let mask = 0x80u8 >> (p % 8);
            if (v >> (5 - b)) & 1 == 1 {
                sk[p / 8] |= mask;
            } else {
                sk[p / 8] &= !mask;
            }
        }
    }

    /// Same for g (bytes 385..769), through a view that starts at byte 384.
    fn set_g_coeff(sk: &mut [u8], idx: usize, v: u8) {
        set_f_coeff(&mut sk[384..], idx, v);
    }

    fn zero_f(sk: &mut [u8]) {
        sk[1..385].fill(0);
    }

    fn check_keypairs(n: usize) {
        for _ in 0..n {
            let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
            assert_eq!(
                public_from_secret(sk.as_bytes()).unwrap().as_slice(),
                pk.as_bytes()
            );
        }
    }

    #[test]
    fn derives_the_generated_public_key() {
        check_keypairs(100);
    }

    #[test]
    #[ignore = "10k keypairs; CI runs it in release"]
    fn derives_the_generated_public_key_10k() {
        check_keypairs(10_000);
    }

    #[test]
    fn rejects_malformed_secret_keys() {
        let (_, sk) = pqcrypto_falcon::falcon512::keypair();
        let sk = sk.as_bytes().to_vec();
        assert!(public_from_secret(&sk[..1280]).is_err()); // length
        let mut h = sk.clone();
        h[0] = 0x5A;
        assert!(public_from_secret(&h).is_err()); // header
        let mut m = sk.clone();
        set_f_coeff(&mut m, 0, 0b100000); // -32 in f[0]
        assert!(public_from_secret(&m).is_err());
        let mut g = sk.clone();
        set_g_coeff(&mut g, 0, 0b100000); // -32 in g[0]
        assert!(public_from_secret(&g).is_err());
        let mut z = sk.clone();
        zero_f(&mut z); // f = 0: not invertible
        assert!(public_from_secret(&z).is_err());
    }

    /// Same call as `sidecar::signer::prepared_key`.
    fn test_prepare(public: &[u8]) -> [u8; 1024] {
        let p = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(public)
            .unwrap()
            .try_prepare_pubkey()
            .unwrap();
        let mut out = [0u8; 1024];
        out.copy_from_slice(p.as_bytes());
        out
    }

    fn check_prepared(n: usize) {
        for _ in 0..n {
            let (pk, _) = pqcrypto_falcon::falcon512::keypair();
            let prepared = test_prepare(pk.as_bytes());
            assert_eq!(
                public_from_prepared(&prepared).unwrap().as_slice(),
                pk.as_bytes()
            );
        }
        assert!(public_from_prepared(&[0xFF; 1024]).is_none());
    }

    #[test]
    fn recovers_the_public_key_from_its_prepared_form() {
        check_prepared(100);
    }

    #[test]
    #[ignore = "10k keypairs; CI runs it in release"]
    fn recovers_the_public_key_from_its_prepared_form_10k() {
        check_prepared(10_000);
    }

    #[test]
    fn key_name_is_base58_sha256() {
        let pk = [0x09u8; PUBLIC_LEN];
        let want = bs58::encode(sha2::Sha256::digest(pk)).into_string();
        assert_eq!(key_name(&pk), want);
        assert!((43..=44).contains(&want.len()));
    }
}
