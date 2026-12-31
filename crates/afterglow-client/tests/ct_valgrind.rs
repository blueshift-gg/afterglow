//! Checks under Valgrind that `public_from_secret` runs in constant time.
//!
//! The secret key's bytes are marked undefined, so memcheck reports any branch
//! or memory index that depends on them ("Conditional jump or move depends on
//! uninitialised value(s)", "Use of uninitialised value"). The function marks
//! its validity mask defined before its one intended branch (the `ctgrind`
//! feature). CI runs it as:
//!
//! ```text
//! cargo test -p afterglow-client --release --features ctgrind --test ct_valgrind --no-run
//! AFTERGLOW_CTGRIND=1 valgrind --error-exitcode=1 <test binary> --test-threads=1
//! ```
//!
//! Without the feature, or outside Valgrind, it is a plain round-trip test.

use afterglow_client::falcon_key::public_from_secret;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _};

#[cfg(feature = "ctgrind")]
use afterglow_client::falcon_key::ctgrind::{
    make_mem_defined, make_mem_undefined, running_on_valgrind,
};

#[cfg(not(feature = "ctgrind"))]
fn make_mem_undefined<T: ?Sized>(_: &mut T) {}
#[cfg(not(feature = "ctgrind"))]
fn make_mem_defined<T: ?Sized>(_: &mut T) {}
#[cfg(not(feature = "ctgrind"))]
fn running_on_valgrind() -> u64 {
    0
}

#[test]
fn public_from_secret_is_constant_time() {
    // CI sets AFTERGLOW_CTGRIND=1 under Valgrind: if the client requests were
    // not recognised the checks below would pass vacuously.
    if std::env::var_os("AFTERGLOW_CTGRIND").is_some_and(|v| v == "1") {
        assert_ne!(running_on_valgrind(), 0, "not running under Valgrind");
    }
    for _ in 0..4 {
        let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
        let mut sk = sk.as_bytes().to_vec();
        make_mem_undefined(sk.as_mut_slice());
        let mut public = public_from_secret(&sk);
        make_mem_defined(&mut public);
        make_mem_defined(sk.as_mut_slice());
        assert_eq!(public.unwrap().as_slice(), pk.as_bytes());
    }
}
