//! Public identity parsing never panics and is canonical.
#![no_main]

use agentlock::PublicIdentity;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(identity) = PublicIdentity::from_bytes(data) {
        assert_eq!(identity.to_bytes(), data);
    }
});
