//! Key share parsing never panics and is canonical; combining arbitrary
//! parsed shares never panics and never yields an identity whose fingerprint
//! differs from what the shares claim.
#![no_main]

use agentlock::{KeyShare, combine_identity};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|chunks: Vec<Vec<u8>>| {
    let shares: Vec<KeyShare> = chunks
        .iter()
        .filter_map(|c| {
            let share = KeyShare::from_bytes(c).ok()?;
            assert_eq!(&**share.to_bytes(), c.as_slice(), "non-canonical share accepted");
            Some(share)
        })
        .collect();
    if let Ok(identity) = combine_identity(&shares) {
        assert_eq!(identity.fingerprint(), shares[0].fingerprint());
    }
});
