//! Parsing never panics, and the encoding is canonical: anything that parses
//! re-encodes to exactly the same bytes (no malleability at the framing layer).
#![no_main]

use agentlock::Envelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = Envelope::from_bytes(data) {
        assert_eq!(envelope.to_bytes(), data, "non-canonical encoding accepted");
    }
});
