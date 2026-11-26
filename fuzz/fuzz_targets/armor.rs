//! Armor decoding never panics on arbitrary text, and encode/decode round-trips.
#![no_main]

use agentlock::armor::{self, Kind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = armor::decode_all(Kind::Message, text);
        let _ = armor::decode(Kind::Message, text);
    }
    let encoded = armor::encode(Kind::Message, data);
    assert_eq!(armor::decode(Kind::Message, &encoded).unwrap(), data);
});
