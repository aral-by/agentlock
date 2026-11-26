//! Domain-separated key derivation (HKDF-SHA-256).
//!
//! Every derived value in the protocol goes through [`derive`] with a distinct
//! [`Label`]. The HKDF `info` string is built as
//!
//! ```text
//! info = "agentlock/v1" || 0x00 || label || 0x00 || ( u16be(len(c)) || c )*
//! ```
//!
//! Context items are length-prefixed, so the encoding is injective: two
//! different context lists can never produce the same `info`. This is the same
//! idea as HPKE's `LabeledExpand` (RFC 9180 §4).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Protocol identifier mixed into every derivation. Bumping the wire version
/// bumps this string, so keys can never be shared across versions.
const PROTOCOL_ID: &[u8] = b"agentlock/v1";

/// Purpose of a derived value. Each label is used for exactly one thing.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Label {
    /// Deterministic ephemeral X25519 secret for one stanza (from the message key).
    StanzaEphemeral,
    /// Key + nonce that wrap the message key for one stanza (from the DH output).
    StanzaWrap,
    /// Key + nonce that encrypt the payload (from the message key).
    Payload,
}

impl Label {
    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Label::StanzaEphemeral => b"stanza-ephemeral",
            Label::StanzaWrap => b"stanza-wrap",
            Label::Payload => b"payload",
        }
    }
}

/// Derive `N` bytes of key material.
///
/// * `ikm` - secret input keying material
/// * `salt` - public, per-message randomness or transcript data
/// * `context` - public values this output must be bound to
pub(crate) fn derive<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    label: Label,
    context: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(PROTOCOL_ID);
    info.push(0);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    for item in context {
        let len = u16::try_from(item.len()).expect("kdf context item exceeds 64 KiB");
        info.extend_from_slice(&len.to_be_bytes());
        info.extend_from_slice(item);
    }

    let mut okm = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(&info, okm.as_mut())
        .expect("HKDF output length is a small compile-time constant");
    okm
}

/// Split derived material into a 32-byte key and a 24-byte `XChaCha20` nonce.
pub(crate) fn derive_key_nonce(
    ikm: &[u8],
    salt: &[u8],
    label: Label,
    context: &[&[u8]],
) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
    let okm = derive::<56>(ikm, salt, label, context);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_separate_domains() {
        let a = derive::<32>(b"ikm", b"salt", Label::Payload, &[]);
        let b = derive::<32>(b"ikm", b"salt", Label::StanzaWrap, &[]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn context_encoding_is_injective() {
        // Without length prefixes these two would collide: "ab"+"c" vs "a"+"bc".
        let a = derive::<32>(b"ikm", b"salt", Label::Payload, &[b"ab", b"c"]);
        let b = derive::<32>(b"ikm", b"salt", Label::Payload, &[b"a", b"bc"]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn deterministic() {
        let a = derive::<32>(b"ikm", b"salt", Label::Payload, &[b"x"]);
        let b = derive::<32>(b"ikm", b"salt", Label::Payload, &[b"x"]);
        assert_eq!(*a, *b);
    }
}
