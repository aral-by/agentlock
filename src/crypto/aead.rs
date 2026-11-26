//! Authenticated encryption: XChaCha20-Poly1305.
//!
//! Every key used here is single-use (fresh per message or per stanza) and
//! the nonce is derived alongside the key, so nonce reuse under one key is
//! impossible by construction. `XChaCha`'s 192-bit nonce is therefore not
//! load-bearing; it is chosen so that future callers that *do* want random
//! nonces stay safe.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

/// Poly1305 tag length in bytes.
pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption only fails for > 256 GiB inputs")
}

/// Decrypt and authenticate. The error carries no detail on purpose: callers
/// must not be able to distinguish *why* authentication failed.
pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const NONCE: [u8; 24] = [9; 24];

    #[test]
    fn roundtrip() {
        let ct = seal(&KEY, &NONCE, b"aad", b"hello");
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(&**open(&KEY, &NONCE, b"aad", &ct).unwrap(), b"hello");
    }

    #[test]
    fn aad_is_authenticated() {
        let ct = seal(&KEY, &NONCE, b"aad", b"hello");
        assert!(open(&KEY, &NONCE, b"AAD", &ct).is_err());
    }

    #[test]
    fn ciphertext_is_authenticated() {
        let mut ct = seal(&KEY, &NONCE, b"", b"hello");
        ct[0] ^= 1;
        assert!(open(&KEY, &NONCE, b"", &ct).is_err());
    }
}
