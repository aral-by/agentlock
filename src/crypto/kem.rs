//! Per-recipient key wrapping (X25519 DHKEM + AEAD), with *verifiable* stanzas.
//!
//! A message is encrypted once under a random 256-bit message key `mk`. For
//! every reader (recipient or auditor) we produce a *stanza* that wraps `mk`
//! to that reader's X25519 public key `R`:
//!
//! ```text
//! esk   = HKDF(ikm = mk, salt = msg_id, "stanza-ephemeral", [role, R, sender])
//! epk   = X25519(esk, G)
//! ss    = X25519(esk, R)                      -- rejected if all-zero
//! k, n  = HKDF(ikm = ss, salt = epk || R, "stanza-wrap", [role, sender, msg_id])
//! wrap  = XChaCha20-Poly1305(k, n, aad = "", mk)        -- 32 + 16 bytes
//! ```
//!
//! ## Why the ephemeral key is derived from `mk` instead of drawn at random
//!
//! With a random ephemeral, a malicious sender can give the recipient the real
//! `mk` but put garbage in the auditor's stanza, and nobody but the auditor
//! would notice (much later). Deriving `esk` from `mk` makes every stanza a
//! deterministic function of `(mk, msg_id, sender, role, R)`. Anyone who learns
//! `mk` (i.e. every legitimate reader) can recompute every other stanza
//! byte-for-byte and check it. The auditor's copy is therefore *verifiable* by
//! the recipient at open time, and a policy of "only accept audited messages"
//! cannot be satisfied with a decoy.
//!
//! This costs nothing in confidentiality against outsiders: `esk` is a PRF
//! output under the secret, uniformly random `mk`. A reader learns other
//! readers' wrapping keys, but those only protect `mk`, which the reader
//! already has.

use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{
    aead,
    kdf::{self, Label},
};
use crate::Error;

/// Length of a wrapped message key: 32-byte key + 16-byte tag.
pub(crate) const WRAPPED_LEN: usize = 32 + aead::TAG_LEN;

/// Public values every stanza is bound to.
#[derive(Clone, Copy)]
pub(crate) struct StanzaContext<'a> {
    pub msg_id: &'a [u8; 16],
    pub sender: &'a [u8; 32],
    pub role: u8,
}

/// The cryptographic part of a stanza.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wrapped {
    pub ephemeral: [u8; 32],
    pub wrapped_key: [u8; WRAPPED_LEN],
}

fn ephemeral_secret(mk: &[u8; 32], recipient: &PublicKey, ctx: StanzaContext<'_>) -> StaticSecret {
    let esk = kdf::derive::<32>(
        mk,
        ctx.msg_id,
        Label::StanzaEphemeral,
        &[&[ctx.role], recipient.as_bytes(), ctx.sender],
    );
    StaticSecret::from(*esk)
}

fn wrap_key_nonce(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
    ctx: StanzaContext<'_>,
) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(recipient);
    kdf::derive_key_nonce(
        shared,
        &salt,
        Label::StanzaWrap,
        &[&[ctx.role], ctx.sender, ctx.msg_id],
    )
}

/// Wrap `mk` to `recipient`.
pub(crate) fn wrap(
    mk: &[u8; 32],
    recipient: &PublicKey,
    ctx: StanzaContext<'_>,
) -> Result<Wrapped, Error> {
    let esk = ephemeral_secret(mk, recipient, ctx);
    let epk = PublicKey::from(&esk);
    let shared = esk.diffie_hellman(recipient);
    if !shared.was_contributory() {
        // Low-order public key: the "shared secret" would be public.
        return Err(Error::WeakKey);
    }
    let (key, nonce) = wrap_key_nonce(shared.as_bytes(), epk.as_bytes(), recipient.as_bytes(), ctx);
    let wrapped_key = aead::seal(&key, &nonce, &[], mk)
        .try_into()
        .expect("32-byte key + 16-byte tag");
    Ok(Wrapped {
        ephemeral: epk.to_bytes(),
        wrapped_key,
    })
}

/// Recover `mk` from a stanza addressed to us.
pub(crate) fn unwrap(
    stanza: &Wrapped,
    our_secret: &StaticSecret,
    ctx: StanzaContext<'_>,
) -> Option<Zeroizing<[u8; 32]>> {
    let our_public = PublicKey::from(our_secret);
    let shared = our_secret.diffie_hellman(&PublicKey::from(stanza.ephemeral));
    if !shared.was_contributory() {
        return None;
    }
    let (key, nonce) = wrap_key_nonce(
        shared.as_bytes(),
        &stanza.ephemeral,
        our_public.as_bytes(),
        ctx,
    );
    let mk = aead::open(&key, &nonce, &[], &stanza.wrapped_key).ok()?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(mk.get(..32)?);
    Some(out)
}

/// Check, given `mk`, that `stanza` is exactly what an honest sender would
/// have produced for `recipient`. Constant time in the stanza contents.
pub(crate) fn verify(
    mk: &[u8; 32],
    recipient: &PublicKey,
    stanza: &Wrapped,
    ctx: StanzaContext<'_>,
) -> bool {
    match wrap(mk, recipient, ctx) {
        Ok(expected) => {
            let eph = expected.ephemeral.ct_eq(&stanza.ephemeral);
            let key = expected.wrapped_key.ct_eq(&stanza.wrapped_key);
            (eph & key).into()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(seed: u8) -> (StaticSecret, PublicKey) {
        let sk = StaticSecret::from([seed; 32]);
        let pk = PublicKey::from(&sk);
        (sk, pk)
    }

    const MSG_ID: [u8; 16] = [1; 16];
    const SENDER: [u8; 32] = [2; 32];

    fn ctx(role: u8) -> StanzaContext<'static> {
        StanzaContext {
            msg_id: &MSG_ID,
            sender: &SENDER,
            role,
        }
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let (sk, pk) = keypair(3);
        let mk = [42u8; 32];
        let stanza = wrap(&mk, &pk, ctx(1)).unwrap();
        assert_eq!(*unwrap(&stanza, &sk, ctx(1)).unwrap(), mk);
    }

    #[test]
    fn wrong_key_or_context_fails() {
        let (_, pk) = keypair(3);
        let (other_sk, _) = keypair(4);
        let mk = [42u8; 32];
        let stanza = wrap(&mk, &pk, ctx(1)).unwrap();
        assert!(unwrap(&stanza, &other_sk, ctx(1)).is_none());

        let (sk, _) = keypair(3);
        assert!(unwrap(&stanza, &sk, ctx(2)).is_none(), "role is bound");
    }

    #[test]
    fn verify_detects_decoy_stanza() {
        let (_, auditor) = keypair(5);
        let mk = [42u8; 32];
        let honest = wrap(&mk, &auditor, ctx(2)).unwrap();
        assert!(verify(&mk, &auditor, &honest, ctx(2)));

        // A sender that wraps a *different* key for the auditor is caught.
        let decoy = wrap(&[0u8; 32], &auditor, ctx(2)).unwrap();
        assert!(!verify(&mk, &auditor, &decoy, ctx(2)));
    }

    #[test]
    fn rejects_low_order_recipient() {
        let identity_point = PublicKey::from([0u8; 32]);
        assert!(matches!(
            wrap(&[1; 32], &identity_point, ctx(1)),
            Err(Error::WeakKey)
        ));
    }
}
