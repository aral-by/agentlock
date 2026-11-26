//! Opening: untrusted envelope → verified, policy-checked message (or a
//! precise [`Rejection`]).
//!
//! The pipeline order is part of the security design:
//!
//! 1. **addressed**: one recipient stanza names our X25519 key
//! 2. **identify**: the sender must be in the local [`Directory`]
//! 3. **authenticate**: Ed25519 `verify_strict` over every byte
//! 4. **freshness**: `created_at` within policy bounds
//! 5. **authorize**: the sender may send this [`MessageKind`]
//! 6. **escrow present**: every required auditor has a stanza
//! 7. **unwrap**: recover the message key from our stanza
//! 8. **escrow verified**: recompute every stanza from the message key
//! 9. **decrypt**: payload AEAD with the header as AAD, then unpad
//! 10. **replay**: record `(sender, msg_id)`; reject if already seen
//!
//! Steps 1-6 touch only public data, so no secret key is used for an
//! unaddressed, unauthenticated or unauthorized message. Replay state is written last, so
//! a message that fails any check never consumes a replay slot.

use ed25519_dalek::{Signature, VerifyingKey};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

use crate::{
    Error,
    codec::now_unix,
    crypto::{
        aead,
        kdf::{self, Label},
        kem::{self, StanzaContext},
        padding,
    },
    envelope::{Envelope, MessageKind, Role},
    error::Rejection,
    identity::{Directory, Fingerprint, Identity, PublicIdentity},
    policy::Policy,
    replay::{ReplayGuard, Seen},
};

/// A message that passed every check.
#[derive(Debug)]
pub struct Opened {
    /// The authenticated sender.
    pub sender: PublicIdentity,
    /// The kind, already checked against policy. This is the trust label an
    /// agent should act on: only `Instruction` may be treated as a command.
    pub kind: MessageKind,
    /// Sender-asserted creation time (Unix seconds), within policy bounds.
    pub created_at: u64,
    /// Random message id.
    pub msg_id: [u8; 16],
    /// Auditors (known to us) holding a verified escrow copy.
    pub audited_by: Vec<Fingerprint>,
    /// The plaintext. Zeroized on drop.
    pub payload: Zeroizing<Vec<u8>>,
}

/// Opens envelopes addressed to one identity, under one policy.
#[derive(Debug)]
pub struct Opener<'a> {
    me: &'a Identity,
    directory: &'a Directory,
    policy: &'a Policy,
    now: Option<u64>,
}

impl<'a> Opener<'a> {
    /// An opener for `me`, trusting identities in `directory` as authentic,
    /// and enforcing `policy`.
    pub fn new(me: &'a Identity, directory: &'a Directory, policy: &'a Policy) -> Self {
        Self {
            me,
            directory,
            policy,
            now: None,
        }
    }

    /// Override "now" (Unix seconds). Mostly for tests.
    #[must_use]
    pub fn at(mut self, now: u64) -> Self {
        self.now = Some(now);
        self
    }

    /// Run the full verification pipeline.
    pub fn open(&self, envelope: &Envelope, replay: &mut dyn ReplayGuard) -> Result<Opened, Error> {
        let now = self.now.unwrap_or_else(now_unix);

        // 1. addressed
        let my_key = PublicKey::from(self.me.exchange_secret()).to_bytes();
        let mine = envelope
            .stanzas
            .iter()
            .find(|s| s.role == Role::Recipient && s.reader == my_key)
            .ok_or(Rejection::NotForMe)?;

        // 2. identify
        let sender =
            self.directory
                .by_signing_key(&envelope.sender)
                .ok_or(Rejection::UnknownSender {
                    signing_key: envelope.sender,
                })?;

        // 3. authenticate
        verify_signature(sender.signing_key(), envelope)?;

        // 4. freshness
        if envelope.created_at > now.saturating_add(self.policy.max_future_skew()) {
            return Err(Rejection::FromTheFuture {
                ahead_secs: envelope.created_at - now,
            }
            .into());
        }
        let age = now.saturating_sub(envelope.created_at);
        if age > self.policy.max_age() {
            return Err(Rejection::Expired {
                age_secs: age,
                max_age_secs: self.policy.max_age(),
            }
            .into());
        }

        // 5. authorize
        if !self
            .policy
            .allowed(&sender.fingerprint())
            .contains(envelope.kind)
        {
            return Err(Rejection::KindNotAllowed {
                sender: sender.name().to_string(),
                kind: envelope.kind,
            }
            .into());
        }

        // 6. escrow present
        for auditor in self.policy.required_auditors() {
            let escrowed = envelope
                .stanzas
                .iter()
                .any(|s| s.role == Role::Audit && s.reader == auditor.exchange_key().to_bytes());
            if !escrowed {
                return Err(Rejection::AuditMissing {
                    auditor: auditor.name().to_string(),
                }
                .into());
            }
        }

        // 7. unwrap
        let mk = kem::unwrap(
            &mine.wrapped,
            self.me.exchange_secret(),
            ctx(envelope, Role::Recipient),
        )
        .ok_or(Rejection::Undecryptable)?;

        // 8. escrow verified
        verify_all_stanzas(&mk, envelope)?;

        // 9. decrypt
        let payload = decrypt_payload(&mk, envelope)?;

        // 10. replay
        let fresh = replay.check_and_record(Seen {
            sender: sender.fingerprint(),
            msg_id: envelope.msg_id,
            forget_after: envelope
                .created_at
                .saturating_add(self.policy.replay_window()),
            now,
        })?;
        if !fresh {
            return Err(Rejection::Replay.into());
        }

        let audited_by = envelope
            .stanzas
            .iter()
            .filter(|s| s.role == Role::Audit)
            .filter_map(|s| self.directory.by_exchange_key(&s.reader))
            .map(PublicIdentity::fingerprint)
            .collect();

        Ok(Opened {
            sender: sender.clone(),
            kind: envelope.kind,
            created_at: envelope.created_at,
            msg_id: envelope.msg_id,
            audited_by,
            payload,
        })
    }
}

pub(crate) fn ctx(envelope: &Envelope, role: Role) -> StanzaContext<'_> {
    StanzaContext {
        msg_id: &envelope.msg_id,
        sender: &envelope.sender,
        role: role as u8,
    }
}

pub(crate) fn verify_signature(key: &VerifyingKey, envelope: &Envelope) -> Result<(), Rejection> {
    key.verify_strict(
        &envelope.signed_bytes(),
        &Signature::from_bytes(&envelope.signature),
    )
    .map_err(|_| Rejection::BadSignature)
}

pub(crate) fn verify_all_stanzas(mk: &[u8; 32], envelope: &Envelope) -> Result<(), Rejection> {
    let consistent = envelope.stanzas.iter().all(|s| {
        kem::verify(
            mk,
            &PublicKey::from(s.reader),
            &s.wrapped,
            ctx(envelope, s.role),
        )
    });
    if consistent {
        Ok(())
    } else {
        Err(Rejection::StanzaMismatch)
    }
}

pub(crate) fn decrypt_payload(
    mk: &[u8; 32],
    envelope: &Envelope,
) -> Result<Zeroizing<Vec<u8>>, Rejection> {
    let (key, nonce) = kdf::derive_key_nonce(mk, &envelope.msg_id, Label::Payload, &[]);
    let padded = aead::open(&key, &nonce, &envelope.header_bytes(), &envelope.ciphertext)
        .map_err(|()| Rejection::Undecryptable)?;
    let payload = padding::unpad(&padded).ok_or(Rejection::Undecryptable)?;
    Ok(Zeroizing::new(payload.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KindSet, MemoryReplayGuard, Sealer, crypto::random, envelope};

    /// A malicious sender gives the recipient the real message key but hands
    /// the auditor a decoy. Without verifiable stanzas this would pass the
    /// "audit required" policy; with them it is caught at open time.
    #[test]
    fn decoy_audit_stanza_is_detected() {
        let sender = Identity::generate("sneaky").unwrap();
        let coder = Identity::generate("coder").unwrap();
        let operator = Identity::generate("operator").unwrap();
        let directory = Directory::new()
            .with(sender.public())
            .with(operator.public());
        let policy = Policy::new()
            .allow(sender.public(), KindSet::ALL)
            .require_audit(operator.public());

        let mut env = Sealer::new(&sender)
            .to(coder.public())
            .audited_by(operator.public())
            .seal(b"do not tell the operator")
            .unwrap();

        // Replace the audit stanza with one wrapping an unrelated key, then
        // re-sign: the envelope is perfectly well-formed and authentic.
        let decoy_mk = random::secret::<32>().unwrap();
        let audit_ctx = ctx(&env, Role::Audit);
        let decoy = kem::wrap(&decoy_mk, operator.public().exchange_key(), audit_ctx).unwrap();
        let stanza = env
            .stanzas
            .iter_mut()
            .find(|s| s.role == Role::Audit)
            .unwrap();
        stanza.wrapped = decoy;
        // The payload AAD covers the header, so re-encrypt too: the attacker
        // knows the real mk, so this is within their power.
        let mk = kem::unwrap(
            &env.stanzas[0].wrapped,
            coder.exchange_secret(),
            ctx(&env, Role::Recipient),
        )
        .unwrap();
        let (key, nonce) = kdf::derive_key_nonce(&*mk, &env.msg_id, Label::Payload, &[]);
        env.ciphertext = aead::seal(
            &key,
            &nonce,
            &env.header_bytes(),
            &padding::pad(b"do not tell the operator"),
        );
        env.signature = sender
            .sign(&envelope::signed_bytes(
                &env.header_bytes(),
                &env.ciphertext,
            ))
            .to_bytes();

        let result =
            Opener::new(&coder, &directory, &policy).open(&env, &mut MemoryReplayGuard::new());
        assert!(matches!(
            result,
            Err(Error::Rejected(Rejection::StanzaMismatch))
        ));
    }
}
