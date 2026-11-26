//! Operator audit: read any message escrowed to you.
//!
//! The auditor's view is deliberately different from a recipient's:
//!
//! * It never enforces *policy* (an auditor wants to see the messages that
//!   were rejected, too) and never touches replay state.
//! * It still verifies everything cryptographic and *reports* the result
//!   instead of refusing, because "this agent sent a message with a bad
//!   signature" is exactly the kind of thing an audit should surface.

use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

use crate::{
    Error,
    crypto::kem,
    envelope::{Envelope, MessageKind, Role},
    error::Rejection,
    identity::{Directory, Identity, PublicIdentity},
    open::{ctx, decrypt_payload, verify_all_stanzas, verify_signature},
};

/// Authenticity of the sender, from the auditor's point of view.
#[derive(Debug, Clone)]
pub enum SenderStatus {
    /// Known to the auditor and the signature verifies.
    Verified(PublicIdentity),
    /// Known, but the signature does **not** verify.
    BadSignature(PublicIdentity),
    /// Not in the auditor's directory; signature cannot be checked.
    Unknown([u8; 32]),
}

/// One audited message.
#[derive(Debug)]
pub struct AuditRecord {
    /// Who sent it, and whether that is proven.
    pub sender: SenderStatus,
    /// Claimed kind.
    pub kind: MessageKind,
    /// Claimed creation time.
    pub created_at: u64,
    /// Message id.
    pub msg_id: [u8; 16],
    /// Recipients, resolved against the auditor's directory where possible.
    pub recipients: Vec<Result<PublicIdentity, [u8; 32]>>,
    /// Whether every stanza matched the message key (no decoys anywhere).
    pub stanzas_consistent: bool,
    /// The plaintext.
    pub payload: Zeroizing<Vec<u8>>,
}

/// Decrypt the escrow copy of `envelope` addressed to `auditor`.
pub fn audit(
    auditor: &Identity,
    directory: &Directory,
    envelope: &Envelope,
) -> Result<AuditRecord, Error> {
    let sender = match directory.by_signing_key(&envelope.sender) {
        None => SenderStatus::Unknown(envelope.sender),
        Some(p) if verify_signature(p.signing_key(), envelope).is_ok() => {
            SenderStatus::Verified(p.clone())
        }
        Some(p) => SenderStatus::BadSignature(p.clone()),
    };

    let my_key = PublicKey::from(auditor.exchange_secret()).to_bytes();
    let stanza = envelope
        .stanzas
        .iter()
        .find(|s| s.role == Role::Audit && s.reader == my_key)
        .ok_or(Rejection::NotForMe)?;
    let mk = kem::unwrap(
        &stanza.wrapped,
        auditor.exchange_secret(),
        ctx(envelope, Role::Audit),
    )
    .ok_or(Rejection::Undecryptable)?;

    let stanzas_consistent = verify_all_stanzas(&mk, envelope).is_ok();
    let payload = decrypt_payload(&mk, envelope)?;

    let recipients = envelope
        .stanzas
        .iter()
        .filter(|s| s.role == Role::Recipient)
        .map(|s| {
            directory
                .by_exchange_key(&s.reader)
                .cloned()
                .ok_or(s.reader)
        })
        .collect();

    Ok(AuditRecord {
        sender,
        kind: envelope.kind,
        created_at: envelope.created_at,
        msg_id: envelope.msg_id,
        recipients,
        stanzas_consistent,
        payload,
    })
}
