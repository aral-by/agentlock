//! Error types.
//!
//! Two layers, on purpose:
//!
//! * [`Error`]: something went wrong (bad input, I/O, RNG).
//! * [`Rejection`]: the input was well-formed but the message must not be
//!   trusted. Rejections carry a stable machine-readable [`Rejection::code`]
//!   so agents can branch on them without parsing prose.

use std::fmt;

use crate::envelope::MessageKind;

/// Anything that can go wrong in agentlock.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The operating system's random number generator failed.
    #[error("operating system RNG failed")]
    Rng,
    /// Bytes did not parse as the expected structure.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// ASCII armor was missing, mislabeled or not valid base64.
    #[error("invalid armor: {0}")]
    Armor(&'static str),
    /// Identity names are restricted to `[a-z0-9][a-z0-9._-]{0,63}`.
    #[error(
        "invalid identity name {0:?} (allowed: 1-64 chars of a-z 0-9 . _ -, starting alphanumeric)"
    )]
    InvalidName(String),
    /// A public key is a low-order point or otherwise unusable.
    #[error("weak or invalid public key")]
    WeakKey,
    /// A public identity's self-signature does not verify.
    #[error("identity self-signature does not verify")]
    BadSelfSignature,
    /// Payloads are capped so a single message cannot exhaust memory.
    #[error("payload is {0} bytes; the maximum is {max}", max = crate::envelope::MAX_PAYLOAD)]
    PayloadTooLarge(usize),
    /// `seal` was called without any recipient.
    #[error("a message needs at least one recipient")]
    NoRecipients,
    /// Recipients plus auditors exceed [`crate::envelope::MAX_STANZAS`].
    #[error("too many recipients and auditors (max {max})", max = crate::envelope::MAX_STANZAS)]
    TooManyStanzas,
    /// The message was understood but must not be trusted.
    #[error("message rejected: {0}")]
    Rejected(#[from] Rejection),
    /// Shamir parameters must satisfy `2 <= threshold <= shares <= 255`.
    #[error("invalid threshold {threshold}-of-{shares} (need 2 <= threshold <= shares <= 255)")]
    InvalidThreshold {
        /// Requested threshold `k`.
        threshold: u8,
        /// Requested number of shares `n`.
        shares: u8,
    },
    /// Fewer shares than the threshold were supplied.
    #[error("need {need} key shares, got {have}")]
    NotEnoughShares {
        /// Shares supplied.
        have: usize,
        /// Threshold.
        need: usize,
    },
    /// The same share was supplied twice.
    #[error("key share #{0} was supplied more than once")]
    DuplicateShare(u8),
    /// A share does not match the commitment the other shares carry.
    #[error("key share #{0} is corrupted or was tampered with")]
    CorruptShare(u8),
    /// Shares come from different splits (or disagree on their metadata).
    #[error("key shares belong to different splits")]
    ShareMismatch,
    /// Shares combined, but the result is not the identity they claim to be.
    #[error("key shares did not reconstruct the expected identity")]
    ShareReconstruction,
    /// I/O error from a persistent replay store.
    #[error("replay store: {0}")]
    Io(#[from] std::io::Error),
}

/// Why a well-formed message was not accepted.
///
/// The check order in [`crate::Opener::open`] is fixed and documented in
/// `docs/ARCHITECTURE.md`; cheap, unauthenticated checks never run after
/// expensive ones on attacker-controlled data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Rejection {
    /// The sender's signing key is not in the local directory.
    #[error("unknown sender (signing key {})", hex_prefix(.signing_key))]
    UnknownSender {
        /// The Ed25519 key claimed by the envelope.
        signing_key: [u8; 32],
    },
    /// The Ed25519 signature over the envelope does not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// The message is older than the policy's `max_age`.
    #[error("message expired ({age_secs}s old, policy allows {max_age_secs}s)")]
    Expired {
        /// How old the message claims to be.
        age_secs: u64,
        /// The policy limit.
        max_age_secs: u64,
    },
    /// The message is dated further in the future than clock skew allows.
    #[error("message is dated {ahead_secs}s in the future")]
    FromTheFuture {
        /// How far ahead of the local clock it is.
        ahead_secs: u64,
    },
    /// The policy does not let this sender send this kind of message.
    #[error("sender {sender} may not send {kind} messages")]
    KindNotAllowed {
        /// Name of the sender, as known locally.
        sender: String,
        /// What the sender tried to send.
        kind: MessageKind,
    },
    /// The policy requires an audit stanza for this auditor and there is none.
    #[error("message is not escrowed to required auditor {auditor}")]
    AuditMissing {
        /// Name of the auditor, as known locally.
        auditor: String,
    },
    /// A stanza does not match what an honest sender would have produced
    /// (e.g. a decoy audit stanza).
    #[error("a key stanza is inconsistent with the message key (decoy or corrupted escrow)")]
    StanzaMismatch,
    /// None of the stanzas is addressed to us as a recipient.
    #[error("message is not addressed to this identity")]
    NotForMe,
    /// Unwrapping or payload decryption failed.
    #[error("message could not be decrypted")]
    Undecryptable,
    /// This exact message was already accepted.
    #[error("replayed message")]
    Replay,
}

/// Coarse grouping of rejections, used for CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionClass {
    /// Authenticity / integrity / confidentiality failed.
    Verification,
    /// Authentic, but not permitted by local policy.
    Policy,
    /// Authentic and permitted, but already seen.
    Replay,
}

impl Rejection {
    /// Stable, machine-readable identifier (`snake_case`).
    pub fn code(&self) -> &'static str {
        match self {
            Rejection::UnknownSender { .. } => "unknown_sender",
            Rejection::BadSignature => "bad_signature",
            Rejection::Expired { .. } => "expired",
            Rejection::FromTheFuture { .. } => "from_the_future",
            Rejection::KindNotAllowed { .. } => "kind_not_allowed",
            Rejection::AuditMissing { .. } => "audit_missing",
            Rejection::StanzaMismatch => "stanza_mismatch",
            Rejection::NotForMe => "not_for_me",
            Rejection::Undecryptable => "undecryptable",
            Rejection::Replay => "replay",
        }
    }

    /// Which class this rejection belongs to.
    pub fn class(&self) -> RejectionClass {
        match self {
            Rejection::UnknownSender { .. }
            | Rejection::BadSignature
            | Rejection::StanzaMismatch
            | Rejection::NotForMe
            | Rejection::Undecryptable => RejectionClass::Verification,
            Rejection::Expired { .. }
            | Rejection::FromTheFuture { .. }
            | Rejection::KindNotAllowed { .. }
            | Rejection::AuditMissing { .. } => RejectionClass::Policy,
            Rejection::Replay => RejectionClass::Replay,
        }
    }
}

struct HexPrefix<'a>(&'a [u8]);

impl fmt::Display for HexPrefix<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…")
    }
}

fn hex_prefix(bytes: &[u8]) -> HexPrefix<'_> {
    HexPrefix(bytes)
}
