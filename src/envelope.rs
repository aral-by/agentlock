//! The envelope wire format (v1).
//!
//! ```text
//! offset  size  field
//! ------  ----  -----------------------------------------------------------
//!      0     4  magic "ALCK"
//!      4     1  version = 1
//!      5     1  flags = 0 (reserved, must be zero)
//!      6     1  kind: 1 = instruction, 2 = data
//!      7    32  sender Ed25519 public key
//!     39     8  created_at, Unix seconds, u64 big-endian
//!     47    16  msg_id, random
//!     63     1  n = number of stanzas, 1..=32
//!     64 113*n  stanzas: role(1) | reader X25519 pk(32) | ephemeral pk(32) | wrapped key(48)
//!      …     4  ciphertext length, u32 big-endian
//!      …     L  ciphertext = XChaCha20-Poly1305(padded payload), AAD = header
//!      …    64  Ed25519 signature over SIG_DOMAIN || everything above
//! ```
//!
//! "Header" means bytes `0 .. 64 + 113*n`. Parsing is fully separated from
//! cryptography: [`Envelope::from_bytes`] only checks structure. Trust comes
//! exclusively from [`crate::Opener`].

use std::{fmt, str::FromStr};

use crate::{
    Error,
    codec::Reader,
    crypto::{aead::TAG_LEN, kem, padding::padme_len},
};

/// Envelope magic bytes.
pub const MAGIC: &[u8; 4] = b"ALCK";
/// Wire format version produced and accepted by this crate.
pub const VERSION: u8 = 1;
/// Largest payload accepted by [`crate::Sealer::seal`] (16 MiB).
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
/// Most stanzas (recipients + auditors) one envelope may carry.
pub const MAX_STANZAS: usize = 32;

pub(crate) const SIG_DOMAIN: &[u8] = b"agentlock/v1/envelope\0";
const STANZA_LEN: usize = 1 + 32 + 32 + kem::WRAPPED_LEN;
const FIXED_HEADER_LEN: usize = 4 + 1 + 1 + 1 + 32 + 8 + 16 + 1;

/// What the sender claims the message is. The claim is signed, and the
/// recipient's [`crate::Policy`] decides whether this sender may make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageKind {
    /// "Do this." Only senders explicitly granted it may send instructions.
    Instruction = 1,
    /// "Here is some content." Never to be executed as a command.
    Data = 2,
}

impl MessageKind {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Instruction),
            2 => Some(Self::Data),
            _ => None,
        }
    }

    /// Lowercase name, as used in policy files and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instruction => "instruction",
            Self::Data => "data",
        }
    }
}

impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MessageKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "instruction" => Ok(Self::Instruction),
            "data" => Ok(Self::Data),
            _ => Err(Error::Malformed(
                "message kind (expected `instruction` or `data`)",
            )),
        }
    }
}

/// Why a stanza exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Role {
    /// An intended reader of the message.
    Recipient = 1,
    /// A human/operator escrow copy. Auditors can read but are not addressees.
    Audit = 2,
}

impl Role {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Recipient),
            2 => Some(Self::Audit),
            _ => None,
        }
    }
}

/// One reader's wrapped copy of the message key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stanza {
    pub(crate) role: Role,
    pub(crate) reader: [u8; 32],
    pub(crate) wrapped: kem::Wrapped,
}

impl Stanza {
    /// Recipient or auditor.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The reader's X25519 public key.
    pub fn reader(&self) -> &[u8; 32] {
        &self.reader
    }
}

/// A parsed (but not yet trusted) envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub(crate) kind: MessageKind,
    pub(crate) sender: [u8; 32],
    pub(crate) created_at: u64,
    pub(crate) msg_id: [u8; 16],
    pub(crate) stanzas: Vec<Stanza>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) signature: [u8; 64],
}

impl Envelope {
    /// Claimed message kind (unauthenticated until opened).
    pub fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Claimed sender Ed25519 key (unauthenticated until opened).
    pub fn sender_key(&self) -> &[u8; 32] {
        &self.sender
    }

    /// Claimed creation time (unauthenticated until opened).
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Random message id.
    pub fn msg_id(&self) -> &[u8; 16] {
        &self.msg_id
    }

    /// All stanzas, in wire order.
    pub fn stanzas(&self) -> &[Stanza] {
        &self.stanzas
    }

    /// Ciphertext length (padded payload + tag).
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    /// The header bytes: AAD for the payload, prefix of the signed bytes.
    pub(crate) fn header_bytes(&self) -> Vec<u8> {
        encode_header(
            self.kind,
            &self.sender,
            self.created_at,
            &self.msg_id,
            &self.stanzas,
        )
    }

    /// The exact byte string the Ed25519 signature covers.
    pub(crate) fn signed_bytes(&self) -> Vec<u8> {
        signed_bytes(&self.header_bytes(), &self.ciphertext)
    }

    /// Serialize to the binary wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header_bytes();
        out.extend_from_slice(&ct_len(&self.ciphertext).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse the binary wire format. Structural checks only.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, "envelope");
        r.expect(MAGIC)?;
        if r.u8()? != VERSION {
            return Err(Error::Malformed("envelope (unsupported version)"));
        }
        if r.u8()? != 0 {
            return Err(Error::Malformed("envelope (reserved flags set)"));
        }
        let kind =
            MessageKind::from_u8(r.u8()?).ok_or(Error::Malformed("envelope (unknown kind)"))?;
        let sender = r.array()?;
        let created_at = r.u64()?;
        let msg_id = r.array()?;

        let n = r.u8()? as usize;
        if !(1..=MAX_STANZAS).contains(&n) {
            return Err(Error::Malformed("envelope (stanza count)"));
        }
        let mut stanzas: Vec<Stanza> = Vec::with_capacity(n);
        for _ in 0..n {
            let role =
                Role::from_u8(r.u8()?).ok_or(Error::Malformed("envelope (unknown stanza role)"))?;
            let stanza = Stanza {
                role,
                reader: r.array()?,
                wrapped: kem::Wrapped {
                    ephemeral: r.array()?,
                    wrapped_key: r.array()?,
                },
            };
            if stanzas
                .iter()
                .any(|s| s.role == stanza.role && s.reader == stanza.reader)
            {
                return Err(Error::Malformed("envelope (duplicate stanza)"));
            }
            stanzas.push(stanza);
        }
        if !stanzas.iter().any(|s| s.role == Role::Recipient) {
            return Err(Error::Malformed("envelope (no recipient stanza)"));
        }

        let len = r.u32()? as usize;
        if !(min_ciphertext_len()..=max_ciphertext_len()).contains(&len) {
            return Err(Error::Malformed("envelope (ciphertext length)"));
        }
        let ciphertext = r.take(len)?.to_vec();
        let signature = r.array()?;
        r.finish()?;

        Ok(Self {
            kind,
            sender,
            created_at,
            msg_id,
            stanzas,
            ciphertext,
            signature,
        })
    }
}

pub(crate) fn encode_header(
    kind: MessageKind,
    sender: &[u8; 32],
    created_at: u64,
    msg_id: &[u8; 16],
    stanzas: &[Stanza],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIXED_HEADER_LEN + stanzas.len() * STANZA_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(0);
    out.push(kind as u8);
    out.extend_from_slice(sender);
    out.extend_from_slice(&created_at.to_be_bytes());
    out.extend_from_slice(msg_id);
    out.push(u8::try_from(stanzas.len()).expect("at most MAX_STANZAS"));
    for s in stanzas {
        out.push(s.role as u8);
        out.extend_from_slice(&s.reader);
        out.extend_from_slice(&s.wrapped.ephemeral);
        out.extend_from_slice(&s.wrapped.wrapped_key);
    }
    out
}

pub(crate) fn signed_bytes(header: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_DOMAIN.len() + header.len() + 4 + ciphertext.len());
    m.extend_from_slice(SIG_DOMAIN);
    m.extend_from_slice(header);
    m.extend_from_slice(&ct_len(ciphertext).to_be_bytes());
    m.extend_from_slice(ciphertext);
    m
}

fn ct_len(ciphertext: &[u8]) -> u32 {
    u32::try_from(ciphertext.len()).expect("ciphertext bounded by MAX_PAYLOAD")
}

const fn min_ciphertext_len() -> usize {
    1 + TAG_LEN // empty payload still carries the 0x80 padding marker
}

fn max_ciphertext_len() -> usize {
    usize::try_from(padme_len(MAX_PAYLOAD as u64 + 1)).expect("fits in usize") + TAG_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_parse_display() {
        for k in [MessageKind::Instruction, MessageKind::Data] {
            assert_eq!(k.to_string().parse::<MessageKind>().unwrap(), k);
        }
        assert!("command".parse::<MessageKind>().is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(Envelope::from_bytes(b"").is_err());
        assert!(Envelope::from_bytes(b"ALCK").is_err());
        assert!(Envelope::from_bytes(&[0u8; 400]).is_err());
    }
}
