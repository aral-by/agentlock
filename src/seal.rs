//! Sealing: payload → signed, encrypted, escrowed envelope.

use crate::{
    Error,
    codec::now_unix,
    crypto::{
        aead,
        kdf::{self, Label},
        kem::{self, StanzaContext},
        padding, random,
    },
    envelope::{self, Envelope, MAX_PAYLOAD, MAX_STANZAS, MessageKind, Role, Stanza},
    identity::{Identity, PublicIdentity},
};

/// Builds and seals one message.
///
/// ```
/// use agentlock::{Identity, MessageKind, Sealer};
///
/// let planner = Identity::generate("planner")?;
/// let coder = Identity::generate("coder")?;
/// let operator = Identity::generate("operator")?;
///
/// let envelope = Sealer::new(&planner)
///     .kind(MessageKind::Instruction)
///     .to(coder.public())
///     .audited_by(operator.public())
///     .seal(br#"{"task":"refactor auth module"}"#)?;
/// # Ok::<(), agentlock::Error>(())
/// ```
#[derive(Debug)]
#[must_use]
pub struct Sealer<'a> {
    sender: &'a Identity,
    kind: MessageKind,
    readers: Vec<(Role, &'a PublicIdentity)>,
    created_at: Option<u64>,
}

impl<'a> Sealer<'a> {
    /// Start a message from `sender`. Defaults to [`MessageKind::Data`].
    pub fn new(sender: &'a Identity) -> Self {
        Self {
            sender,
            kind: MessageKind::Data,
            readers: Vec::new(),
            created_at: None,
        }
    }

    /// Set the message kind.
    pub fn kind(mut self, kind: MessageKind) -> Self {
        self.kind = kind;
        self
    }

    /// Add a recipient.
    pub fn to(mut self, recipient: &'a PublicIdentity) -> Self {
        self.readers.push((Role::Recipient, recipient));
        self
    }

    /// Escrow a copy to an auditor.
    pub fn audited_by(mut self, auditor: &'a PublicIdentity) -> Self {
        self.readers.push((Role::Audit, auditor));
        self
    }

    /// Override the creation timestamp (Unix seconds). Mostly for tests.
    pub fn at(mut self, created_at: u64) -> Self {
        self.created_at = Some(created_at);
        self
    }

    /// Encrypt, escrow and sign `payload`.
    pub fn seal(self, payload: &[u8]) -> Result<Envelope, Error> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge(payload.len()));
        }

        // Deduplicate on (role, X25519 key): the same reader twice in one role is
        // meaningless and the parser rejects it.
        let mut readers: Vec<(Role, &PublicIdentity)> = Vec::with_capacity(self.readers.len());
        for (role, reader) in self.readers {
            if !readers
                .iter()
                .any(|(r, p)| *r == role && p.exchange_key() == reader.exchange_key())
            {
                readers.push((role, reader));
            }
        }
        if !readers.iter().any(|(role, _)| *role == Role::Recipient) {
            return Err(Error::NoRecipients);
        }
        if readers.len() > MAX_STANZAS {
            return Err(Error::TooManyStanzas);
        }

        let sender = self.sender.public().signing_key().to_bytes();
        let created_at = self.created_at.unwrap_or_else(now_unix);
        let msg_id = random::bytes::<16>()?;
        let mk = random::secret::<32>()?;

        // 1. Wrap the message key once per reader.
        let stanzas = readers
            .into_iter()
            .map(|(role, reader)| {
                let ctx = StanzaContext {
                    msg_id: &msg_id,
                    sender: &sender,
                    role: role as u8,
                };
                Ok(Stanza {
                    role,
                    reader: reader.exchange_key().to_bytes(),
                    wrapped: kem::wrap(&mk, reader.exchange_key(), ctx)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;

        // 2. Encrypt the padded payload; the whole header is associated data,
        //    so no header field can be changed without breaking decryption.
        let header = envelope::encode_header(self.kind, &sender, created_at, &msg_id, &stanzas);
        let (key, nonce) = kdf::derive_key_nonce(&*mk, &msg_id, Label::Payload, &[]);
        let ciphertext = aead::seal(&key, &nonce, &header, &padding::pad(payload));

        // 3. Sign header + ciphertext (encrypt-then-sign; the signature covers
        //    every byte, including the stanza list and therefore the audience).
        let signature = self
            .sender
            .sign(&envelope::signed_bytes(&header, &ciphertext))
            .to_bytes();

        Ok(Envelope {
            kind: self.kind,
            sender,
            created_at,
            msg_id,
            stanzas,
            ciphertext,
            signature,
        })
    }
}
