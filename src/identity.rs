//! Agent identities.
//!
//! An identity is two key pairs bound together under one name:
//!
//! * **Ed25519** signs messages (who said it).
//! * **X25519** receives wrapped message keys (who can read it).
//!
//! The public half is *self-certified*: the Ed25519 key signs the name, the
//! X25519 key and the creation time. Importing a public identity verifies
//! this, so an attacker cannot splice their own X25519 key onto somebody
//! else's signing key.
//!
//! Identities are named by a [`Fingerprint`] (a hash of both public keys).
//! Names are *petnames*: handy labels, never trusted on their own.

use std::{collections::HashMap, fmt, str::FromStr};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    Error,
    codec::{self, Reader},
    crypto::random,
};

const PUBLIC_MAGIC: &[u8; 4] = b"ALPK";
const SECRET_MAGIC: &[u8; 4] = b"ALSK";
const FORMAT_VERSION: u8 = 1;
const SELF_SIG_DOMAIN: &[u8] = b"agentlock/v1/identity\0";
const FINGERPRINT_DOMAIN: &[u8] = b"agentlock/v1/fingerprint\0";

// --------------------------------------------------------------------------
// Name
// --------------------------------------------------------------------------

/// A validated identity name: 1-64 chars of `a-z 0-9 . _ -`, starting with
/// an alphanumeric. Restricting the alphabet keeps names safe as file names
/// and free of homoglyph tricks.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    /// The name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Name {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let valid = (1..=64).contains(&s.len())
            && s.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        if valid {
            Ok(Name(s.to_owned()))
        } else {
            Err(Error::InvalidName(s.to_owned()))
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0) // honours width/alignment, e.g. `{:<20}`
    }
}

// --------------------------------------------------------------------------
// Fingerprint
// --------------------------------------------------------------------------

/// 128-bit identity fingerprint: `SHA-256(domain || ed25519_pk || x25519_pk)[..16]`.
///
/// Displayed as eight hyphen-separated groups of four hex digits, which is
/// what humans compare out-of-band before trusting an imported identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 16]);

impl Fingerprint {
    fn of(signing: &VerifyingKey, exchange: &PublicKey) -> Self {
        let digest = Sha256::new()
            .chain_update(FINGERPRINT_DOMAIN)
            .chain_update(signing.as_bytes())
            .chain_update(exchange.as_bytes())
            .finalize();
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&digest[..16]);
        Fingerprint(fp)
    }

    pub(crate) fn from_raw(bytes: [u8; 16]) -> Self {
        Fingerprint(bytes)
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// First two groups, e.g. `7f3a-91c2`. Good for logs, not for trust decisions.
    pub fn short(&self) -> String {
        self.to_string()[..9].to_owned()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = codec::hex(&self.0);
        for (i, group) in hex.as_bytes().chunks(4).enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            f.write_str(std::str::from_utf8(group).expect("hex is ascii"))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

impl FromStr for Fingerprint {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let compact: String = s.chars().filter(|c| *c != '-' && *c != ' ').collect();
        codec::unhex::<16>(&compact)
            .map(Fingerprint)
            .ok_or(Error::Malformed("fingerprint"))
    }
}

// --------------------------------------------------------------------------
// Public identity
// --------------------------------------------------------------------------

/// The shareable half of an identity. Always self-signature-verified.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    name: Name,
    signing: VerifyingKey,
    exchange: PublicKey,
    created_at: u64,
    self_signature: Signature,
    fingerprint: Fingerprint,
}

impl PublicIdentity {
    /// The (self-asserted) name.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The identity's fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// Ed25519 verification key.
    pub fn signing_key(&self) -> &VerifyingKey {
        &self.signing
    }

    /// X25519 key that message keys are wrapped to.
    pub fn exchange_key(&self) -> &PublicKey {
        &self.exchange
    }

    /// Creation time (Unix seconds), as signed by the identity itself.
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    fn self_signed_bytes(
        name: &Name,
        signing: &VerifyingKey,
        exchange: &PublicKey,
        created_at: u64,
    ) -> Vec<u8> {
        let mut m = Vec::with_capacity(SELF_SIG_DOMAIN.len() + 1 + name.0.len() + 72);
        m.extend_from_slice(SELF_SIG_DOMAIN);
        m.push(u8::try_from(name.0.len()).expect("names are <= 64 bytes"));
        m.extend_from_slice(name.0.as_bytes());
        m.extend_from_slice(signing.as_bytes());
        m.extend_from_slice(exchange.as_bytes());
        m.extend_from_slice(&created_at.to_be_bytes());
        m
    }

    /// Binary encoding (see `docs/SPEC.md`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 2 + self.name.0.len() + 32 + 32 + 8 + 64);
        out.extend_from_slice(PUBLIC_MAGIC);
        out.push(FORMAT_VERSION);
        out.push(u8::try_from(self.name.0.len()).expect("names are <= 64 bytes"));
        out.extend_from_slice(self.name.0.as_bytes());
        out.extend_from_slice(self.signing.as_bytes());
        out.extend_from_slice(self.exchange.as_bytes());
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&self.self_signature.to_bytes());
        out
    }

    /// Decode and fully validate: structure, key strength, self-signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, "public identity");
        r.expect(PUBLIC_MAGIC)?;
        r.expect(&[FORMAT_VERSION])?;
        let name_len = r.u8()? as usize;
        let name: Name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| Error::Malformed("public identity"))?
            .parse()?;
        let signing = VerifyingKey::from_bytes(&r.array()?).map_err(|_| Error::WeakKey)?;
        let exchange = PublicKey::from(r.array::<32>()?);
        let created_at = r.u64()?;
        let self_signature = Signature::from_bytes(&r.array()?);
        r.finish()?;

        if signing.is_weak() || !is_contributory(&exchange) {
            return Err(Error::WeakKey);
        }
        let signed = Self::self_signed_bytes(&name, &signing, &exchange, created_at);
        signing
            .verify_strict(&signed, &self_signature)
            .map_err(|_| Error::BadSelfSignature)?;

        Ok(Self {
            fingerprint: Fingerprint::of(&signing, &exchange),
            name,
            signing,
            exchange,
            created_at,
            self_signature,
        })
    }
}

impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicIdentity")
            .field("name", &self.name.0)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Rejects the low-order X25519 points. A clamped scalar is a multiple of the
/// cofactor 8, so multiplying a low-order point by it always yields zero.
fn is_contributory(pk: &PublicKey) -> bool {
    StaticSecret::from([1u8; 32])
        .diffie_hellman(pk)
        .was_contributory()
}

// --------------------------------------------------------------------------
// Secret identity
// --------------------------------------------------------------------------

/// A full identity, including secret keys. Secrets are zeroized on drop.
pub struct Identity {
    public: PublicIdentity,
    signing: SigningKey,
    exchange: StaticSecret,
}

impl Identity {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate(name: &str) -> Result<Self, Error> {
        Self::generate_at(name, codec::now_unix())
    }

    /// Like [`Identity::generate`] with an explicit creation time.
    pub fn generate_at(name: &str, created_at: u64) -> Result<Self, Error> {
        let name: Name = name.parse()?;
        let signing_seed = random::secret::<32>()?;
        let exchange_seed = random::secret::<32>()?;
        Ok(Self::from_parts(
            name,
            &signing_seed,
            &exchange_seed,
            created_at,
        ))
    }

    fn from_parts(
        name: Name,
        signing_seed: &[u8; 32],
        exchange_seed: &[u8; 32],
        created_at: u64,
    ) -> Self {
        let signing = SigningKey::from_bytes(signing_seed);
        let exchange = StaticSecret::from(*exchange_seed);
        let verifying = signing.verifying_key();
        let exchange_pub = PublicKey::from(&exchange);
        let signed =
            PublicIdentity::self_signed_bytes(&name, &verifying, &exchange_pub, created_at);
        // Ed25519 is deterministic, so re-deriving the public identity from
        // the secret file always reproduces the same self-signature.
        let self_signature = signing.sign(&signed);
        Self {
            public: PublicIdentity {
                fingerprint: Fingerprint::of(&verifying, &exchange_pub),
                name,
                signing: verifying,
                exchange: exchange_pub,
                created_at,
                self_signature,
            },
            signing,
            exchange,
        }
    }

    /// The shareable half.
    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// Shorthand for `self.public().name()`.
    pub fn name(&self) -> &Name {
        &self.public.name
    }

    /// Shorthand for `self.public().fingerprint()`.
    pub fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    pub(crate) fn exchange_secret(&self) -> &StaticSecret {
        &self.exchange
    }

    /// Binary encoding of the secret identity. Handle with care.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let name = self.public.name.0.as_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(4 + 2 + name.len() + 32 + 32 + 8));
        out.extend_from_slice(SECRET_MAGIC);
        out.push(FORMAT_VERSION);
        out.push(u8::try_from(name.len()).expect("names are <= 64 bytes"));
        out.extend_from_slice(name);
        out.extend_from_slice(self.signing.as_bytes());
        out.extend_from_slice(self.exchange.as_bytes());
        out.extend_from_slice(&self.public.created_at.to_be_bytes());
        out
    }

    /// Decode a secret identity.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, "secret identity");
        r.expect(SECRET_MAGIC)?;
        r.expect(&[FORMAT_VERSION])?;
        let name_len = r.u8()? as usize;
        let name: Name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| Error::Malformed("secret identity"))?
            .parse()?;
        let signing_seed = Zeroizing::new(r.array::<32>()?);
        let exchange_seed = Zeroizing::new(r.array::<32>()?);
        let created_at = r.u64()?;
        r.finish()?;
        Ok(Self::from_parts(
            name,
            &signing_seed,
            &exchange_seed,
            created_at,
        ))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print secrets, even in debug output.
        f.debug_struct("Identity")
            .field("name", &self.public.name.0)
            .field("fingerprint", &self.public.fingerprint)
            .finish_non_exhaustive()
    }
}

// --------------------------------------------------------------------------
// Directory
// --------------------------------------------------------------------------

/// The set of public identities this agent knows and has decided to trust
/// as *authentic* (what each may *do* is the [`crate::Policy`]'s business).
#[derive(Clone, Debug, Default)]
pub struct Directory {
    by_signing_key: HashMap<[u8; 32], PublicIdentity>,
}

impl Directory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or replace) an identity.
    pub fn insert(&mut self, identity: PublicIdentity) {
        self.by_signing_key
            .insert(identity.signing.to_bytes(), identity);
    }

    /// Builder-style [`Directory::insert`].
    #[must_use]
    pub fn with(mut self, identity: &PublicIdentity) -> Self {
        self.insert(identity.clone());
        self
    }

    /// Look up by Ed25519 key (as found in an envelope header).
    pub fn by_signing_key(&self, key: &[u8; 32]) -> Option<&PublicIdentity> {
        self.by_signing_key.get(key)
    }

    /// Look up by X25519 key (as found in a stanza).
    pub fn by_exchange_key(&self, key: &[u8; 32]) -> Option<&PublicIdentity> {
        self.by_signing_key
            .values()
            .find(|p| p.exchange.as_bytes() == key)
    }

    /// Look up by name.
    pub fn by_name(&self, name: &str) -> Option<&PublicIdentity> {
        self.by_signing_key.values().find(|p| p.name.0 == name)
    }

    /// All identities, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &PublicIdentity> {
        self.by_signing_key.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_validation() {
        for ok in [
            "a",
            "planner",
            "web-reader",
            "agent_7.prod",
            &"x".repeat(64),
        ] {
            assert!(ok.parse::<Name>().is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-x",
            ".x",
            "Planner",
            "a b",
            "ajan/1",
            "ğ",
            &"x".repeat(65),
        ] {
            assert!(bad.parse::<Name>().is_err(), "{bad}");
        }
    }

    #[test]
    fn secret_roundtrip_reproduces_public() {
        let id = Identity::generate("planner").unwrap();
        let back = Identity::from_secret_bytes(&id.to_secret_bytes()).unwrap();
        assert_eq!(back.public(), id.public());
    }

    #[test]
    fn public_roundtrip_and_self_signature() {
        let id = Identity::generate("planner").unwrap();
        let bytes = id.public().to_bytes();
        assert_eq!(&PublicIdentity::from_bytes(&bytes).unwrap(), id.public());

        // Splicing in another X25519 key breaks the self-signature.
        let other = Identity::generate("mallory").unwrap();
        let mut spliced = bytes.clone();
        let x_off = 4 + 1 + 1 + "planner".len() + 32;
        spliced[x_off..x_off + 32].copy_from_slice(other.public().exchange_key().as_bytes());
        assert!(matches!(
            PublicIdentity::from_bytes(&spliced),
            Err(Error::BadSelfSignature)
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = Identity::generate("a").unwrap().public().to_bytes();
        bytes.push(0);
        assert!(PublicIdentity::from_bytes(&bytes).is_err());
    }

    #[test]
    fn fingerprint_display_parse() {
        let fp = Identity::generate("a").unwrap().fingerprint();
        let s = fp.to_string();
        assert_eq!(s.len(), 39);
        assert_eq!(s.parse::<Fingerprint>().unwrap(), fp);
        assert_eq!(fp.short().len(), 9);
    }
}
