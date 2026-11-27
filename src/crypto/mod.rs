//! Cryptographic building blocks.
//!
//! Each submodule wraps exactly one concern around a vetted primitive. None
//! of them know about envelopes, identities or policies; the protocol layer
//! (`seal`, `open`, `audit`) composes them. This keeps every algorithm
//! reviewable in isolation:
//!
//! | module    | concern                          | primitive                    |
//! |-----------|----------------------------------|------------------------------|
//! | `random`  | key / nonce / id generation      | OS CSPRNG (`getrandom`)      |
//! | `kdf`     | domain-separated key derivation  | HKDF-SHA-256 (RFC 5869)      |
//! | `aead`    | authenticated encryption         | XChaCha20-Poly1305           |
//! | `kem`     | per-recipient key wrapping       | X25519 DHKEM + AEAD          |
//! | `padding` | length hiding                    | Padmé (PURBs, PETS 2019)     |
//! | `gf256`   | finite-field arithmetic          | GF(2⁸), constant-time        |
//! | `shamir`  | k-of-n secret sharing            | Shamir 1979, over `gf256`    |

pub(crate) mod aead;
pub mod gf256;
pub(crate) mod kdf;
pub(crate) mod kem;
pub mod padding;
pub(crate) mod random;
pub mod shamir;
