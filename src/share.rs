//! Threshold custody of an identity: *k*-of-*n* key shares.
//!
//! The operator's audit identity is the one key that can read every escrowed
//! message, so no single person should hold it. [`split_identity`] turns it
//! into `n` [`KeyShare`]s (one per administrator), any `k` of which
//! reconstruct it in memory with [`combine_identity`].
//!
//! On top of raw Shamir sharing (`crypto::shamir`), each share carries:
//!
//! * a random **set id**, so shares of different splits are never mixed;
//! * the identity's **fingerprint**, which the reconstructed key must match;
//! * **commitments** `SHA-256(domain ‖ set_id ‖ x ‖ yₓ)` to *every* share of
//!   the split. A share whose bytes do not match its own commitment is
//!   rejected at parse time, and a share whose commitment list disagrees with
//!   the others is rejected at combine time. A corrupted or tampered share
//!   is therefore named, not just "something went wrong".

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    Error,
    codec::Reader,
    crypto::{
        random,
        shamir::{self, RawShare},
    },
    identity::{Fingerprint, Identity, Name},
};

const MAGIC: &[u8; 4] = b"ALKS";
const VERSION: u8 = 1;
const COMMITMENT_DOMAIN: &[u8] = b"agentlock/v1/key-share\0";
/// Upper bound on the shared secret's length (a secret identity is < 200 bytes).
const MAX_SECRET_LEN: usize = 1024;

/// One administrator's share of an identity.
#[derive(Clone)]
pub struct KeyShare {
    threshold: u8,
    total: u8,
    index: u8,
    set_id: [u8; 16],
    fingerprint: Fingerprint,
    name: Name,
    y: Zeroizing<Vec<u8>>,
    commitments: Vec<[u8; 32]>,
}

fn commitment(set_id: &[u8; 16], x: u8, y: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMMITMENT_DOMAIN)
        .chain_update(set_id)
        .chain_update([x])
        .chain_update(y)
        .finalize()
        .into()
}

impl KeyShare {
    /// This share's index, `1..=total`.
    pub fn index(&self) -> u8 {
        self.index
    }

    /// How many shares reconstruct the identity.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// How many shares were created.
    pub fn total(&self) -> u8 {
        self.total
    }

    /// Name of the identity this share belongs to.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Fingerprint of the identity this share belongs to.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    fn self_consistent(&self) -> bool {
        let own = commitment(&self.set_id, self.index, &self.y);
        self.commitments
            .get(usize::from(self.index) - 1)
            .is_some_and(|c| bool::from(c.ct_eq(&own)))
    }

    /// Whether `other` comes from the same split (same metadata and commitments).
    fn same_split(&self, other: &Self) -> bool {
        self.set_id == other.set_id
            && self.threshold == other.threshold
            && self.total == other.total
            && self.fingerprint == other.fingerprint
            && self.name == other.name
            && self.commitments == other.commitments
    }

    /// Binary encoding (see `docs/SPEC.md`). Contains secret material.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let name = self.name.as_str().as_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(
            4 + 4 + 32 + 1 + name.len() + 2 + self.y.len() + 32 * self.commitments.len(),
        ));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, self.threshold, self.total, self.index]);
        out.extend_from_slice(&self.set_id);
        out.extend_from_slice(self.fingerprint.as_bytes());
        out.push(u8::try_from(name.len()).expect("names are <= 64 bytes"));
        out.extend_from_slice(name);
        out.extend_from_slice(
            &u16::try_from(self.y.len())
                .expect("bounded by MAX_SECRET_LEN")
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.y);
        for c in &self.commitments {
            out.extend_from_slice(c);
        }
        out
    }

    /// Decode and check the share against its own commitment.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, "key share");
        r.expect(MAGIC)?;
        r.expect(&[VERSION])?;
        let threshold = r.u8()?;
        let total = r.u8()?;
        let index = r.u8()?;
        if threshold < 2 || threshold > total || index == 0 || index > total {
            return Err(Error::Malformed("key share (threshold or index)"));
        }
        let set_id = r.array()?;
        let fingerprint = Fingerprint::from_raw(r.array()?);
        let name_len = usize::from(r.u8()?);
        let name: Name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| Error::Malformed("key share"))?
            .parse()?;
        let y_len = usize::from(u16::from_be_bytes(r.array()?));
        if y_len == 0 || y_len > MAX_SECRET_LEN {
            return Err(Error::Malformed("key share (length)"));
        }
        let y = Zeroizing::new(r.take(y_len)?.to_vec());
        let commitments = (0..total)
            .map(|_| r.array::<32>())
            .collect::<Result<Vec<_>, _>>()?;
        r.finish()?;

        let share = Self {
            threshold,
            total,
            index,
            set_id,
            fingerprint,
            name,
            y,
            commitments,
        };
        if !share.self_consistent() {
            return Err(Error::CorruptShare(index));
        }
        Ok(share)
    }
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print share bytes.
        f.debug_struct("KeyShare")
            .field("name", &self.name.as_str())
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

/// Split `identity` into `total` shares, any `threshold` of which rebuild it.
pub fn split_identity(
    identity: &Identity,
    threshold: u8,
    total: u8,
) -> Result<Vec<KeyShare>, Error> {
    let secret = identity.to_secret_bytes();
    let raw = shamir::split(&secret, threshold, total)?;
    let set_id = random::bytes::<16>()?;
    let commitments: Vec<[u8; 32]> = raw.iter().map(|s| commitment(&set_id, s.x, &s.y)).collect();
    Ok(raw
        .into_iter()
        .map(|s| KeyShare {
            threshold,
            total,
            index: s.x,
            set_id,
            fingerprint: identity.fingerprint(),
            name: identity.name().clone(),
            y: s.y,
            commitments: commitments.clone(),
        })
        .collect())
}

/// Rebuild an identity from at least `threshold` shares of one split.
///
/// Fails with a specific error for: no shares, shares from different
/// splits, a share that fails its commitment, duplicates, too few shares,
/// or a result that does not match the recorded fingerprint.
pub fn combine_identity(shares: &[KeyShare]) -> Result<Identity, Error> {
    let Some(first) = shares.first() else {
        return Err(Error::NotEnoughShares { have: 0, need: 2 });
    };
    for share in shares {
        if !share.self_consistent() {
            return Err(Error::CorruptShare(share.index));
        }
        if !share.same_split(first) {
            return Err(Error::ShareMismatch);
        }
    }
    let need = usize::from(first.threshold);
    let raw: Vec<RawShare> = shares
        .iter()
        .map(|s| RawShare {
            x: s.index,
            y: s.y.clone(),
        })
        .collect();
    // Duplicates are reported by `combine`; count distinct shares first.
    let mut distinct: Vec<u8> = raw.iter().map(|s| s.x).collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < raw.len() {
        let dup = raw
            .iter()
            .enumerate()
            .find(|(i, s)| raw[..*i].iter().any(|o| o.x == s.x))
            .map_or(0, |(_, s)| s.x);
        return Err(Error::DuplicateShare(dup));
    }
    if raw.len() < need {
        return Err(Error::NotEnoughShares {
            have: raw.len(),
            need,
        });
    }

    let secret = shamir::combine(&raw)?;
    let identity = Identity::from_secret_bytes(&secret).map_err(|_| Error::ShareReconstruction)?;
    if identity.fingerprint() != first.fingerprint {
        return Err(Error::ShareReconstruction);
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operator() -> Identity {
        Identity::generate("operator").unwrap()
    }

    #[test]
    fn any_threshold_subset_rebuilds_the_identity() {
        let id = operator();
        let shares = split_identity(&id, 3, 5).unwrap();
        for skip in 0..5 {
            for skip2 in skip + 1..5 {
                let subset: Vec<_> = shares
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != skip && *i != skip2)
                    .map(|(_, s)| s.clone())
                    .collect();
                let back = combine_identity(&subset).unwrap();
                assert_eq!(back.public(), id.public());
            }
        }
    }

    #[test]
    fn too_few_shares_are_refused_not_guessed() {
        let shares = split_identity(&operator(), 3, 5).unwrap();
        assert!(matches!(
            combine_identity(&shares[..2]),
            Err(Error::NotEnoughShares { have: 2, need: 3 })
        ));
    }

    #[test]
    fn encoding_roundtrip() {
        let shares = split_identity(&operator(), 2, 3).unwrap();
        let back: Vec<_> = shares
            .iter()
            .map(|s| KeyShare::from_bytes(&s.to_bytes()).unwrap())
            .collect();
        assert_eq!(
            combine_identity(&back[1..]).unwrap().public(),
            combine_identity(&shares).unwrap().public()
        );
    }

    #[test]
    fn tampered_share_is_named() {
        let shares = split_identity(&operator(), 2, 3).unwrap();
        let mut bytes = shares[1].to_bytes().to_vec();
        let y_offset = 4 + 4 + 16 + 16 + 1 + "operator".len() + 2;
        bytes[y_offset] ^= 1;
        assert!(matches!(
            KeyShare::from_bytes(&bytes),
            Err(Error::CorruptShare(2))
        ));
    }

    #[test]
    fn shares_from_different_splits_do_not_mix() {
        let id = operator();
        let a = split_identity(&id, 2, 3).unwrap();
        let b = split_identity(&id, 2, 3).unwrap();
        assert!(matches!(
            combine_identity(&[a[0].clone(), b[1].clone()]),
            Err(Error::ShareMismatch)
        ));
    }

    #[test]
    fn duplicates_are_reported() {
        let shares = split_identity(&operator(), 2, 3).unwrap();
        assert!(matches!(
            combine_identity(&[shares[0].clone(), shares[0].clone()]),
            Err(Error::DuplicateShare(1))
        ));
    }

    #[test]
    fn debug_never_prints_share_bytes() {
        let shares = split_identity(&operator(), 2, 2).unwrap();
        let dbg = format!("{:?}", shares[0]);
        assert!(dbg.contains("operator"));
        assert!(!dbg.contains("y:") && !dbg.contains("commitments") && !dbg.contains("set_id"));
    }
}
