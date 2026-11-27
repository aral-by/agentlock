//! Shamir's Secret Sharing over GF(2⁸) (Shamir, "How to Share a Secret", 1979).
//!
//! To split a secret into `n` shares such that any `k` reconstruct it:
//!
//! 1. For every secret byte `s`, pick a random polynomial of degree `k − 1`
//!    whose constant term is the secret:
//!    `f(x) = s + a₁x + a₂x² + … + aₖ₋₁xᵏ⁻¹`.
//! 2. Share `i` (for `i = 1..=n`) is the point `(i, f(i))`.
//!
//! A polynomial of degree `k − 1` is uniquely determined by `k` points, so
//! `k` shares recover `f`, and `s = f(0)` via Lagrange interpolation:
//!
//! ```text
//! f(0) = Σᵢ yᵢ · Πⱼ≠ᵢ  xⱼ / (xⱼ − xᵢ)
//! ```
//!
//! With only `k − 1` points, *every* value of `s` is consistent with
//! exactly one polynomial through them, so the shares reveal nothing about
//! the secret. The security is information-theoretic, not computational.
//!
//! Bytes are shared independently: a secret of `L` bytes gives shares of
//! `L` bytes each.

use zeroize::Zeroizing;

use super::{gf256::Gf256, random};
use crate::Error;

/// A share: the x-coordinate (1..=255) and one y-coordinate per secret byte.
#[derive(Clone)]
pub struct RawShare {
    /// Evaluation point. Never 0: `f(0)` is the secret itself.
    pub x: u8,
    /// `f(x)` for every byte of the secret.
    pub y: Zeroizing<Vec<u8>>,
}

/// Split `secret` into `n` shares, any `k` of which reconstruct it.
///
/// Requires `2 ≤ k ≤ n ≤ 255`: `k = 1` would make every share a plain copy.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<RawShare>, Error> {
    if k < 2 || k > n {
        return Err(Error::InvalidThreshold {
            threshold: k,
            shares: n,
        });
    }

    // coefficients[j * (k-1) + d] is the coefficient of x^(d+1) for byte j.
    let degree = usize::from(k - 1);
    let mut coefficients = Zeroizing::new(vec![0u8; secret.len() * degree]);
    random::fill(coefficients.as_mut_slice())?;

    let shares = (1..=n)
        .map(|x| {
            let x_el = Gf256(x);
            let y = secret
                .iter()
                .enumerate()
                .map(|(j, &s)| {
                    // Horner's rule, highest degree first: ((aₖ₋₁·x + aₖ₋₂)·x + …)·x + s
                    let coeffs = &coefficients[j * degree..(j + 1) * degree];
                    let acc = coeffs
                        .iter()
                        .rev()
                        .fold(Gf256::ZERO, |acc, &c| acc * x_el + Gf256(c));
                    (acc * x_el + Gf256(s)).0
                })
                .collect();
            RawShare {
                x,
                y: Zeroizing::new(y),
            }
        })
        .collect();
    Ok(shares)
}

/// Reconstruct the secret from at least `k` distinct shares of equal length.
///
/// With fewer than `k` shares this returns *a* value, just not the secret:
/// Shamir alone cannot detect that. Callers must authenticate the result
/// (agentlock checks the reconstructed identity's fingerprint).
pub fn combine(shares: &[RawShare]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let Some(first) = shares.first() else {
        return Err(Error::NotEnoughShares { have: 0, need: 2 });
    };
    let len = first.y.len();
    for (i, share) in shares.iter().enumerate() {
        if share.x == 0 || share.y.len() != len {
            return Err(Error::Malformed("key share"));
        }
        if shares[..i].iter().any(|other| other.x == share.x) {
            return Err(Error::DuplicateShare(share.x));
        }
    }

    // Lagrange basis polynomials evaluated at 0. They depend only on the
    // x-coordinates, so compute them once for all bytes.
    let basis: Vec<Gf256> = shares
        .iter()
        .map(|si| {
            shares
                .iter()
                .filter(|sj| sj.x != si.x)
                .fold(Gf256::ONE, |acc, sj| {
                    // xⱼ / (xⱼ − xᵢ); subtraction is XOR in GF(2⁸).
                    acc * Gf256(sj.x) * Gf256(sj.x ^ si.x).inv()
                })
        })
        .collect();

    let secret = (0..len)
        .map(|j| {
            shares
                .iter()
                .zip(&basis)
                .fold(Gf256::ZERO, |acc, (share, &l)| acc + Gf256(share.y[j]) * l)
                .0
        })
        .collect();
    Ok(Zeroizing::new(secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"correct horse battery staple, but 64 bytes long for good measure!";

    fn pick(shares: &[RawShare], idx: &[usize]) -> Vec<RawShare> {
        idx.iter().map(|&i| shares[i].clone()).collect()
    }

    #[test]
    fn every_k_subset_reconstructs() {
        let shares = split(SECRET, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let got = combine(&pick(&shares, &[a, b, c])).unwrap();
                    assert_eq!(&**got, SECRET, "subset {a},{b},{c}");
                }
            }
        }
    }

    #[test]
    fn more_than_k_shares_also_work() {
        let shares = split(SECRET, 3, 5).unwrap();
        assert_eq!(&**combine(&shares).unwrap(), SECRET);
    }

    #[test]
    fn fewer_than_k_shares_give_garbage() {
        let shares = split(SECRET, 3, 5).unwrap();
        assert_ne!(&**combine(&pick(&shares, &[0, 1])).unwrap(), SECRET);
    }

    #[test]
    fn k_minus_one_shares_are_consistent_with_every_secret() {
        // Perfect secrecy, demonstrated: given one share of a 2-of-n split of
        // a one-byte secret, for *every* candidate secret s there is a line
        // through (0, s) and the share. So the share rules nothing out.
        let share = &split(&[0x42], 2, 3).unwrap()[0];
        let (x, y) = (Gf256(share.x), Gf256(share.y[0]));
        for s in 0..=255u8 {
            // slope a = (y − s) / x; then f(x) = s + a·x must equal y.
            let a = (y + Gf256(s)) * x.inv();
            assert_eq!(Gf256(s) + a * x, y);
        }
    }

    #[test]
    fn shares_look_random() {
        // Two splits of the same secret share nothing.
        let a = split(SECRET, 2, 2).unwrap();
        let b = split(SECRET, 2, 2).unwrap();
        assert_ne!(*a[0].y, *b[0].y);
        assert_ne!(*a[0].y, SECRET.to_vec());
    }

    #[test]
    fn rejects_bad_parameters_and_inputs() {
        assert!(matches!(
            split(SECRET, 1, 5),
            Err(Error::InvalidThreshold { .. })
        ));
        assert!(matches!(
            split(SECRET, 6, 5),
            Err(Error::InvalidThreshold { .. })
        ));
        assert!(split(SECRET, 255, 255).is_ok());

        let shares = split(SECRET, 2, 3).unwrap();
        assert!(matches!(
            combine(&pick(&shares, &[0, 0])),
            Err(Error::DuplicateShare(1))
        ));
        assert!(matches!(combine(&[]), Err(Error::NotEnoughShares { .. })));
        let mut short = shares[1].clone();
        short.y.pop();
        assert!(combine(&[shares[0].clone(), short]).is_err());
    }
}
