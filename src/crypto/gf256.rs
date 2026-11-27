//! Arithmetic in GF(2⁸), the finite field with 256 elements.
//!
//! Elements are bytes, read as polynomials over GF(2) of degree < 8:
//! the byte `0b0000_1011` is `x³ + x + 1`. Arithmetic is done modulo the
//! irreducible polynomial
//!
//! ```text
//! m(x) = x⁸ + x⁴ + x³ + x + 1        (0x11B, the AES polynomial)
//! ```
//!
//! * **Addition** is polynomial addition with coefficients mod 2, i.e. XOR.
//!   Every element is its own additive inverse, so subtraction is also XOR.
//! * **Multiplication** is polynomial multiplication followed by reduction
//!   mod `m(x)`.
//! * **Inversion** uses Fermat's little theorem for the multiplicative group
//!   of order 255: `a⁻¹ = a²⁵⁴`.
//!
//! ## Side channels
//!
//! Textbook implementations use log/exp lookup tables, whose memory access
//! pattern depends on secret operands (a cache-timing channel). Here,
//! `mul` is branch-free and table-free: each of its 8 rounds selects with
//! bit masks instead of `if`, so running time is independent of the values.

use std::ops::{Add, Mul};

/// An element of GF(2⁸).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gf256(pub u8);

/// Low byte of the reduction polynomial (`x⁴ + x³ + x + 1`); the `x⁸` term is
/// implicit in the shift that overflows.
const REDUCTION: u8 = 0x1B;

impl Gf256 {
    /// Additive identity.
    pub const ZERO: Self = Self(0);
    /// Multiplicative identity.
    pub const ONE: Self = Self(1);

    /// Constant-time "Russian peasant" multiplication.
    #[must_use]
    pub const fn mul(self, rhs: Self) -> Self {
        let (mut a, mut b, mut product) = (self.0, rhs.0, 0u8);
        let mut round = 0;
        while round < 8 {
            // If the low bit of b is set, add a. `0 - bit` is 0x00 or 0xFF.
            product ^= a & 0u8.wrapping_sub(b & 1);
            // a *= x, reducing if the x⁷ coefficient overflows into x⁸.
            let carry = 0u8.wrapping_sub(a >> 7);
            a = (a << 1) ^ (REDUCTION & carry);
            b >>= 1;
            round += 1;
        }
        Self(product)
    }

    /// `self` raised to `exp`, by constant-time square-and-multiply
    /// (the exponent is public).
    #[must_use]
    pub const fn pow(self, mut exp: u8) -> Self {
        let (mut base, mut acc) = (self, Self::ONE);
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.mul(base);
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse; `inv(0)` is defined as `0`.
    ///
    /// The multiplicative group has order 255, so `a²⁵⁵ = 1` and `a²⁵⁴ = a⁻¹`.
    #[must_use]
    pub const fn inv(self) -> Self {
        self.pow(254)
    }
}

impl Add for Gf256 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)] // addition in characteristic 2 *is* XOR
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Mul for Gf256 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Gf256::mul(self, rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> impl Iterator<Item = Gf256> {
        (0..=255u8).map(Gf256)
    }

    /// Reference multiplication: schoolbook carry-less product, then long
    /// division by 0x11B. Slow and obviously correct.
    fn reference_mul(a: u8, b: u8) -> u8 {
        let mut wide = 0u16;
        for i in 0..8 {
            if b >> i & 1 == 1 {
                wide ^= u16::from(a) << i;
            }
        }
        for bit in (8..16).rev() {
            if wide >> bit & 1 == 1 {
                wide ^= 0x11B << (bit - 8);
            }
        }
        u8::try_from(wide).unwrap()
    }

    #[test]
    fn matches_reference_on_all_65536_products() {
        for a in all() {
            for b in all() {
                assert_eq!((a * b).0, reference_mul(a.0, b.0), "{} * {}", a.0, b.0);
            }
        }
    }

    #[test]
    fn known_aes_values() {
        // FIPS-197 §4.2: {57} • {83} = {c1}, {57} • {13} = {fe}.
        assert_eq!(Gf256(0x57) * Gf256(0x83), Gf256(0xC1));
        assert_eq!(Gf256(0x57) * Gf256(0x13), Gf256(0xFE));
    }

    #[test]
    fn field_axioms_exhaustively() {
        for a in all() {
            assert_eq!(a + Gf256::ZERO, a);
            assert_eq!(a * Gf256::ONE, a);
            assert_eq!(a + a, Gf256::ZERO, "characteristic 2");
            if a != Gf256::ZERO {
                assert_eq!(a * a.inv(), Gf256::ONE, "inverse of {}", a.0);
            }
            for b in all() {
                assert_eq!(a * b, b * a, "commutativity");
            }
        }
        // Associativity and distributivity on a dense sample (all would be 16M triples).
        for a in all().step_by(7) {
            for b in all().step_by(5) {
                for c in all().step_by(3) {
                    assert_eq!((a * b) * c, a * (b * c));
                    assert_eq!(a * (b + c), a * b + a * c);
                }
            }
        }
    }

    #[test]
    fn multiplicative_group_is_cyclic_with_generator_3() {
        // 3 (x + 1) generates all 255 non-zero elements.
        let mut seen = [false; 256];
        let mut x = Gf256::ONE;
        for _ in 0..255 {
            assert!(!seen[x.0 as usize], "repeated before 255 steps");
            seen[x.0 as usize] = true;
            x = x * Gf256(3);
        }
        assert_eq!(x, Gf256::ONE);
        assert!(!seen[0]);
    }

    #[test]
    fn inverse_of_zero_is_zero() {
        assert_eq!(Gf256::ZERO.inv(), Gf256::ZERO);
    }
}
