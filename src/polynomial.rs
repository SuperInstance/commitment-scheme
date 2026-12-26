//! A salted hash commitment to a polynomial.
//!
//! The commitment is opened by revealing the whole polynomial and the salt.
//! Proving a single evaluation without revealing the polynomial is **not
//! supported**.

use rand::rngs::OsRng;
use rand::RngCore;
use std::fmt;

/// A polynomial over `u64`, coefficients from the lowest degree up.
#[derive(Debug, Clone, PartialEq)]
pub struct Polynomial {
    /// Coefficients from lowest degree to highest.
    pub coeffs: Vec<u64>,
}

impl Polynomial {
    /// Create a polynomial from coefficients.
    pub fn new(coeffs: Vec<u64>) -> Self {
        Self { coeffs }
    }

    /// The zero polynomial.
    pub fn zero() -> Self {
        Self { coeffs: vec![0] }
    }

    /// The value at `x`, or `None` if it does not fit in a `u64`.
    pub fn evaluate(&self, x: u64) -> Option<u64> {
        // Horner's rule. Terms are not negative, so no overflow on the way
        // can be undone later.
        self.coeffs
            .iter()
            .rev()
            .try_fold(0u64, |acc, &c| acc.checked_mul(x)?.checked_add(c))
    }

    /// Degree of the polynomial.
    pub fn degree(&self) -> usize {
        self.coeffs.iter().rposition(|&c| c != 0).unwrap_or(0)
    }

    /// Number of coefficients.
    pub fn len(&self) -> usize {
        self.coeffs.len()
    }

    /// Whether there are no coefficients.
    pub fn is_empty(&self) -> bool {
        self.coeffs.is_empty()
    }
}

/// The operating system gave no random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomnessError;

impl fmt::Display for RandomnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no randomness from the operating system")
    }
}

impl std::error::Error for RandomnessError {}

/// A BLAKE3 commitment to a polynomial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolynomialCommitment {
    /// The commitment hash.
    pub hash: [u8; 32],
}

fn digest(poly: &Polynomial, salt: &[u8; 32]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_derive_key("si-commitment-scheme 0.2 polynomial");
    hasher.update(salt);
    hasher.update(&(poly.coeffs.len() as u64).to_le_bytes());
    for coeff in &poly.coeffs {
        hasher.update(&coeff.to_le_bytes());
    }
    hasher.finalize()
}

impl PolynomialCommitment {
    /// Commit with a fresh random salt. Keep the salt secret until opening.
    pub fn commit(poly: &Polynomial) -> Result<(Self, [u8; 32]), RandomnessError> {
        let mut salt = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| RandomnessError)?;
        let hash = *digest(poly, &salt).as_bytes();
        Ok((Self { hash }, salt))
    }

    /// Whether `poly` and `salt` open this commitment.
    pub fn verify(&self, poly: &Polynomial, salt: &[u8; 32]) -> bool {
        // blake3::Hash equality runs in constant time.
        digest(poly, salt) == blake3::Hash::from(self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluation() {
        // p(x) = 3 + 2x + x^2
        let poly = Polynomial::new(vec![3, 2, 1]);
        for x in 0..100 {
            assert_eq!(poly.evaluate(x), Some(3 + 2 * x + x * x));
        }
        assert_eq!(poly.evaluate(u64::MAX), None);
        assert_eq!(poly.degree(), 2);
        assert_eq!(Polynomial::zero().degree(), 0);
    }

    #[test]
    fn commitment_opens_only_to_its_polynomial() {
        let poly = Polynomial::new(vec![1, 2, 3]);
        let (c, salt) = PolynomialCommitment::commit(&poly).unwrap();
        assert!(c.verify(&poly, &salt));
        assert!(!c.verify(&Polynomial::new(vec![3, 2, 1]), &salt));
        assert!(!c.verify(&Polynomial::new(vec![1, 2, 3, 0]), &salt));
        assert!(!c.verify(&poly, &[0; 32]));
        assert_ne!(PolynomialCommitment::commit(&poly).unwrap().0, c);
    }
}
