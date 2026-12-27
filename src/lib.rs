//! # si-commitment-scheme
//!
//! Pedersen commitments over Ristretto, batches of them, and a salted hash
//! commitment to a polynomial.
//!
//! Written for learning. It has not been audited. Do not protect real secrets
//! with it.

#![forbid(unsafe_code)]
pub mod batch;
pub mod pedersen;
pub mod polynomial;

pub use batch::BatchCommitment;
pub use pedersen::{PedersenCommitment, PedersenOpening, PedersenParams};
pub use polynomial::{Polynomial, PolynomialCommitment};

/// Runs the README examples as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
