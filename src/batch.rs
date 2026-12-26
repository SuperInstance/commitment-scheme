//! Batch opening and verification of commitments.
//!
//! Open and verify multiple Pedersen commitments at once.

use crate::pedersen::{PedersenCommitment, PedersenOpening, PedersenParams};
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

/// A batch of commitment openings.
#[derive(Debug, Clone)]
pub struct BatchCommitment {
    /// Commitments in this batch.
    pub commitments: Vec<PedersenCommitment>,
    /// Openings for each commitment.
    pub openings: Vec<PedersenOpening>,
}

impl BatchCommitment {
    /// Create a batch of commitments to random values.
    pub fn commit_batch(params: &PedersenParams, values: &[Scalar]) -> Self {
        let mut commitments = Vec::with_capacity(values.len());
        let mut openings = Vec::with_capacity(values.len());
        for value in values {
            let (c, o) = PedersenCommitment::commit(params, value);
            commitments.push(c);
            openings.push(o);
        }
        BatchCommitment {
            commitments,
            openings,
        }
    }

    /// Create a batch of commitments to u64 values.
    pub fn commit_batch_u64(params: &PedersenParams, values: &[u64]) -> Self {
        let scalars: Vec<Scalar> = values.iter().map(|&v| Scalar::from(v)).collect();
        Self::commit_batch(params, &scalars)
    }

    /// Verify all openings. An empty batch proves nothing and gives `false`.
    pub fn verify_all(&self, params: &PedersenParams) -> bool {
        !self.commitments.is_empty()
            && self.commitments.len() == self.openings.len()
            && self
                .commitments
                .iter()
                .zip(&self.openings)
                .all(|(c, o)| PedersenCommitment::verify(params, o, c))
    }

    /// Number of commitments in the batch.
    pub fn len(&self) -> usize {
        self.commitments.len()
    }

    /// Whether the batch is empty.
    pub fn is_empty(&self) -> bool {
        self.commitments.is_empty()
    }

    /// One commitment and opening standing for the whole batch, weighted as
    /// in [`combine`]. `None` if the batch is empty or uneven.
    pub fn aggregate(&self) -> Option<(PedersenCommitment, PedersenOpening)> {
        if self.commitments.len() != self.openings.len() {
            return None;
        }
        let sum = combine(&self.commitments)?;
        let (mut value, mut randomness) = (Scalar::ZERO, Scalar::ZERO);
        for (w, o) in weights(&self.commitments).iter().zip(&self.openings) {
            value += w * o.value;
            randomness += w * o.randomness;
        }
        Some((sum, PedersenOpening { value, randomness }))
    }
}

/// Weights hashed from all the commitments, so a verifier can recompute them.
fn weights(commitments: &[PedersenCommitment]) -> Vec<Scalar> {
    let mut all = Sha512::new();
    all.update(b"si-commitment-scheme/batch/v1");
    all.update((commitments.len() as u64).to_le_bytes());
    for c in commitments {
        all.update(c.point.compress().as_bytes());
    }
    let seed = all.finalize();
    (0..commitments.len() as u64)
        .map(|i| {
            let mut wide = [0u8; 64];
            wide.copy_from_slice(
                &Sha512::new()
                    .chain_update(seed)
                    .chain_update(i.to_le_bytes())
                    .finalize(),
            );
            Scalar::from_bytes_mod_order_wide(&wide)
        })
        .collect()
}

/// The weighted sum of the commitments; `None` if there are none.
pub fn combine(commitments: &[PedersenCommitment]) -> Option<PedersenCommitment> {
    if commitments.is_empty() {
        return None;
    }
    let point: RistrettoPoint = weights(commitments)
        .iter()
        .zip(commitments)
        .map(|(w, c)| w * c.point)
        .sum();
    Some(PedersenCommitment {
        point,
        compressed: point.compress(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_commit_and_verify() {
        let params = PedersenParams::default();
        let batch = BatchCommitment::commit_batch_u64(&params, &[10, 20, 30, 40]);
        assert!(batch.verify_all(&params));
        assert_eq!(batch.len(), 4);
    }

    #[test]
    fn batch_single_commitment() {
        let params = PedersenParams::default();
        let batch = BatchCommitment::commit_batch_u64(&params, &[42]);
        assert!(batch.verify_all(&params));
        assert_eq!(batch.len(), 1);
    }

    #[test]
    fn batch_tampered_opening_fails() {
        let params = PedersenParams::default();
        let mut batch = BatchCommitment::commit_batch_u64(&params, &[10, 20, 30]);
        batch.openings[1].value = Scalar::from(999u64);
        assert!(!batch.verify_all(&params));
    }

    #[test]
    fn batch_aggregate_verifies() {
        let params = PedersenParams::default();
        let batch = BatchCommitment::commit_batch_u64(&params, &[10, 20, 30]);
        let (agg_comm, agg_open) = batch.aggregate().unwrap();
        assert_eq!(combine(&batch.commitments), Some(agg_comm.clone()));
        assert!(BatchCommitment::commit_batch_u64(&params, &[])
            .aggregate()
            .is_none());
        assert!(PedersenCommitment::verify(&params, &agg_open, &agg_comm));
    }
}
