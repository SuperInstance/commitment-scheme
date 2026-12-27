//! Commit, open, batch-verify, add homomorphically, and seal a polynomial.
//!
//! Teaching toy only: not audited, must not protect anything real.

use curve25519_dalek::scalar::Scalar;
use si_commitment_scheme::{
    BatchCommitment, PedersenCommitment, PedersenParams, Polynomial, PolynomialCommitment,
};

fn main() {
    let params = PedersenParams::default();

    // Single Pedersen commitment: C = r*G + v*H, opened by (value, randomness).
    let (commitment, opening) = PedersenCommitment::commit(&params, &Scalar::from(42u64));
    assert!(PedersenCommitment::verify(&params, &opening, &commitment));
    println!("single commitment verified (value 42)");

    // Homomorphic addition: C(10) + C(20) opens as 30.
    let (c1, o1) = PedersenCommitment::commit_u64(&params, 10);
    let (c2, o2) = PedersenCommitment::commit_u64(&params, 20);
    let sum_opening = si_commitment_scheme::PedersenOpening {
        value: o1.value + o2.value,
        randomness: o1.randomness + o2.randomness,
    };
    assert!(PedersenCommitment::verify(
        &params,
        &sum_opening,
        &c1.add(&c2)
    ));
    println!("homomorphic sum verified (10 + 20 = 30)");

    // Batch: commit to many values, verify every opening, and verify the
    // single weighted aggregate commitment for the whole batch.
    let batch = BatchCommitment::commit_batch_u64(&params, &[10, 20, 30, 40]);
    assert!(batch.verify_all(&params));
    let (aggregate, aggregate_opening) = batch.aggregate().expect("non-empty batch");
    assert!(PedersenCommitment::verify(
        &params,
        &aggregate_opening,
        &aggregate
    ));
    println!("batch of {} verified, aggregate verified", batch.len());

    // Salted hash commitment to a polynomial, opened by revealing it + salt.
    let poly = Polynomial::new(vec![3, 2, 1]); // 3 + 2x + x^2
    assert_eq!(poly.evaluate(2), Some(11));
    let (sealed, salt) = PolynomialCommitment::commit(&poly).expect("randomness");
    assert!(sealed.verify(&poly, &salt));
    assert!(!sealed.verify(&Polynomial::new(vec![3, 2, 2]), &salt));
    println!("polynomial commitment verified; tampered polynomial rejected");
}
