//! Scale harness for docs/THOR-PROVING-GROUND.md.
//!
//! Deterministic counts (every verification must pass); only timings vary
//! between machines. Run: `cargo run --release --example thor_proving_ground`

use si_commitment_scheme::{
    BatchCommitment, PedersenCommitment, PedersenParams, Polynomial, PolynomialCommitment,
};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let params = PedersenParams::default();
    println!("harness,si-commitment-scheme thor_proving_ground");

    // Single commit+verify throughput.
    let n = 5_000u64;
    let start = Instant::now();
    let mut verified = 0u64;
    for v in 0..n {
        let (c, o) = PedersenCommitment::commit_u64(&params, v);
        if PedersenCommitment::verify(&params, &o, &c) {
            verified += 1;
        }
        black_box(&c.compressed);
    }
    let secs = start.elapsed().as_secs_f64();
    assert_eq!(verified, n);
    println!(
        "single_commit_verify,count={n},verified={verified},seconds={secs:.4},per_sec={:.1}",
        n as f64 / secs
    );

    // Batch commit + verify_all + aggregate at increasing sizes.
    for size in [10usize, 100, 1_000] {
        let values: Vec<u64> = (0..size as u64).map(|i| i * 7 + 1).collect();
        let start = Instant::now();
        let batch = BatchCommitment::commit_batch_u64(&params, &values);
        assert!(batch.verify_all(&params));
        let (agg, agg_opening) = batch.aggregate().expect("non-empty");
        assert!(PedersenCommitment::verify(&params, &agg_opening, &agg));
        let secs = start.elapsed().as_secs_f64();
        println!("batch,size={size},verified={size},aggregate_verified=1,seconds={secs:.4},per_sec={:.1}", size as f64 / secs);
    }

    // Polynomial commitments at increasing degree; tampered copy must fail.
    for degree in [10usize, 100, 1_000] {
        let coeffs: Vec<u64> = (0..=degree as u64).map(|i| i % 97 + 1).collect();
        let poly = Polynomial::new(coeffs);
        let reps = 200u32;
        let start = Instant::now();
        let mut ok = 0u32;
        let mut rejected = 0u32;
        for _ in 0..reps {
            let (sealed, salt) = PolynomialCommitment::commit(&poly).expect("randomness");
            if sealed.verify(&poly, &salt) {
                ok += 1;
            }
            let mut bad = poly.clone();
            bad.coeffs[0] += 1;
            if !sealed.verify(&bad, &salt) {
                rejected += 1;
            }
        }
        let secs = start.elapsed().as_secs_f64();
        assert_eq!((ok, rejected), (reps, reps));
        println!("polynomial,degree={degree},reps={reps},verified={ok},tampered_rejected={rejected},seconds={secs:.4},per_sec={:.1}", reps as f64 / secs);
    }
    println!("all_counts_as_expected,true");
}
