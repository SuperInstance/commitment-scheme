use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT as G, scalar::Scalar};
use si_commitment_scheme::PedersenParams;

/// The second generator of 0.1 had a public discrete logarithm.
#[test]
fn second_generator_is_hashed_to_the_curve() {
    let p = PedersenParams::default();
    let k = Scalar::from_bytes_mod_order(*blake3::hash(&G.compress().to_bytes()).as_bytes());
    assert_ne!(p.h, k * p.g);
    assert_ne!(p.h, p.g);
}
