// Compile-verified copy of the CONTRACT.md example.
fn main() {
    use si_commitment_scheme::{PedersenCommitment, PedersenParams};
    let params = PedersenParams::default_params();
    let (commitment, opening) = PedersenCommitment::commit_u64(&params, 42);
    assert!(PedersenCommitment::verify(&params, &opening, &commitment));
}
