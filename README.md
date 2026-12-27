**A teaching toy: it must not protect anything. Not audited.**

# commitment-scheme

Pedersen commitments, batch opening/verification, and a salted hash commitment
to a polynomial, in Rust.

**Written for learning. Not audited. Do not protect real secrets with it.**

## Features

- **Pedersen commitments** — over Curve25519 (Ristretto), homomorphic
- **Polynomial commitments** — salted BLAKE3, opened by revealing the polynomial
- **Batch commitments** — commit and verify multiple values at once

Evaluation proofs for polynomials are **not supported**.

## Install

```toml
[dependencies]
si-commitment-scheme = "0.2"
curve25519-dalek = "4"
```

Or `cargo add si-commitment-scheme curve25519-dalek@4`.

## Usage

```rust
use curve25519_dalek::scalar::Scalar;
use si_commitment_scheme::{PedersenCommitment, PedersenParams, Polynomial, PolynomialCommitment};

let params = PedersenParams::default();
let value = Scalar::from(42u64);

let (commitment, opening) = PedersenCommitment::commit(&params, &value);
assert!(PedersenCommitment::verify(&params, &opening, &commitment));

let poly = Polynomial::new(vec![3, 2, 1]);
let (sealed, salt) = PolynomialCommitment::commit(&poly).unwrap();
assert!(sealed.verify(&poly, &salt));
```

## Examples

```sh
cargo run --example basic
cargo run --release --example thor_proving_ground
```

`basic` commits, opens, batch-verifies, adds commitments homomorphically, and
seals a polynomial. `thor_proving_ground` is the scale harness whose measured
output is recorded in [docs/THOR-PROVING-GROUND.md](docs/THOR-PROVING-GROUND.md).

## Version history

See [CHANGELOG.md](CHANGELOG.md). Releases: see crates.io.

## Related crates

- [si-homomorphic-hash](https://crates.io/crates/si-homomorphic-hash) — Teaching toy, must not protect anything: additive and multiset hashing over Ristretto
- [si-zero-knowledge](https://crates.io/crates/si-zero-knowledge) — Teaching toy, must not protect anything: Schnorr and DLEQ proofs, sigma transcripts, Fiat-Shamir

## License

MIT
