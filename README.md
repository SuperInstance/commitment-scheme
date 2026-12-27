**A teaching toy: it must not protect anything. Not audited.**

# si-commitment-scheme

Pedersen commitments, batch opening/verification, and a salted hash
commitment to a polynomial, in Rust.

**Written for learning. Not audited. Do not protect real secrets with it.**

## The idea in one paragraph

A commitment scheme is a sealed envelope with two properties. *Hiding*: the
sealed envelope reveals nothing about the value inside. *Binding*: once
sealed, the committer cannot later claim a different value was inside — the
envelope opens to exactly one value. Commit now, reveal later, and the
reveal can be checked against the envelope everyone saw earlier. This crate
builds the envelope two ways: algebraically (Pedersen, over the Ristretto
group), which additionally lets envelopes be *added* without opening them,
and with a salted hash (for a polynomial), which is simpler and reveals
everything at opening time. Evaluation proofs for polynomials are **not
supported**.

## Mathematics: Pedersen commitments

Fix two generators `G, H` of the Ristretto group (prime order `l`, additive
notation) such that nobody knows the discrete logarithm of `H` to base `G`.
To commit to a value `v` (a scalar), choose a uniformly random blinding
factor `r` and publish

```text
C = r*G + v*H
```

The opening is the pair `(v, r)`; verification recomputes `r*G + v*H` and
compares with `C`.

**Why hiding is perfect.** For fixed `v`, as `r` ranges uniformly over
`Z/lZ`, `r*G` ranges uniformly over the group, so `C` is a uniform group
element regardless of `v`. Even an unbounded adversary learns nothing from
`C` alone — this is information-theoretic, not an assumption.

**Why binding is computational.** Suppose the committer could open `C` two
ways: `r*G + v*H = r'*G + v'*H` with `v != v'`. Rearranging,
`(r - r')*G = (v' - v)*H`, so `H = ((r - r')/(v' - v))*G` — a discrete
logarithm of `H` to base `G`, which was assumed unknown. Binding therefore
rests entirely on how `H` was generated. Here the default `H` is
hash-to-group of the fixed string `"si-commitment-scheme/pedersen/H/v1"`
(SHA-512 into `from_uniform_bytes`), so nobody is expected to know its
discrete log — but "expected" is doing real work in that sentence, and
`PedersenParams::new(g, h)` lets you supply generators for which binding may
not hold at all.

**Homomorphism.** Commitments add:
`(r1*G + v1*H) + (r2*G + v2*H) = (r1 + r2)*G + (v1 + v2)*H`, a commitment to
`v1 + v2` with blinding `r1 + r2`. You can total sealed bids without
unsealing any of them. `PedersenCommitment::add` is exactly this, and the
identity commitment (`identity()`) commits to `0` with blinding `0` — note
that one is *not* hiding, since its opening is public knowledge.

### Worked example

Commit to `10` with blinding `r1` and to `20` with blinding `r2`. The sum
of the two commitment points is a commitment to `30` opening with
`(30, r1 + r2)`. No other total can be opened from that sum unless the
discrete-log assumption above fails.

## Mathematics: batch aggregation

`BatchCommitment` holds many commitments with their openings;
`verify_all` checks each one (an empty or uneven batch is `false`, never a
vacuous pass). `combine`/`aggregate` form a *weighted* sum
`sum_i w_i * C_i`, where the weights `w_i` are hashed from all the
commitments together (SHA-512 over a domain string, the count, and every
compressed point, then per-index wide reduction). Hashing the weights from
the commitments means a verifier can recompute them, and a prover cannot
choose weights after the fact to cancel errors between entries — the usual
reason batch verification randomises. The aggregate opening is the same
weighted sum of values and blindings, and it verifies against the aggregate
commitment by the homomorphism above.

## Mathematics: salted hash commitment to a polynomial

A polynomial here is just coefficients `c_0, ..., c_n` over `u64`, lowest
degree first, evaluated by Horner's rule with checked arithmetic
(`evaluate` returns `None` on overflow rather than wrapping). The
commitment is

```text
C = BLAKE3-derive-key("si-commitment-scheme 0.2 polynomial",
                      salt || len(coeffs) as u64-LE || coeffs as u64-LE)
```

with a fresh 32-byte random salt. The length prefix makes trailing zero
coefficients significant: `[1, 2, 3]` and `[1, 2, 3, 0]` commit differently.
Opening reveals the whole polynomial and the salt; verification rehashes.
Hiding rests on the salt's entropy (keep it secret until opening — without
it, low-entropy polynomials can be guessed and checked), and binding rests
on BLAKE3 collision resistance. There is no way to prove an evaluation
`p(x) = y` without revealing `p`; that is a different, harder construction
(KZG, IPA, ...) and is not supported here.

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

// Homomorphic addition: the sum commits to the sum of the values.
let (c1, _o1) = PedersenCommitment::commit_u64(&params, 10);
let (c2, _o2) = PedersenCommitment::commit_u64(&params, 20);
let _c_sum = c1.add(&c2); // opens to 30 with the summed blindings

let poly = Polynomial::new(vec![3, 2, 1]); // 3 + 2x + x^2
assert_eq!(poly.evaluate(2), Some(11));
let (sealed, salt) = PolynomialCommitment::commit(&poly).unwrap();
assert!(sealed.verify(&poly, &salt));
```

## API

| Type | Meaning | Key operations |
|---|---|---|
| `PedersenParams` | Generators `(G, H)` | `default()` / `default_params()`, `new(g, h)` |
| `PedersenCommitment` | Point `C = r*G + v*H` plus its compressed form | `commit`, `commit_with_randomness`, `commit_u64`, `verify`, `add`, `identity` |
| `PedersenOpening` | Secret `(value, randomness)`; `Debug` prints neither | fields are public — guard them yourself |
| `BatchCommitment` | Vec of commitments + openings | `commit_batch`, `commit_batch_u64`, `verify_all`, `aggregate`; free function `combine` in `batch` module |
| `Polynomial` | `u64` coefficients, low degree first | `new`, `zero`, `evaluate -> Option<u64>`, `degree`, `len` |
| `PolynomialCommitment` | 32-byte BLAKE3 digest | `commit -> Result<(Self, salt), RandomnessError>`, `verify(poly, salt)` |

Verification also checks the stored compressed form matches the point, so a
commitment whose two representations disagree does not verify.

## Complexity

Pedersen commit/verify is two scalar multiplications: `O(1)`. Batch
verification and aggregation are `O(n)` in the number of commitments.
Polynomial commitment/verification hashes `O(n)` coefficients; evaluation is
`O(n)` checked multiplications (Horner), no exponentiation.

## Limits and failure modes

- **Teaching toy**: not audited, no test vectors. Do not protect real
  secrets with it.
- Binding depends on nobody knowing `log_G(H)`. Custom parameters via
  `PedersenParams::new` can silently destroy binding (e.g. `h = 7*G`).
- The opening *is* the secret. `PedersenOpening`'s fields are public and
  there is no zeroisation; whoever holds `(v, r)` can open, forever.
- `commit_with_randomness` with a reused or predictable `r` destroys hiding
  for low-entropy values: guess `v`, recompute, compare.
- The polynomial commitment hides only as well as its salt is kept secret,
  and opening reveals the entire polynomial. No evaluation proofs.
- Values are scalars modulo `l`; committing to `v` and `v + l` is the same
  commitment. Range ("the value is between 0 and 2^64") is not proven by
  anything here.

## Examples and measured numbers

```sh
cargo run --example basic
cargo run --release --example thor_proving_ground
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

`basic` commits, opens, batch-verifies, adds commitments homomorphically,
and seals a polynomial. `thor_proving_ground` is the scale harness whose
measured output is recorded in
[docs/THOR-PROVING-GROUND.md](docs/THOR-PROVING-GROUND.md).

## References

- Pedersen, T. P. "Non-Interactive and Information-Theoretic Secure
  Verifiable Secret Sharing." CRYPTO 1991.
- RFC 9496, "The ristretto255 and decaf448 Groups."
- BLAKE3 specification, "derive key" mode (domain-separated hashing).

## Version history

See [CHANGELOG.md](CHANGELOG.md). Releases: see crates.io.

## Related crates

- [si-homomorphic-hash](https://crates.io/crates/si-homomorphic-hash) — Teaching toy, must not protect anything: additive and multiset hashing over Ristretto
- [si-zero-knowledge](https://crates.io/crates/si-zero-knowledge) — Teaching toy, must not protect anything: Schnorr and DLEQ proofs, sigma transcripts, Fiat-Shamir

## License

MIT
