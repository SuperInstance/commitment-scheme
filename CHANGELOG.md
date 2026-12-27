# Changelog

## 0.2.2

Textbook documentation release: README rewritten to textbook standard (mathematics, worked examples, API, complexity, limits) verified against the source; no code or API changes.

## 0.2.1

Hardening release: version 0.2.0->0.2.1; README related-crates cross-links.

## 0.2.0

Rewritten to the textbook construction. Commitments made by 0.1 do not open.

- The second Pedersen generator is hashed to the curve.
- Polynomial commitments are salted and opened with the polynomial and salt;
  `create_eval_proof`, `verify_eval` and `EvalProof` are removed.
- `evaluate` returns `None` on overflow instead of wrapping.
- Batch weights are hashed from the commitments; an empty batch does not verify.
- `BindingVerifier` and `HidingVerifier` are removed: random trials cannot show
  either property.
- Licence: MIT.
