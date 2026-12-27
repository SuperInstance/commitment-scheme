# Thor proving ground — si-commitment-scheme 0.2.0

Measured 2026-12-26 by running the shipped harness in release mode:

```sh
cargo run --release --example thor_proving_ground
```

Machines: **Thor** (Jetson AGX Thor, aarch64, 14 cores, rustc 1.100.1) and
**ProArt** (WSL2 x86_64, cargo 1.93.1) as cross-check. Every deterministic
count matched exactly between the two machines; only timings differ.
This crate is a teaching toy — these numbers measure throughput, not safety.

## Thor (aarch64)

| Workload | Count | Verified | Seconds | Per sec |
|---|---:|---:|---:|---:|
| Single Pedersen commit+verify | 5,000 | 5,000 | 0.9504 | 5,261 |
| Batch commit+verify_all+aggregate | 10 | 10 (+aggregate) | 0.0024 | 4,148 |
| Batch commit+verify_all+aggregate | 100 | 100 (+aggregate) | 0.0234 | 4,281 |
| Batch commit+verify_all+aggregate | 1,000 | 1,000 (+aggregate) | 0.2334 | 4,285 |
| Polynomial commit+verify, degree 10 | 200 | 200, 200 tampered rejected | 0.0003 | 645,299 |
| Polynomial commit+verify, degree 100 | 200 | 200, 200 tampered rejected | 0.0014 | 148,036 |
| Polynomial commit+verify, degree 1,000 | 200 | 200, 200 tampered rejected | 0.0117 | 17,091 |

## ProArt (x86_64) cross-check

| Workload | Count | Verified | Seconds | Per sec |
|---|---:|---:|---:|---:|
| Single Pedersen commit+verify | 5,000 | 5,000 | 1.0034 | 4,983 |
| Batch size 1,000 | 1,000 | 1,000 (+aggregate) | 0.2674 | 3,740 |
| Polynomial degree 1,000 | 200 | 200, 200 tampered rejected | 0.0185 | 10,784 |

Full test suite also passed on both machines (13 unit + 1 integration +
1 README doctest). Batch throughput is flat per commitment from size 10 to
1,000 — `verify_all` is linear with no per-batch overhead worth naming, and
the aggregate adds one extra verification for the whole batch.
