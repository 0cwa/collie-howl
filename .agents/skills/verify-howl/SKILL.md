---
name: verify-howl
description: Run local verification checks for 0cwa/collie-howl (fmt, strict clippy, unit tests, live binary conformance suite, and container build).
---

# Verify `collie-howl`

## Prerequisites
- Rust toolchain with `rustfmt` and `clippy` (use rustup toolchain in `~/.cargo/bin`; unset `RUSTC_WRAPPER` if `sccache` conflicts).
- `sh` + `curl` for `conformance/run.sh`.

## Fast inner loop
```sh
cargo test --locked --all-targets <test_name>
```

## Full local verification (matches `ci.yml`)
```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --bin collie-howl
sh conformance/run.sh target/debug/collie-howl
```

## Repro-first and incident-to-check discipline
- Write a failing unit or conformance test before fixing a bug (server must remain write-only for unauthenticated clients, never parse/decrypt uploaded blobs, and never log tokens or request bodies).
- Any test run that collects 0 tests is a failure.
- Update this skill in the same PR when build, test, or conformance commands change.
