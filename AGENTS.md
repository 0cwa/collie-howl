# Collie Howl agent notes

- Keep the binary standalone; do not add runtime dependencies on other Collie repositories.
- The server is strictly write-only for unauthenticated clients: never parse, decrypt, or publicly serve uploaded ciphertext blobs.
- Never log authorization headers, admin tokens, client IP addresses beyond ephemeral rate-limit buckets, or uploaded request bodies.
- Store ciphertext blobs under the configured data directory with atomic writes, strict size caps, and automatic TTL expiration.
- Use `agent-heavy --` for builds and full test runs, with a persistent shared Cargo target directory.
- A test run that collected 0 tests failed.
- Checks (matching `.github/workflows/ci.yml`):
  - `python3 tools/image/check-pins.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --all-targets -- -D warnings`
  - `cargo test --locked --all-targets`
  - `cargo build --locked --bin collie-howl`
  - `sh conformance/run.sh target/debug/collie-howl`
- This repo is public. Name only projects with a public repo, or Collie Pack, and describe anything else generically ("the push provider", "the distributor").
