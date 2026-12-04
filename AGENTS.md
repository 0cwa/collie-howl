# Collie Howl agent notes

- Keep the binary standalone; do not add runtime dependencies on other Collie repositories.
- The server is strictly write-only for unauthenticated clients: never parse, decrypt, or publicly serve uploaded ciphertext blobs.
- Never log authorization headers, admin tokens, client IP addresses beyond ephemeral rate-limit buckets, or uploaded request bodies.
- Store ciphertext blobs under the configured data directory with atomic writes, strict size caps, and automatic TTL expiration.
- Use `agent-heavy --` for builds and full test runs, with a persistent shared Cargo target directory.
- A test run that collected 0 tests failed.
