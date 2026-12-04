# Collie Howl

Standalone write-only, end-to-end encrypted debug-log drop box and wire contract for Collie clients. Clients compress and seal logs locally with age X25519 before upload. The service stores ciphertext and provides no unauthenticated download route.

## Run

Set `HOWL_ADMIN_TOKEN_FILE` and optionally `HOWL_DATA`; run `collie-howl serve --listen 127.0.0.1:8080`. `--ttl` configures expiry seconds (default 14 days) and `--quota` limits the sum of ciphertext lengths plus a 16 KiB allowance per record for expiry files and filesystem overhead; at most 10,000 records are allowed. Actual disk use depends on the filesystem and may exceed this accounting, so use a filesystem quota for a hard disk-space limit. `collie-howl prune --data PATH` removes expired items. `/healthz` is a liveness endpoint.

## Wire contract

See [contracts/debug-log/v1](contracts/debug-log/v1/README.md) and [conformance](conformance/v1.md). Uploads use `POST /v1/logs`; management endpoints require the bearer token. The server validates age-v1 framing but never decrypts or serves ciphertext publicly.

## Conformance

Build with `cargo build`, then run `conformance/run.sh target/debug/collie-howl` (or pass the path to another built binary). The harness needs Python 3 and starts a temporary local server, uploads a sealed binary fixture, checks access controls, and verifies the decrypted bytes. Set `HOWL_CONFORMANCE_TMP` to choose its temporary directory.

The container runs as UID 65532; mount a data directory writable by that UID and set `HOWL_DATA` to its path. Mount a token file readable by UID 65532 and set `HOWL_ADMIN_TOKEN_FILE` to its path.
