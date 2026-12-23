# Collie Howl

Standalone write-only, end-to-end encrypted debug-log drop box and wire contract for Collie clients. Clients compress and seal logs locally with age X25519 before upload. The service stores ciphertext and provides no unauthenticated download route.

## Run

Set `HOWL_ADMIN_TOKEN_FILE` and optionally `HOWL_DATA`; run `collie-howl serve --listen 127.0.0.1:8080`. `--ttl` configures expiry seconds (default 14 days) and `--quota` limits the sum of ciphertext lengths plus a 16 KiB allowance per record for expiry files and filesystem overhead; at most 10,000 records are allowed. Actual disk use depends on the filesystem and may exceed this accounting, so use a filesystem quota for a hard disk-space limit. `collie-howl prune --data PATH` removes expired items. `/healthz` is a liveness endpoint.

## Wire contract

See [contracts/debug-log/v1](contracts/debug-log/v1/README.md) and [conformance](conformance/v1.md). Uploads use `POST /v1/logs`; management endpoints require the bearer token. The server validates age-v1 framing but never decrypts or serves ciphertext publicly.

## Conformance

Build with `cargo build`, then run `conformance/run.sh target/debug/collie-howl` (or pass the path to another built binary). The harness needs Python 3 and starts a temporary local server, uploads a sealed binary fixture, checks access controls, and verifies the decrypted bytes. Set `HOWL_CONFORMANCE_TMP` to choose its temporary directory.

The container runs as UID 65532; mount a data directory writable by that UID and set `HOWL_DATA` to its path. Mount a token file readable by UID 65532 and set `HOWL_ADMIN_TOKEN_FILE` to its path.

## Administration and deployment

`collie-howl keygen` prints an identity, recipient and key ID; protect the identity. Pull ciphertext with `collie-howl pull --url URL --id ID --token-file TOKEN_FILE --output log.age`, then decrypt it with `collie-howl decrypt --identity-file IDENTITY_FILE --input log.age --output log`. There is no `delete` CLI subcommand: use the authenticated deletion endpoint in the [wire contract](contracts/debug-log/v1/README.md). See [client integration](docs/CLIENT-INTEGRATION.md) for key distribution and rotation.

Build a local image with `docker build -f Containerfile -t collie-howl .`. Prebuilt 0cwa GHCR images are not published yet. CI builds the container locally on amd64 without publishing it; arm64 builds and reverse proxy or TLS termination setups are deployment-dependent and untested by CI.

Collie Howl is a standalone service for [collieim-android](https://github.com/0cwa/collieim-android) and [Collie-Desktop](https://github.com/0cwa/Collie-Desktop); it is not bundled by [Collie Pack](https://github.com/0cwa/collie-pack).

## Collie projects

- [collieim-android](https://github.com/0cwa/collieim-android) ([collie.im](https://collie.im), [F-Droid](https://repo.collie.im/))
- [Collie-Desktop](https://github.com/0cwa/Collie-Desktop)
- [collie-pack](https://github.com/0cwa/collie-pack)
- [colliesocket](https://github.com/0cwa/colliesocket)
- [collie-whistle](https://github.com/0cwa/collie-whistle)
- [collie-barkup](https://github.com/0cwa/collie-barkup)
- [Collieglot](https://github.com/0cwa/Collieglot)
- [SpeechDog](https://github.com/0cwa/SpeechDog)
- [collie-release-engineering](https://github.com/0cwa/collie-release-engineering)

## Community and contributing

Join [Matrix](https://matrix.to/#/#collieim:worldethicaldataforum.org), ask questions in [Discussions](https://github.com/0cwa/collieim-android/discussions), or submit [issues and pull requests](https://github.com/0cwa/collie-howl/issues). Report security issues through [private advisories](https://github.com/0cwa/collie-howl/security/advisories/new).

CI runs formatting, Clippy, tests and conformance. Run the same Cargo checks locally:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --bin collie-howl
sh conformance/run.sh target/debug/collie-howl
```

Collie Howl is a server and CLI with no UI translations or Weblate project. Help translate Collie IM Android on Hosted Weblate:

[![Translation status](https://hosted.weblate.org/widget/collie-im/svg-badge.svg)](https://hosted.weblate.org/engage/collie-im/?utm_source=widget)

Support Collie on [Liberapay](https://liberapay.com/Collie/) or [GitHub Sponsors](https://github.com/sponsors/0cwa).

## License

[AGPL-3.0-or-later](LICENSE).
