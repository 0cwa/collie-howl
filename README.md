# Collie Howl

Standalone write-only, end-to-end encrypted debug-log drop box (`logs.collie.im`) and wire contract (`contracts/debug-log/v1`) for Collie Android and Collie Desktop.

Clients compress and seal debug logs locally using `age` (`X25519` + `ChaCha20-Poly1305`) to a pinned maintainer public key before upload, receiving a short opaque log ID (`collie-log-...`) safe to paste into public GitHub issues. The server never sees plaintext logs, serves no public downloads, enforces strict upload size/rate limits, and auto-expires blobs on a short TTL.
