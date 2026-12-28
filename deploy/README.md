# Deploy Collie Howl

Choose one method per host. Run these commands from the repository root. For a native systemd service, see [INSTALL.md](../INSTALL.md).

Both examples use the [Containerfile](../Containerfile) image. Init runs without a network and creates a private admin token in a named volume. Repeating init keeps the token. Both containers run as 65532:65532 with a read-only root filesystem, all capabilities dropped and no new privileges. The server mounts `/config` read-only and writes ciphertext to `/data`. Keep both volumes together across upgrades. Back them up securely with the server stopped. Losing the token while logs remain prevents automatic reinitialization.

## Docker Compose

Use Docker Engine 28.0.0 or newer with Docker Compose that supports `service_completed_successfully`. On [older engines](https://docs.docker.com/engine/network/port-publishing/), other hosts on the same network segment can reach ports published to loopback. If the host uses firewalld, require [Docker Engine 28.3.3 or newer](https://docs.docker.com/engine/release-notes/28/#2833) because reloading firewalld on earlier versions can expose those ports to the local network.

Keep `IMAGE` exported for all Compose commands. To use the public v1.0.0 image for Linux amd64 or arm64, replace the first two commands below with `export IMAGE=ghcr.io/0cwa/collie-howl@sha256:19dcbfb395ac3a05de168af1210d4835d6fbde4d51b79336cde745e867957d49`.

```sh
export IMAGE=localhost/collie-howl:local
docker build -f Containerfile -t "$IMAGE" .
docker compose -f deploy/compose.yml config
docker compose -f deploy/compose.yml up -d
docker compose -f deploy/compose.yml ps -a
curl -fsS http://127.0.0.1:8080/healthz
```

Expect init to exit with status 0 and howl to become healthy. Stop with `docker compose -f deploy/compose.yml down`. Omit `-v` to preserve the volumes. After rebuilding or changing the image, run `up -d` again.

## Rootless Podman with Quadlet

Use a regular account with rootless Podman 4.7 or newer and a systemd user manager. The volume units require [`VolumeName=`](https://docs.podman.io/en/v4.7.2/markdown/podman-systemd.unit.5.html#volume-units). The [Quadlet files](quadlet/) use a local image with pulling disabled. To change it, pre-pull the image and set the same `Image=` in both container files. Check for existing units with the same names before installing.

```sh
podman build --format docker -f Containerfile -t localhost/collie-howl:local .
units="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
mkdir -p "$units"
install -m 0644 deploy/quadlet/*.container deploy/quadlet/*.volume "$units/"
systemctl --user daemon-reload
systemctl --user start collie-howl.service
systemctl --user status collie-howl-init.service collie-howl.service
podman healthcheck run systemd-collie-howl
curl -fsS http://127.0.0.1:8080/healthz
```

Quadlet adds the service to the user manager's default target. For startup before login, ask the administrator to enable lingering for the account. To upgrade, stop both services, replace the image and units, then repeat the reload and start steps. Keep the `collie-howl-config` and `collie-howl-data` volumes.

## HTTPS uploads

The image listens on port 8080 inside its network namespace. Only the host loopback port is published. Keep the container network private. Use a dedicated hostname with a host-side [Caddy](reverse-proxy/Caddyfile.example) or [nginx](reverse-proxy/nginx.conf.example) proxy. Replace the hostname and, for nginx, the certificate paths. Validate the configuration before reloading.

Use a dedicated Caddy instance because the example suppresses HTTP error logs and reverse proxy logs for all sites. Even a warning about an incomplete response can include the client address. Keep access logging, `log_credentials` and `debug` disabled. Removing headers before forwarding a request does not remove them from the incoming request. Review global logging and any upstream proxies too.

Only `POST /v1/logs` is forwarded. Keep health checks and authenticated administration on loopback. Use a private tunnel for remote administration. Never put tokens in URLs or command arguments. For example, to pull a log from the Podman service, use the mounted token and redirect ciphertext to a new local file. The subshell refuses to overwrite an existing `log.age`:

```sh
(
  set -C
  podman exec systemd-collie-howl collie-howl pull --url http://127.0.0.1:8080 \
    --id "$LOG_ID" --token-file /config/admin.token --output /dev/stdout > log.age
)
```

Match the proxy body limit to `HOWL_MAX_UPLOAD` (default 5 MiB). By default, Howl rate-limits and caps concurrent uploads (2 in-flight per client) by the direct TCP peer and ignores `X-Forwarded-For`. When the proxy connects over loopback in the same network namespace and overwrites `X-Forwarded-For` from the client socket address (as in the [Caddy](reverse-proxy/Caddyfile.example) and [nginx](reverse-proxy/nginx.conf.example) examples), set `HOWL_TRUSTED_PROXY=loopback` (or `--trusted-proxy loopback`) for per-client rate limits and per-client concurrency slots, and keep edge access logging disabled. For bridged container port forwarding where Howl observes a non-loopback bridge peer address, leaving `HOWL_TRUSTED_PROXY` unset means all clients share one rate-limit bucket and the 2 concurrent backend upload slots even with edge rate limiting; to give each forwarded client its own rate-limit bucket and concurrency slots, connect the proxy over a private network and pass its explicit proxy address to `HOWL_TRUSTED_PROXY`. See the [wire contract](../contracts/debug-log/v1/README.md) for request headers and responses.
