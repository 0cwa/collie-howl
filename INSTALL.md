# Install Collie Howl

Use this guide to install Collie Howl (`collie-howl`) on Linux using `collie-howl init` (user service) or the bundled hardened system-wide systemd units.

For Docker Compose, rootless Podman Quadlet and HTTPS upload proxies, see the [deployment guide](deploy/README.md).

## Quick start (single-user systemd service)

If you have already installed the `collie-howl` binary on your `PATH`, you can initialize private directories, generate an admin token, write a hardened user unit, and start it in one command:

```sh
collie-howl init --systemd-user --enable
```

`init` creates `$XDG_CONFIG_HOME/collie-howl` (default `~/.config/collie-howl`) and `$XDG_DATA_HOME/collie-howl` (default `~/.local/share/collie-howl`) with mode `0700`, writes `admin.token` inside the config directory with mode `0600` (never overwriting an existing token or printing it to stdout/stderr), installs `~/.config/systemd/user/collie-howl.service`, reloads `systemd --user`, enables and starts the unit, and verifies `/healthz`.

## Install the binary

Run commands marked `#` as root and `$` as an unprivileged user.

### Option 1: Pre-built release tarball

Download the release archive for your architecture and its `SHA256SUMS` file from the [Collie Howl releases](https://github.com/0cwa/collie-howl/releases) page, verify the checksum, and install the binary. In a clean directory with just these two downloads, set the bundle name to match your version and architecture:

```console
$ sha256sum -c --ignore-missing SHA256SUMS
$ bundle=collie-howl-v1.0.0-linux-amd64
$ tar -xzf "$bundle.tar.gz"
$ cd "$bundle"
# install -m 0755 collie-howl /usr/local/bin/collie-howl
```

### Option 2: Build from source

Install [Rust and Cargo](https://www.rust-lang.org/tools/install) (with a C linker toolchain) and build with `--locked`:

```console
$ git clone https://github.com/0cwa/collie-howl.git
$ cd collie-howl
$ cargo build --release --locked
# install -m 0755 target/release/collie-howl /usr/local/bin/collie-howl
```

## System-wide systemd install

Requires **systemd 250 or newer** for `LoadCredentialEncrypted=`.

### 1. Create a dedicated service account

Create a locked system user without a home directory or interactive login shell:

```console
# useradd --system --no-create-home --shell /usr/sbin/nologin collie-howl
```

### 2. Install and start the systemd units

From the extracted release directory or the repository root, install the two bundled unit files, reload systemd, and enable the service:

```console
# install -m 0644 collie-howl.service collie-howl-init.service /etc/systemd/system/
# systemctl daemon-reload
# systemctl enable --now collie-howl.service
```

Check status with:

```console
# systemctl status collie-howl.service collie-howl-init.service
```

On first start, `collie-howl-init.service` generates a 256-bit random admin token and encrypts it with `systemd-creds` into `/etc/collie-howl/admin.token` (`0600` via `UMask=0077`). `collie-howl.service` decrypts it into the service credential directory (`%d/admin.token`) and runs as `collie-howl:collie-howl` with `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `NoNewPrivileges=yes`.

If you want to supply your own pre-existing plaintext token before starting the service, encrypt it into `/etc/collie-howl/admin.token` first:

```console
# install -d -m 0755 /etc/collie-howl
# systemd-creds encrypt --name=admin.token /path/to/plaintext.token /etc/collie-howl/admin.token
# chmod 0600 /etc/collie-howl/admin.token
```

## Permissions and directory layout

### User install (`collie-howl init`)

- Config directory (`~/.config/collie-howl`): mode `0700`, owned by the user.
- Data directory (`~/.local/share/collie-howl`): mode `0700`, owned by the user. Holds `.howl.lock`, `<id>.age`, and `<id>.expires`.
- Admin token file (`~/.config/collie-howl/admin.token`): mode `0600`, regular file with a single hard link, owned by the user.
- User systemd unit (`~/.config/systemd/user/collie-howl.service`): mode `0644`, created when `--systemd-user` is passed.

### System-wide systemd install

Requires **systemd 250 or newer** (`LoadCredentialEncrypted=`).

- `/etc/collie-howl`: mode `0755`, owned by `collie-howl-init.service` via `ConfigurationDirectory=collie-howl` (systemd warns if `/etc/collie-howl` is not `0755`).
- `/etc/collie-howl/admin.token`: `systemd-creds`-encrypted credential file, mode `0600`, owned by `root` (decrypted and passed to `collie-howl.service` as `%d/admin.token` via `LoadCredentialEncrypted=`).
- `/var/lib/collie-howl`: mode `0700`, owned by `collie-howl:collie-howl` (managed by `StateDirectory=collie-howl` and `StateDirectoryMode=0700`).

## Reverse proxy and TLS

By default both `collie-howl init` and `collie-howl.service` bind to `127.0.0.1:8080` (`HOWL_LISTEN=127.0.0.1:8080`). Terminate TLS in a reverse proxy (for example, Caddy or nginx) and forward requests to `127.0.0.1:8080`.

- Enforce an upload body limit at the proxy matching `--max-upload` / `HOWL_MAX_UPLOAD` (default 5 MiB).
- Collie Howl rate-limits `POST /v1/logs` by TCP peer IP (`ConnectInfo`). Behind a reverse proxy on loopback, all proxied requests share `127.0.0.1` as the peer address, so configure per-client rate limiting at the reverse proxy as well.
- Forward only `POST /v1/logs`. Keep `/healthz` and `/v1/admin/*` private as in the [proxy examples](deploy/README.md#https-uploads).

## Admin token backup and recovery

Back up `/etc/collie-howl/admin.token` (or `~/.config/collie-howl/admin.token` for user installs) alongside your `age` decryption identity.

To decrypt the system-wide token for a local pull, use a new private directory and pass the file to `--token-file`. Remove the plaintext after use.

```console
# umask 077
# private=$(mktemp -d /run/howl.XXXXXXXX)
# systemd-creds decrypt --name=admin.token /etc/collie-howl/admin.token "$private/admin.token"
```

Do not delete `admin.token` while `.age` files remain in the data directory: `collie-howl init` refuses to generate a fresh token if `.age` files already exist, and `collie-howl pull` requires the active token to authenticate to `/v1/admin/logs/{id}`.
