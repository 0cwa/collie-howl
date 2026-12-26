#!/usr/bin/env bash
# Exercise separate init and serve containers with private, persistent volumes.
set -euo pipefail
engine=${CONTAINER_ENGINE:-docker}
image=${1:?image required}
config=
data=
cid=
cleanup() {
    if [[ -n $cid ]]; then "$engine" rm -f "$cid" >/dev/null; fi
    if [[ -n $config ]]; then "$engine" volume rm "$config" >/dev/null; fi
    if [[ -n $data ]]; then "$engine" volume rm "$data" >/dev/null; fi
}
trap cleanup EXIT
[[ $("$engine" image inspect --format '{{.Config.User}}' "$image") == 65532:65532 ]]
config=$("$engine" volume create "howl-config-$(cat /proc/sys/kernel/random/uuid)")
data=$("$engine" volume create "howl-data-$(cat /proc/sys/kernel/random/uuid)")
opts=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges
      --cpus 1 --memory 256m --pids-limit 128 -v "$data:/data")
for phase in created kept; do
    "$engine" run --rm "${opts[@]}" --no-healthcheck -v "$config:/config" "$image" \
        init --config-dir /config --data-dir /data |
        python3 -c 'import json,sys; result=json.load(sys.stdin); print(result["created"], result["kept"]); sys.exit("token_file" not in result[sys.argv[1]])' "$phase"
done
cid=$("$engine" run -d "${opts[@]}" -v "$config:/config:ro" \
    -e HOWL_LISTEN=0.0.0.0:18080 -e HOWL_ADMIN_TOKEN_FILE=/config/admin.token "$image")
for _ in {1..30}; do
    if "$engine" exec "$cid" collie-howl healthcheck; then
        echo 'PASS: private init, repeat init, read-only config and healthcheck on port 18080'
        exit 0
    fi
    sleep 1
done
echo 'Container did not become healthy' >&2
exit 1
