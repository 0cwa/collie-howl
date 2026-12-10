#!/bin/sh
# Run against an already-built binary: conformance/run.sh /path/to/collie-howl
set -eu
binary=${1:-target/debug/collie-howl}
binary=$(realpath "$binary")
exec python3 - "$binary" <<'PY'
import json, os, pathlib, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request

binary = sys.argv[1]
scratch_env = os.environ.get('HOWL_CONFORMANCE_TMP')
scratch = pathlib.Path(scratch_env) if scratch_env else None
if scratch is not None:
    scratch.mkdir(parents=True, exist_ok=True)
def command(*args):
    return subprocess.run([binary, *map(str, args)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

def request(url, data=None, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=2) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()

with tempfile.TemporaryDirectory(prefix='conformance-', dir=scratch) as tmp:
    root = pathlib.Path(tmp)
    keys = dict(line.split(': ', 1) for line in command('keygen').decode().splitlines())
    (root/'identity').write_text(keys['identity'] + '\n')
    (root/'token').write_text('conformance-token\n')
    original = bytes(range(256)) * 17 + b'\x00\xff\nconformance\n'
    (root/'input').write_bytes(original)
    command('seal', '--recipient', keys['recipient'], '--input', root/'input', '--output', root/'sealed')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    url = f'http://127.0.0.1:{port}'
    env = dict(os.environ, HOWL_ADMIN_TOKEN_FILE=str(root/'token'))
    server = subprocess.Popen([binary, 'serve', '--listen', f'127.0.0.1:{port}', '--data', str(root/'data')], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError('server exited: ' + server.stderr.read().decode())
            try:
                if request(url + '/healthz')[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(.05)
        else:
            raise RuntimeError('server did not become ready')
        status, body = request(url + '/v1/logs', (root/'sealed').read_bytes(), {'X-Howl-Key-Id': keys['key_id']})
        assert status == 201, (status, body)
        receipt = json.loads(body)
        log_id = receipt['id']
        assert abs(receipt['expires_at'] - time.time() - 14 * 86400) < 10
        assert request(url + '/v1/logs/' + log_id)[0] == 404
        assert request(url + '/v1/admin/logs/' + log_id)[0] == 401
        command('pull', '--url', url, '--id', log_id, '--token-file', root/'token', '--output', root/'pulled')
        assert (root/'pulled').read_bytes() == (root/'sealed').read_bytes()
        command('decrypt', '--identity-file', root/'identity', '--input', root/'pulled', '--output', root/'output')
        assert (root/'output').read_bytes() == original
        print('PASS: keygen, seal, upload, public rejection, authenticated pull, decrypt and byte comparison')
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
        server.stderr.close()
PY
