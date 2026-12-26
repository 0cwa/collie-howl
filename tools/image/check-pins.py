#!/usr/bin/env python3
"""Check the committed OCI indexes and workflow pins without registry access."""
import hashlib
import json
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2]
pins = json.loads((root / "images/base-pins.json").read_text())
images = pins["images"]
actions = pins["actions"]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


for role, ref in images.items():
    raw = (root / f"images/registry-manifests/{role}.json").read_bytes()
    require(ref.endswith("@sha256:" + hashlib.sha256(raw).hexdigest()), f"{role}: wrong index digest")
    index = json.loads(raw)
    for arch in ("amd64", "arm64"):
        matches = [
            m["digest"] for m in index["manifests"]
            if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == arch
        ]
        require(len(matches) == 1 and re.fullmatch("sha256:[0-9a-f]{64}", matches[0]),
                f"{role}: expected one linux/{arch} manifest")

container = (root / "Containerfile").read_text()
bases = re.findall(r"^\s*FROM\s+(\S+)", container, re.I | re.M)
require(bases == [images["rust"], images["debian"]], "Containerfile base pin mismatch")

seen = set()
for file in (root / ".github/workflows").glob("*.y*ml"):
    workflow = file.read_text()
    for ref in re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", workflow, re.M):
        if ref.startswith("./"):
            continue
        name, _, commit = ref.partition("@")
        require(re.fullmatch("[0-9a-f]{40}", commit) and actions.get(name) == commit,
                f"{file.name}: unexpected action {ref}")
        seen.add(name)
    for version in re.findall(r"rustup (?:toolchain install|override set) (\S+)", workflow):
        require(version == pins["rust"], f"{file.name}: Rust version mismatch")
    for step in workflow.split("uses: docker/setup-buildx-action@")[1:]:
        block = step.split("\n      - ", 1)[0].splitlines()
        options = [line.strip() for line in block]
        require("version: " + pins["buildx"] in options, f"{file.name}: Buildx version mismatch")
        if "driver: docker" not in options:
            require("driver-opts: image=" + images["buildkit"] in options,
                    f"{file.name}: BuildKit pin mismatch")

require(seen == set(actions), "Unused workflow action pins")
print("PASS: base digests, Linux amd64/arm64 manifests, actions and tool versions")
