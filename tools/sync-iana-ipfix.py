#!/usr/bin/env python3
"""Check or update the vendored IANA IPFIX registries in data/iana/."""

import argparse
import hashlib
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

IANA_BASE_URL = "https://www.iana.org/assignments/ipfix/"
DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "iana"
REGISTRIES = {
    "ipfix-information-elements.csv": b"ElementID,Name,",
    "ipfix-information-element-data-types.csv": b"Value,Description,",
    "ipfix-information-element-semantics.csv": b"Value,Description,",
}


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def fetch_registry(url, prefix):
    request = urllib.request.Request(
        url, headers={"User-Agent": "rust-netflow-analyzer IANA registry sync"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read()
    if not data.startswith(prefix):
        raise ValueError(f"{url} is not the expected IANA CSV")
    return data


def replace_file(path, data):
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp_file:
            temp_file.write(data)
            temp_path = Path(temp_file.name)
        if path.exists():
            shutil.copymode(path, temp_path)
        else:
            umask = os.umask(0)
            os.umask(umask)
            temp_path.chmod(0o666 & ~umask)
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--check", action="store_true", help="fail if a vendored registry differs from IANA"
    )
    action.add_argument(
        "--update", action="store_true", help="replace the vendored registries with IANA data"
    )
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--base-url", default=IANA_BASE_URL)
    return parser.parse_args()


def main():
    args = parse_args()
    remotes = {}
    for name, prefix in REGISTRIES.items():
        try:
            remotes[name] = fetch_registry(args.base_url + name, prefix)
        except (OSError, urllib.error.URLError, ValueError) as exc:
            print(f"Failed to fetch {name}: {exc}", file=sys.stderr)
            return 2

    stale = []
    for name, remote in remotes.items():
        path = args.data_dir / name
        local = path.read_bytes() if path.exists() else b""
        if local == remote:
            print(f"{name} is up to date: {checksum(local)}")
            continue
        print(f"{name}: vendored {checksum(local)}, IANA {checksum(remote)}", file=sys.stderr)
        stale.append(name)
        if args.update:
            replace_file(path, remote)
            print(f"Updated {path}")

    if stale and args.check:
        print(
            "Vendored IANA registries are stale; run `make iana-update`", file=sys.stderr
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
