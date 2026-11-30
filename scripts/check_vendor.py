#!/usr/bin/env python3
"""Check vendor/pingora-core against the crates.io release it was copied from.

The vendored copy may differ from `pingora-core-0.9.0.crate` in exactly the two constants listed in
`PATCHES` (see vendor/pingora-core/XSHIELD-VENDOR.md). Every other file under `src/`, plus `Cargo.toml` and
`LICENSE`, must be byte-for-byte the upstream file, and no upstream `src/` file may be missing.

The release is read from the local cargo registry cache when it is there, otherwise downloaded from
static.crates.io. Without network and without a cached copy the check is skipped (exit 0, "SKIP") on a
developer machine and fails when CI is set.
"""
from __future__ import annotations

import hashlib
import io
import os
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / 'vendor' / 'pingora-core'
NAME = 'pingora-core-0.9.0'
SHA256 = '7fd4d1ddc6d6dbc1a97164ce13c301980c25c35422aab87b512c4c8b5123729b'
URL = f'https://static.crates.io/crates/pingora-core/{NAME}.crate'
NOTE = 'XSHIELD-VENDOR.md'
# Files kept from the release: `src/`, `Cargo.toml` and `LICENSE`.
KEPT_TOP = ('Cargo.toml', 'LICENSE')
OLD = 'BODY_BUF_LIMIT: usize = 1024 * 64;'
NEW = 'BODY_BUF_LIMIT: usize = 1024 * 1024 + 1024 * 64;'
PATCHES = {
    'src/protocols/http/v1/common.rs': (OLD, NEW),
    'src/protocols/http/v2/server.rs': (OLD, NEW),
}


def release() -> bytes | None:
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    for cached in sorted((home / 'registry' / 'cache').glob(f'*/{NAME}.crate')):
        data = cached.read_bytes()
        if hashlib.sha256(data).hexdigest() == SHA256:
            return data
    try:
        with urllib.request.urlopen(URL, timeout=60) as response:  # noqa: S310 - fixed https URL
            return response.read()
    except OSError:
        return None


def upstream_files(data: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            relative = member.name.removeprefix(f'{NAME}/')
            if relative.startswith('src/') or relative in KEPT_TOP:
                extracted = archive.extractfile(member)
                assert extracted is not None
                files[relative] = extracted.read()
    return files


def vendored_files() -> dict[str, bytes]:
    return {
        path.relative_to(VENDOR).as_posix(): path.read_bytes()
        for path in sorted(VENDOR.rglob('*'))
        if path.is_file() and path != VENDOR / NOTE
    }


def main() -> int:
    data = release()
    if data is None:
        if os.environ.get('CI'):
            print(f'FAIL {NAME}: cannot read or download the release to compare against', file=sys.stderr)
            return 1
        print(f'SKIP {NAME}: no cached release and no network; the vendor diff was not checked')
        return 0
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        print(f'FAIL {NAME}: release SHA-256 {digest} is not {SHA256}', file=sys.stderr)
        return 1
    expected = upstream_files(data)
    for relative, (old, new) in PATCHES.items():
        text = expected[relative].decode('utf-8')
        if text.count(old) != 1:
            print(f'FAIL {relative}: expected exactly one `{old}` in the release', file=sys.stderr)
            return 1
        expected[relative] = text.replace(old, new).encode('utf-8')
    actual = vendored_files()
    problems = [f'missing {path}' for path in sorted(expected.keys() - actual.keys())]
    problems += [f'extra {path}' for path in sorted(actual.keys() - expected.keys())]
    problems += [
        f'differs from the release (beyond the two patched constants): {path}'
        for path in sorted(expected.keys() & actual.keys())
        if expected[path] != actual[path]
    ]
    if problems:
        print(f'FAIL vendor/pingora-core does not match {NAME} plus the two documented constants:', file=sys.stderr)
        for problem in problems:
            print(f'  {problem}', file=sys.stderr)
        return 1
    print(f'ok vendor/pingora-core = {NAME} + 2 constants ({len(actual)} files)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
