#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOMs for the release archives in a dist directory.

Usage:
    python3 scripts/make-sbom.py --dist dist --tool "Preflight Detect" --version 0.5.0

For every dist/*.tar.gz and dist/*.zip archive the script hashes each regular
file member (SHA-256 + size) and writes a deterministic CycloneDX 1.5 JSON SBOM
next to it as dist/<archive stem>.cdx.json. It never extracts archive members.
After writing the SBOMs it rewrites dist/checksums.txt so checksums cover every
archive and every SBOM.

Standard library only; Python 3.8+.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import posixpath
import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable

SBOM_TOOL_NAME = "preflight-detect-make-sbom"
SBOM_TOOL_VERSION = "1.0.0"
ARCHIVE_SUFFIXES = (".tar.gz", ".zip")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", default="dist", help="directory containing release archives (default: dist)")
    parser.add_argument("--tool", required=True, help="tool display name, e.g. 'Preflight Detect'")
    parser.add_argument("--version", required=True, help="release version without a leading 'v'")
    parser.add_argument("--timestamp", default="", help="RFC3339 timestamp for SBOM metadata (default: SOURCE_DATE_EPOCH or now)")
    return parser.parse_args(argv)


def resolve_timestamp(explicit: str) -> str:
    if explicit:
        return explicit
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch:
        return dt.datetime.fromtimestamp(int(epoch), tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def binary_names(tool: str) -> set[str]:
    """Derive the executable member basenames from the tool display name."""
    slug = re.sub(r"[^a-z0-9]+", "-", tool.strip().lower()).strip("-")
    return {slug, slug + ".exe"}


def clean_path(name: str) -> str:
    path = name.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def archive_stem(name: str) -> str:
    for suffix in ARCHIVE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    raise ValueError(f"unsupported archive name: {name}")


def read_members(archive: Path) -> list[tuple[str, bytes]]:
    """Return (path, data) for every regular file member; nothing is extracted."""
    members: list[tuple[str, bytes]] = []
    name = archive.name
    if name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                handle = tf.extractfile(member)
                if handle is None:
                    continue
                with handle:
                    members.append((clean_path(member.name), handle.read()))
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                # Skip Unix symlinks stored in the archive.
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                members.append((clean_path(info.filename), zf.read(info)))
    else:
        raise ValueError(f"unsupported archive: {archive}")
    return members


def build_components(archive: Path, members: Iterable[tuple[str, bytes]], executables: set[str], version: str) -> list[dict]:
    components = []
    for path, data in members:
        base = posixpath.basename(path) or path
        components.append(
            {
                "type": "application" if base in executables else "file",
                "name": base,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
                "properties": [
                    {"name": "archive", "value": archive.name},
                    {"name": "path", "value": path},
                    {"name": "size_bytes", "value": str(len(data))},
                ],
            }
        )
    return components


def write_sbom(archive: Path, out_path: Path, tool: str, version: str, timestamp: str, executables: set[str]) -> int:
    components = build_components(archive, read_members(archive), executables, version)
    components.sort(key=lambda c: (archive.name, component_property(c, "path")))
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": SBOM_TOOL_NAME, "version": SBOM_TOOL_VERSION}
                ]
            },
            "component": {"type": "application", "name": tool, "version": version},
        },
        "components": components,
    }
    out_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return len(components)


def component_property(component: dict, name: str) -> str:
    for prop in component.get("properties", []):
        if prop.get("name") == name:
            return str(prop.get("value", ""))
    return ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(dist: Path) -> list[str]:
    names: list[str] = []
    for path in sorted(dist.iterdir(), key=lambda p: p.name):
        if not path.is_file():
            continue
        if path.name.endswith(ARCHIVE_SUFFIXES + (".cdx.json",)):
            names.append(path.name)
    lines = [f"{sha256_file(dist / name)}  {name}\n" for name in names]
    with (dist / "checksums.txt").open("w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(lines)
    return names


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    dist = Path(args.dist)
    if not dist.is_dir():
        print(f"make-sbom: dist directory not found: {dist}", file=sys.stderr)
        return 1
    archives = sorted(
        (p for p in dist.iterdir() if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES)),
        key=lambda p: p.name,
    )
    if not archives:
        print(f"make-sbom: no .tar.gz or .zip archives found in {dist}", file=sys.stderr)
        return 1

    # Drop stale SBOMs from earlier runs so checksums only reference current artifacts.
    for old in dist.glob("*.cdx.json"):
        old.unlink()

    timestamp = resolve_timestamp(args.timestamp)
    executables = binary_names(args.tool)
    for archive in archives:
        out_path = dist / f"{archive_stem(archive.name)}.cdx.json"
        count = write_sbom(archive, out_path, args.tool, args.version, timestamp, executables)
        print(f"make-sbom: wrote {out_path} ({count} component(s))")

    names = write_checksums(dist)
    print(f"make-sbom: wrote {dist / 'checksums.txt'} ({len(names)} file(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
