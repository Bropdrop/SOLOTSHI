#!/usr/bin/env python3
"""Fetch exact registered bytes and materialize ordinary source/document members."""
import argparse
import hashlib
import json

from pathlib import Path, PurePosixPath
import re

import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REGISTRIES = ("targets", "controls", "literature")
MEMBER_LIMIT = 32 * 1024 * 1024
TOTAL_LIMIT = 1024 * 1024 * 1024
TEXT_SUFFIXES = set(
    ".c .cpp .cc .cxx .c++ .h .hpp .hh .hxx .inc .inl .ipp .asm .s .txt .md .rst "
    ".html .htm .sdf .fbp .rc .vc .dsp .dsw .ms .json .csv .yaml .yml .tex .asc .sig .pdf".split()
)
TEXT_NAMES = {"readme", "licence", "license", "copying", "changelog", "changes",
              "authors", "news", "makefile", "copyright", "history", "credits"}


def make_manifest():
    artifacts = []
    for registry in REGISTRIES:
        rows = json.loads((ROOT / "evidence" / f"{registry}.json").read_text())
        for row in rows:
            artifacts.append(dict(row, registry=registry))
    ids = set()
    for a in artifacts:
        name = a["id"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or name in ids:
            raise ValueError(f"invalid or duplicate ID {name}")
        ids.add(name)
        if not re.fullmatch(r"[0-9a-f]{64}", a["sha256"]):
            raise ValueError(f"invalid SHA-256 for {name}")
    return {"schema": 1, "hash_algorithm": "sha256", "artifacts": artifacts}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def acquire(a, cache, offline=False):
    directory = cache / "artifacts"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / a["id"]
    if path.exists():
        if digest(path) != a["sha256"]:
            raise ValueError(f"cache hash mismatch: {a['id']}")
        return path
    if offline:
        raise FileNotFoundError(f"offline cache missing {a['id']}")
    errors = []
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        candidate = Path(tmp) / "download"
        for url in [a["url"], *a.get("mirrors", [])]:
            try:
                subprocess.run(["curl", "-fsSL", "--proto", "=https,http", "--proto-redir",
                                "=https,http", "--retry", "2", "--max-time", "240",
                                "--max-filesize", str(TOTAL_LIMIT), "-o", str(candidate), url],
                               check=True)
                actual = digest(candidate)
                if actual != a["sha256"]:
                    raise ValueError(f"expected {a['sha256']}, received {actual}")
                candidate.replace(path)
                return path
            except (ValueError, subprocess.CalledProcessError) as exc:
                errors.append(f"{url}: {exc}")
    raise ValueError("no identical copy of " + a["id"] + "\n" + "\n".join(errors))


def logical_name(name):
    name = name.replace("\\", "/")
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts or ":" in p.parts[0] or "\x00" in name:
        raise ValueError(f"unsafe archive path {name!r}")
    return p.as_posix()


def wanted(name):
    p = PurePosixPath(name)
    return p.suffix.lower() in TEXT_SUFFIXES or p.name.lower().split(".")[0] in TEXT_NAMES


def read_limited(stream, size):
    if size < 0 or size > MEMBER_LIMIT:
        raise ValueError(f"member exceeds size limit: {size}")
    data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError("inconsistent member size")
    return data


def members(path, fmt):
    if fmt == "zip":
        with zipfile.ZipFile(path) as ar:
            for entry in ar.infolist():
                if entry.is_dir() or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                name = logical_name(entry.filename)
                if wanted(name):
                    with ar.open(entry) as stream:
                        yield name, read_limited(stream, entry.file_size)
    elif fmt in {"tar", "tgz", "tar.gz", "tar.bz2", "tar.xz"}:
        with tarfile.open(path) as ar:
            for entry in ar:
                if not entry.isfile():
                    continue
                name = logical_name(entry.name)
                if wanted(name):
                    with ar.extractfile(entry) as stream:
                        yield name, read_limited(stream, entry.size)
    elif fmt == "rar":
        from read_rar import iter_members
        yield from iter_members(path)
    elif fmt == "plain":
        return
    else:
        raise ValueError(f"unknown archive format {fmt}")


def unpack(a, path, cache):
    parent = cache / "src"
    parent.mkdir(parents=True, exist_ok=True)
    destination = parent / a["id"]
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        tree = Path(tmp) / "contents"
        tree.mkdir()
        size = 0
        for member, data in members(path, a["format"]):
            name = logical_name(member)
            if not wanted(name):
                continue
            size += len(data)
            if len(data) > MEMBER_LIMIT or size > TOTAL_LIMIT:
                raise ValueError("extraction exceeds size limit")
            output = tree / name
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as file:
                file.write(data)
        if destination.exists():
            old = Path(tmp) / "previous"
            destination.rename(old)
            try:
                tree.rename(destination)
            except BaseException:
                old.rename(destination)
                raise
        else:
            tree.rename(destination)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, default=ROOT / ".cache")
    p.add_argument("--manifest", type=Path, default=ROOT / "evidence/manifest.json")
    p.add_argument("--build-manifest", action="store_true", help="combine reviewed source registries")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--ids", nargs="+")
    p.add_argument("--corpus-only", action="store_true")
    p.add_argument("--no-extract", action="store_true")
    args = p.parse_args()
    if args.build_manifest:
        args.manifest.write_text(json.dumps(make_manifest(), indent=2, ensure_ascii=False) + "\n")
        return
    data = json.loads(args.manifest.read_text())
    entries = data["artifacts"] if isinstance(data, dict) else data
    if args.ids:
        unknown = set(args.ids) - {a["id"] for a in entries}
        if unknown:
            p.error("unknown IDs: " + ", ".join(sorted(unknown)))
    for a in entries:
        if args.ids and a["id"] not in args.ids or args.corpus_only and not a["corpus"]:
            continue
        path = acquire(a, args.cache, args.offline)
        if not args.no_extract and a["format"] != "plain":
            unpack(a, path, args.cache)
        print(f"{a['id']} {a['sha256']}", flush=True)


if __name__ == "__main__":
    main()
