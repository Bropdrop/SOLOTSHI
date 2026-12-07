#!/usr/bin/env python3
"""Recheck history-based exclusions, publisher byte checks and independent-program overlap."""
import argparse
import hashlib
import io
import itertools
import json
import re
import subprocess
import tarfile
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RPOW_ORIGINAL = "https://github.com/NakamotoInstitute/RPOW/releases/download/v1.2.0/rpow-1.2.0.tar.gz"
RPOW_HASH = "46c6a2d1fbc72035332926cc492971a981545bde28a4600620e836521da4850e"


def read_url(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args])


def audit_ranges(row, cache):
    audit = row["attribution_audit"]
    repo = cache / "control-history" / row["id"]
    revision = audit["revision"]
    if not (repo / ".git").exists():
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q")
    if subprocess.run(["git", "-C", repo, "cat-file", "-e", revision], stderr=subprocess.DEVNULL).returncode:
        ref = "HEAD" if row["id"] == "puzzles" else revision
        git(repo, "fetch", "--quiet", "--no-tags", audit["url"], ref)
    for full in row["include_globs"]:
        rel = full.split("/", 1)[1]
        raw = (cache / "src" / row["id"] / full).read_bytes()
        if git(repo, "show", f"{revision}:{rel}") != raw:
            raise ValueError(f"{full}: release differs from historical tree")
        rejected = []
        line_number = 0
        for line in git(repo, "blame", "--line-porcelain", revision, "--", rel).splitlines():
            if re.match(rb"^[0-9a-f]{40} ", line):
                commit = line[:40].decode()
            elif line.startswith(b"author "):
                author = line[7:].decode("utf-8", "replace")
            elif line.startswith(b"\t"):
                line_number += 1
                if commit not in audit["allowed_commits"] or author != audit["blame_author"]:
                    rejected.append(line_number)
        excluded = [line for first, last in row["exclude_ranges"][full] for line in range(first, last + 1)]
        if line_number != len(raw.splitlines()) or rejected != excluded:
            raise ValueError(f"{full}: attribution intervals differ")
    print(row["id"], len(row["include_globs"]), "members match historical tree and logged line intervals")


def check_publisher(rows, cache):
    for row in rows:
        data = (cache / "artifacts" / row["id"]).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != row["sha256"]:
            raise ValueError(f'{row["id"]}: local digest changed')
        for url in row["references"]:
            if not url.endswith(".dsc"):
                continue
            descriptor = read_url(url)
            # An unsigned comparison with a descriptor is an integrity cross-check.
            algorithm = next((alg for alg in ("sha256", "md5")
                              if hashlib.new(alg, data).hexdigest().encode() in descriptor), None)
            if not algorithm:
                raise ValueError(f'{row["id"]}: digest absent from Debian descriptor')
            print(row["id"], "Debian descriptor", algorithm)
        if row["id"] == "scrypt":
            msg = read_url("https://www.tarsnap.com/scrypt/scrypt-sigs-1.1.6.asc")
            if digest.encode() not in msg:
                raise ValueError("publisher's scrypt checksum differs")
            print("scrypt", "publisher SHA-256 matches")
        if row["id"] == "rpow":
            archive = read_url(RPOW_ORIGINAL)
            if hashlib.sha256(archive).hexdigest() != RPOW_HASH:
                raise ValueError("RPOW release digest differs")
            with tarfile.open(fileobj=io.BytesIO(archive)) as release:
                paths = {p.name.split("/", 1)[-1]: p for p in release if p.isfile()}
                for full in row["include_globs"]:
                    raw = (cache / "src" / row["id"] / full).read_bytes()
                    with release.extractfile(paths[full.split("/", 1)[1]]) as f:
                        if f.read() != raw:
                            raise ValueError(f"RPOW release differs at {full}")
            print("rpow", "recovered release matches all selected client members")


def overlap(row, cache):
    from extract_fingerprints import parser, span, walk

    bodies = defaultdict(list)
    for full in row["include_globs"]:
        raw = (cache / "src" / row["id"] / full).read_bytes()
        root = parser(row["language"]).parse(raw).root_node
        ranges = row.get("exclude_ranges", {}).get(full, [])
        for func in walk(root):
            if func.type != "function_definition" or func.has_error:
                continue
            first, last = span(func)
            if any(a <= last and b >= first for a, b in ranges):
                continue
            body = func.child_by_field_name("body")
            if body is None:
                continue
            tokens = [raw[n.start_byte:n.end_byte] for n in walk(body) if not n.children and n.type != "comment"]
            if len(tokens) >= 20:
                key = hashlib.sha256(b"\x00".join(tokens)).hexdigest()
                bodies[key].append((full, first, last))
    return bodies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache")
    parser.add_argument("--publishers", action="store_true", help="also fetch published source checks")
    parser.add_argument("--history", action="store_true", help="also fetch reference trees and rerun blame")
    args = parser.parse_args()
    rows = json.loads((ROOT / "evidence/controls.json").read_text())
    copies = {row["id"]: overlap(row, args.cache) for row in rows}
    for a, b in itertools.combinations(rows, 2):
        if a["author"] == b["author"]:
            left, right = copies[a["id"]], copies[b["id"]]
            matches = sorted(left.keys() & right.keys())
            print(a["id"], b["id"], "distinct bodies", len(left), len(right), "matches", len(matches))
            for key in matches:
                print(key, left[key], right[key])
    if args.publishers:
        check_publisher(rows, args.cache)
    if args.history:
        for row in rows:
            if "attribution_audit" in row:
                audit_ranges(row, args.cache)


if __name__ == "__main__":
    main()
