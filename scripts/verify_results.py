#!/usr/bin/env python3
"""Verify registered corpus metadata, ledger citations and checked-in result digests."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from acquire_sources import ROOT, digest, logical_name, make_manifest


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(name):
    return json.loads((ROOT / name).read_text())


def measured_files():
    return sorted(
        [p for p in (ROOT / "reports").glob("*") if p.suffix in {".json", ".svg"}] +
        list((ROOT / "evidence").glob("*.json"))
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="also rehash cited local source members")
    args = parser.parse_args()
    manifest = read("evidence/manifest.json")
    require(manifest == make_manifest(), "manifest differs from registered acquisitions")
    by_id = {x["id"]: x for x in manifest["artifacts"]}
    for art in by_id.values():
        require(art["url"].startswith(("http://", "https://")), f"missing retrieval URL for {art['id']}")
        require(art.get("license"), f"missing license information for {art['id']}")
    inventory = read("evidence/source-inventory.json")
    indexed = {(r["artifact"], r["path"]): r for r in inventory["files"]}
    ledger = read("evidence/findings.json")["findings"]
    require(len({r["id"] for r in ledger}) == len(ledger), "duplicate evidence IDs")
    allowed = {"inconclusive", "supporting common authorship", "contradicting common authorship",
               "shared historical programming convention", "invalid or contaminated evidence"}
    verified = {}
    for i, row in enumerate(ledger, 1):
        require(row["rank"] == i and row["classification"].lower() in allowed, f"bad evidence rank or class {row['id']}")
        for key in ("control_frequency", "alternative_explanations", "strength", "observation", "reproduce"):
            require(bool(row[key]), f"missing {key} in {row['id']}")
        for src in row["sources"]:
            art = by_id[src["artifact"]]
            path = logical_name(src["path"])
            key = (art["id"], path)
            require(src["artifact_sha256"] == art["sha256"], f"artifact hash mismatch: {key}")
            require(bool(re.fullmatch("[0-9a-f]{64}", src["file_sha256"])), f"bad member hash: {key}")
            a, b = src["lines"]
            require(1 <= a <= b, f"invalid line range: {key}")
            if key in indexed:
                require(src["file_sha256"] == indexed[key]["sha256"], f"inventory hash mismatch: {key}")
            if args.local:
                if key not in verified:
                    member = ROOT / ".cache/src" / art["id"] / path
                    data = member.read_bytes()
                    verified[key] = hashlib.sha256(data).hexdigest(), len(data.splitlines())
                h, lines = verified[key]
                require(h == src["file_sha256"] and b <= lines, f"source mismatch: {key}, {a}–{b}")
    check = {}
    for line in (ROOT / "evidence/measurements.sha256").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        check[name] = checksum
    current = {str(p.relative_to(ROOT)): digest(p) for p in measured_files()}
    require(current == check, "measurements differ: " + str([k for k in current.keys() | check.keys() if current.get(k) != check.get(k)]))
    control = read("reports/control_validation.json")
    comparisons = read("reports/comparisons.json")
    require(control["control_input_sha256"] == comparisons["control_input_sha256"], "validation/control input mismatch")
    require(len(comparisons["target_pairs"]) == 6, "expected six release comparisons")
    print(f"Verified {len(by_id)} artifact registrations, {len(ledger)} ranked findings and {len(check)} evidence/result checksums.")


if __name__ == "__main__":
    main()
