#!/usr/bin/env python3
"""Publish file custody and parser denominators without historical source text."""
import hashlib
from collections import Counter
from pathlib import Path
from stats_common import read_json, write_json


def main():
    path = Path(".cache/boundaries.json")
    rows = read_json(path)["files"]
    retained = {(r["artifact"], r["path"]): r for r in read_json(".cache/fingerprints.json")["files"]}
    targets = {r["id"] for r in read_json("evidence/targets.json") if r["corpus"]}
    summary, files = {}, []
    for row in rows:
        art = row["artifact"]
        counts = summary.setdefault(art, Counter())
        counts["candidate_members"] += 1
        counts["admitted_members"] += row["include"]
        key = art, row["path"]
        if row["include"] != (key in retained):
            raise ValueError(f"inconsistent admission of {key}")
        if row["include"] or art in targets:
            item = dict(row)
            if row["include"]:
                if row["sha256"] != retained[key]["sha256"]:
                    raise ValueError(f"member digest mismatch for {key}")
                item["coverage"] = retained[key]["coverage"]
            files.append(item)
    write_json("evidence/source-inventory.json", {
        "boundary_inventory_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "summary": summary, "files": files,
        "scope": "All target C/C++ candidate paths plus every admitted control file. Rebuild the complete exclusion inventory using build_boundaries.py."
    })


if __name__ == "__main__":
    main()
