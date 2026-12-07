"""Describe the locked control panel's matching variables without reading similarity scores."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
from statistics import median
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from forensic002.validate import categories, verify_control_registry


LIBRARY_FAMILIES = {"libc": "c standard library", "libstdc++": "c++ standard library",
                    "gnu c++ runtime": "c++ standard library", "gtk+": "gtk"}


def library_families(values):
    return {LIBRARY_FAMILIES.get(label, label) for label in categories(values)}


def spread(values):
    return {"n": len(values), "min": min(values), "median": median(values), "max": max(values)} if values else {"n": 0}


def describe(registry, published):
    verify_control_registry(registry)
    if len({r["id"] for r in registry}) != len(registry):
        raise ValueError("duplicate control endpoint")
    if sorted(r["id"] for r in registry) != sorted(published["selected"]):
        raise ValueError("cached panel differs from selected endpoint list")
    endpoints = {}
    for r in sorted(registry, key=lambda x: x["id"]):
        key = r["id"]
        inv = published["inventory"][key]
        if (inv["author"], inv["year"], inv["language"], inv["artifact_sha256"]) != (
                r["author"], r["year"], r["language"], r["sha256"]):
            raise ValueError(f"mismatched panel metadata for {key}")
        endpoints[key] = {
            **{field: r[field] for field in ("author", "project", "domain", "year", "language",
                                              "date_evidence", "environment_evidence", "os", "compiler", "libraries")},
            "functions": inv["coverage"].get("functions", 0), "body_bytes": inv["coverage"].get("body_bytes", 0),
        }
    pairs = []
    early = sorted((r for r in registry if r["language"] == "c"), key=lambda r: r["id"])
    late = sorted((r for r in registry if r["language"] == "cpp"), key=lambda r: r["id"])
    for a, b in product(early, late):
        common = {field: sorted(categories(a[field]) & categories(b[field])) for field in ("os", "compiler", "libraries")}
        common["library_families"] = sorted(library_families(a["libraries"]) & library_families(b["libraries"]))
        gap = b["year"] - a["year"]
        met = bool(1995 <= a["year"] <= 2000 and 2005 <= b["year"] <= 2010 and 7 <= gap <= 13
                   and a["project"] != b["project"] and a["lineage"] != b["lineage"]
                   and categories(a["domain"]) and categories(b["domain"])
                   and not categories(a["domain"]) & categories(b["domain"]) and common["os"] and common["compiler"])
        ai, bi = a["id"], b["id"]
        pairs.append({"early": ai, "late": bi, "same_author": a["author"] == b["author"],
                      "satisfies_design_metadata": met, "publication_year_gap": gap, "shared_labels": common,
                      "early_functions": endpoints[ai]["functions"], "late_functions": endpoints[bi]["functions"],
                      "early_body_bytes": endpoints[ai]["body_bytes"], "late_body_bytes": endpoints[bi]["body_bytes"]})
    summary = {}
    for g, label in ((True, "same_author"), (False, "different_author")):
        group = [p for p in pairs if p["same_author"] == g and p["satisfies_design_metadata"]]
        summary[label] = {
            "metadata_matched_pairs": len(group),
            "publication_year_gap": spread([p["publication_year_gap"] for p in group]),
            "shared_library_label_count": spread([len(p["shared_labels"]["libraries"]) for p in group]),
            "pairs_with_any_library_family_in_common": sum(bool(p["shared_labels"]["library_families"]) for p in group),
            "pairs_with_any_named_library_in_common": sum(bool(p["shared_labels"]["libraries"]) for p in group),
            "shared_os_counts": dict(Counter(x for p in group for x in p["shared_labels"]["os"])),
            "shared_compiler_counts": dict(Counter(x for p in group for x in p["shared_labels"]["compiler"])),
        }
    return {
        "scope": "Post hoc metadata description of selected controls; no similarities or outcome-based selection.",
        "definitions": [
            "The crossed table includes all selected early-by-late pairs. Matching refers to published eligibility metadata only.",
            "Year is the registered publication or changeset year. Date evidence records when dated implementation and publication differ.",
            "Library families additionally apply the listed descriptive aliases. Record exact overlaps and approximate families separately. Runtime families do not guarantee identical library implementations.",
            "Shared labels use the registry's case-insensitive exact spelling. Different spellings/versions and incompletely documented dependencies can undercount overlap. Ubiquitous runtimes can inflate overlap.",
            "Build support records compatible compiler and OS families. Historical flags, actual workstation, compiler version and binary configuration are generally unknown.",
            "Source size measures admitted parsed function bodies. It is not the original program's total size. Crossed pairs reuse endpoints.",
        ],
        "library_family_aliases": LIBRARY_FAMILIES, "selected_endpoints": endpoints,
        "selected_endpoint_size": {
            lang: {field: spread([e[field] for e in endpoints.values() if e["language"] == lang])
                   for field in ("functions", "body_bytes")} for lang in ("c", "cpp")},
        "matched_summary": summary, "crossed_pairs": pairs,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--panel", type=Path, default=ROOT / ".cache/forensic002/panel.json")
    p.add_argument("--inventory", type=Path, default=ROOT / "forensic002/results/panel.json")
    p.add_argument("--output", type=Path, default=ROOT / "forensic002/results/confounds.json")
    args = p.parse_args()
    report = describe(json.loads(args.panel.read_text()), json.loads(args.inventory.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
