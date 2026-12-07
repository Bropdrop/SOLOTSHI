#!/usr/bin/env python3
"""Report descriptive lexical/behavioral counts, parse coverage and structural overlap."""
from collections import Counter, defaultdict
import json
from pathlib import Path

from stats_common import select_controls, write_json


def main():
    if not Path("reports/control_validation.json").exists():
        raise SystemExit("run control validation first")
    files = json.loads(Path(".cache/fingerprints.json").read_text())["files"]
    control_meta, _ = select_controls(json.loads(Path("evidence/controls.json").read_text()))
    validated = set(control_meta)
    project = {}
    examples = defaultdict(dict)
    controls = defaultdict(set)
    features = ("raw", "behavior", "clone", "dependence")
    for row in files:
        ident = row["artifact"]
        counts = project.setdefault(ident, {
            "files": 0, "coverage": Counter(), **{f: Counter() for f in features}
        })
        counts["files"] += 1
        counts["coverage"].update({k: v for k, v in row["coverage"].items() if type(v) is int})
        for family in features:
            counts[family].update(row["features"][family])
            for feature, n in row["features"][family].items():
                if n <= 0:
                    continue
                key = (family, feature)
                examples[key].setdefault(ident, {
                    "artifact": ident, "path": row["path"], "file_sha256": row["sha256"],
                    "lines": row["examples"][family][feature]
                })
                if ident in validated:
                    controls[key].add(control_meta[ident]["author"])
    first, second = "e4m201", "btc010"
    a, b = project[first], project[second]
    primary = {}
    authors = set(control_meta[i]["author"] for i in project if i in validated)
    for family in features:
        table = {}
        keys = set(a[family]) | set(b[family])
        if family in {"clone", "dependence"}:
            keys &= set(a[family]) & set(b[family])
        for key in sorted(keys):
            entry = {"counts": {i: project[i][family].get(key, 0) for i in (first, second)},
                     "control_authors_with_feature": sorted(controls[family, key]),
                     "examples": [examples[family, key][i] for i in (first, second)
                                  if i in examples[family, key]]}
            table[key] = entry
        primary[family] = table

    for counts in project.values():
        counts["distinct_whole_body_shapes"] = len(counts.pop("clone"))
    report = {
        "reference_authors": sorted(authors), "primary": primary, "projects": project,
        "units": "Raw lexical events across admitted files after masking. Behavior within parsed admitted functions except platform macro inventory. Anchors identify first encounter. See docs/fingerprints.md.",
        "clone_scope": "Only identical normalized body-shape digests. Counted with multiplicity in each target; a match need not implement the same computation.",
        "dependence_scope": "Same-block local def-use motifs. Sharing a motif does not establish interprocedural dependence or behavioral equivalence."
    }
    write_json("reports/descriptive.json", report)


if __name__ == "__main__":
    main()
