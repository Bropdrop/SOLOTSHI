#!/usr/bin/env python3
"""Exploratory analysis of language strata and one-sided target header eligibility."""
from itertools import combinations
from pathlib import Path
from statistics import median

from stats_common import aggregate, mean_score, pair_scores, read_json, select_controls, write_json


def describe(values, point):
    return {"n": len(values), "min": min(values) if values else None,
            "median": median(values) if values else None, "max": max(values) if values else None,
            "rank_including_target": (1 + sum(v >= point for v in values)) if values else None}


def main():
    if not Path("reports/control_validation.json").exists():
        raise SystemExit("run control validation first")
    rows = read_json(".cache/fingerprints.json")["files"]
    controls, _ = select_controls(read_json("evidence/controls.json"))
    target = ("btc010", "e4m201")
    ids = set(controls) | set(target)
    results = {}
    for name, subset in (("all", rows), ("implementation_files_only",
                         [r for r in rows if Path(r["path"]).suffix.lower() in {".c", ".cc", ".cxx", ".cpp"}])):
        projects, missing = aggregate(subset, ids)
        scores = {pair: mean_score(s) for pair, s in pair_scores(projects).items()}
        point = scores.get(target)
        output = {"omitted": missing, "target_score": point}
        if point is not None:
            strata = {k: [] for k in ["all", "C/C", "C++/C++", "C/C++", "year_gap_within_three"]}
            for a, b in combinations(sorted(set(projects) & set(controls)), 2):
                if controls[a]["author"] == controls[b]["author"]:
                    continue
                languages = sorted(projects[i]["info"]["language"] for i in (a, b))
                key = {("c", "c"): "C/C", ("c", "cpp"): "C/C++", ("cpp", "cpp"): "C++/C++"}[tuple(languages)]
                value = scores[(a, b)]
                strata["all"].append(value)
                strata[key].append(value)
                if 7 <= abs(controls[a]["year"] - controls[b]["year"]) <= 13:
                    strata["year_gap_within_three"].append(value)
            output["negative_strata"] = {s: describe(vals, point) for s, vals in strata.items()}
            output["target_coverage"] = {i: projects[i]["info"] for i in target}
        results[name] = output
    write_json("reports/confounding.json", {"status": "exploratory; no new validation or calibrated decision threshold",
                                             "results": results})


if __name__ == "__main__":
    main()
