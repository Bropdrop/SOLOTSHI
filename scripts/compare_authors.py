#!/usr/bin/env python3
"""Apply the frozen scoring rule only after validating control programs."""
import argparse
from collections import Counter
from itertools import combinations, product
import math
from pathlib import Path
from statistics import median

from stats_common import (FAMILIES, aggregate, config_hash, mean_score, pair_scores,
                          read_json, select_controls, write_json)


PRIMARY = ("e4m201", "btc010")
RELEASES = (("e4m200", "e4m201"), ("btc-nov08", "btc010", "btc013"))


def atoms(value):
    if isinstance(value, str):
        value = [value]
    return {str(v).strip().casefold() for v in (value or [])
            if v and str(v).casefold() not in {"unknown", "unspecified", "n/a"}}


def match_orientation(targets, controls, meta, projects):
    costs = {}
    strict = True
    for i, (target, ctrl) in enumerate(zip(targets, controls)):
        a, b = meta[target], meta[ctrl]
        sz_a, sz_b = projects[target]["info"], projects[ctrl]["info"]
        endpoint = {}
        endpoint["language"] = int(sz_a["language"] != sz_b["language"])
        for category in ("os", "compiler", "domain"):
            endpoint[category] = int(not atoms(a.get(category)).intersection(atoms(b.get(category))))
        if not a.get("year") or not b.get("year"):
            return None
        endpoint["year"] = abs(a["year"] - b["year"]) / 10
        endpoint["size"] = abs(math.log2(sz_a["bytes"] / sz_b["bytes"])) / 2
        costs["end_" + str(i + 1)] = endpoint
        strict &= all(endpoint[k] == 0 for k in ("language", "os", "compiler", "domain"))
        strict &= endpoint["size"] <= 1
    gap = lambda ids: abs(meta[ids[0]]["year"] - meta[ids[1]]["year"])
    gap_cost = abs(gap(targets) - gap(controls)) / 10
    total = math.fsum([gap_cost, *(math.fsum(end.values()) for end in costs.values())])
    return {"oriented_controls": list(controls), "distance": total, "strict": strict and gap_cost <= .3,
            "components": {**costs, "gap": gap_cost}}


def references(target, negatives, meta, projects):
    relaxed = []
    strict_ids = set()
    criteria = ("language", "gap", "size", "os", "compiler", "domain")
    marginal = dict.fromkeys(criteria, 0)
    cumulative = dict.fromkeys(criteria, 0)
    for ids in negatives:
        assignments = [m for o in (ids, ids[::-1])
                       if (m := match_orientation(target, o, meta, projects)) is not None]
        if not assignments:
            continue
        flags = []
        for m in assignments:
            c = m["components"]
            ends = (c["end_1"], c["end_2"])
            matches = {k: all(e[k] == 0 for e in ends) for k in ("language", "os", "compiler", "domain")}
            matches["gap"] = c["gap"] <= .3
            matches["size"] = all(e["size"] <= 1 for e in ends)
            flags.append(matches)
        for i, k in enumerate(criteria):
            marginal[k] += any(f[k] for f in flags)
            cumulative[k] += any(all(f[j] for j in criteria[:i+1]) for f in flags)
        if any(m["strict"] for m in assignments):
            strict_ids.add(ids)
        chosen = min(assignments, key=lambda m: (m["distance"], m["oriented_controls"]))
        relaxed.append((chosen["distance"], ids, chosen))
    return (sorted(strict_ids), [m for _, _, m in sorted(relaxed)[:5]],
            {"negative_total": len(negatives), "ordered_criteria": list(criteria),
             "any_orientation_marginal": marginal, "single_orientation_cumulative": cumulative})


def empirical_rank(score, values):
    return {"rank_descending": 1 + sum(s >= score for s in values) if values else None,
            "rank_denominator": len(values) + 1 if values else None, "negative_pairs": len(values),
            "min": min(values, default=None), "median": median(values) if values else None,
            "max": max(values, default=None)}


def describe_pair(key, scores):
    families = scores[tuple(sorted(key))]
    return {"artifacts": list(key), "score": mean_score(families), "families": families}


def pattern_screen(projects, authors):
    a, b = (projects[ident] for ident in PRIMARY)
    rows = []
    strict_rows = []
    tally = Counter()
    per_family = {}
    for fam in FAMILIES:
        x, y = (p["features"][fam] for p in (a, b))
        shared = x.keys() & y.keys()
        pools = {k for k in shared if min(x[k], y[k]) >= 2}
        control_freq = Counter()
        for author in set(authors.values()):
            present = set()
            for ident in authors:
                if authors[ident] == author:
                    present.update(pools.intersection(projects[ident]["features"][fam]))
            control_freq.update(present)
        file_freq = [{k: 0 for k in pools} for _ in range(2)]
        for idx, proj in enumerate((a, b)):
            for f in proj["files"]:
                for k in pools.intersection(f["features"][fam]):
                    file_freq[idx][k] += 1
        for k in pools:
            row = {"family": fam, "id": k, "control_authors_present": control_freq[k],
                   "target_counts": [x[k], y[k]], "target_file_counts": [ff[k] for ff in file_freq]}
            rows.append(row)
            if not control_freq[k] and min(row["target_file_counts"]) >= 2:
                strict_rows.append(row)
        per_family[fam] = {"distinct_shared": len(shared), "shared_at_least_twice": len(pools),
                           "shared_in_two_files_per_target": sum(
                               min(file_freq[0][k], file_freq[1][k]) >= 2 for k in pools),
                           "two_files_and_unseen": sum(r["family"] == fam for r in strict_rows)}
        tally.update(per_family[fam])
    def order(r):
        return r["control_authors_present"], -min(r["target_counts"]), r["family"], r["id"]
    def locate(row):
        fam, k = row["family"], row["id"]
        locations = {}
        for idx, proj in enumerate((a, b)):
            locations[PRIMARY[idx]] = [
                {"path": f["path"], "sha256": f["sha256"],
                 "lines": f.get("examples", {}).get(fam, {}).get(k)}
                for f in sorted(proj["files"], key=lambda f: f["path"]) if k in f["features"][fam]][:2]
        return {**row, "locations": locations}
    return {"counts": dict(tally), "counts_by_family": per_family, "control_authors": len(set(authors.values())),
            "exploratory_top_ten": [locate(r) for r in sorted(rows, key=order)[:10]],
            "two_file_unseen_candidates": [locate(r) for r in sorted(strict_rows, key=order)]}


def compare(files, controls, target_rows, validation):
    selected, om = select_controls(controls)
    control_projects, missing_ctrl = aggregate(files, selected)
    control_meta = {ident: selected[ident] for ident in control_projects}
    if validation.get("control_input_sha256") != config_hash(control_meta, control_projects):
        raise ValueError("Pass the output of validate_controls.py for these exact control inputs.")
    ids = {k for group in RELEASES for k in group}
    targets = {x["id"]: x for x in target_rows if x["id"] in ids}
    target_projects, missing = aggregate(files, ids)
    if set(target_projects) - targets.keys():
        raise ValueError("Missing provenance for a scored historical target")
    projects = {**control_projects, **target_projects}
    meta = {**control_meta, **targets}
    scores = pair_scores(projects)
    authors = {i: v["author"] for i, v in control_meta.items()}
    negatives = [ids for ids in combinations(sorted(control_projects), 2) if authors[ids[0]] != authors[ids[1]]]
    out = {"schema": 1, "control_input_sha256": validation["control_input_sha256"],
           "control_gate_passed": validation["gate"]["passes"], "primary_artifacts": list(PRIMARY),
           "omitted": {**om, **missing_ctrl, **missing}, "project_metadata": {}, "target_pairs": [],
           "within_lineage_checks": [], "target_to_control": {}, "primary_pattern_screen": None}
    for k, proj in projects.items():
        record = meta[k]
        out["project_metadata"][k] = {**{v: record.get(v) for v in ("year", "os", "compiler", "domain")},
                                      **proj["info"]}
    for target in product(*RELEASES):
        if not set(target) <= projects.keys():
            continue
        pair = describe_pair(target, scores)
        strict, relaxed, counts = references(target, negatives, meta, projects)
        pair["matching_coverage"] = counts
        pair["strict_pairs"] = [list(k) for k in strict]
        pair["nearest_five"] = relaxed
        refs = {"all_negative": negatives, "strict": strict,
                "nearest_five": [tuple(sorted(m["oriented_controls"])) for m in relaxed]}
        pair["comparisons"] = {}
        for drop in (None, *FAMILIES):
            value = mean_score(pair["families"], drop)
            label = "primary_score" if drop is None else "drop_" + drop
            pair["comparisons"][label] = {"score": value, **{
                group: empirical_rank(value, [mean_score(scores[k], drop) for k in keys])
                for group, keys in refs.items()}}
        for m in relaxed:
            m["score"] = mean_score(scores[tuple(sorted(m["oriented_controls"]))])
        pair["year_gap"] = abs(meta[target[0]]["year"] - meta[target[1]]["year"]) if all(
            meta[k].get("year") for k in target) else None
        out["target_pairs"].append(pair)
    for group in RELEASES:
        for ids in combinations(group, 2):
            if set(ids) <= projects.keys():
                out["within_lineage_checks"].append(describe_pair(ids, scores))
    for tid in target_projects:
        out["target_to_control"][tid] = sorted(
            (describe_pair((tid, cid), scores) for cid in control_projects),
            key=lambda row: (-row["score"], row["artifacts"]))
    if set(PRIMARY) <= projects.keys():
        out["primary_pattern_screen"] = pattern_screen(projects, authors)
    return out


def exploratory_scores(files, included, controls):
    """Separate exploratory summaries. The four frozen score families are untouched."""
    authors = {row["id"]: row["author"] for row in controls if row["id"] in included}
    targets = [i for group in RELEASES for i in group if i in included]
    report = {}
    for family in ("raw", "behavior"):
        projects = {i: {"features": {family: Counter()}} for i in included}
        for f in files:
            if f["artifact"] in projects:
                counts = projects[f["artifact"]]["features"][family]
                counts.update(f["features"].get(family, {}))
        for p in projects.values():
            # Do not let exposure totals masquerade as a style preference.
            for exposure in ("name.occurrence", "line.nonblank"):
                p["features"][family].pop(exposure, None)
        projects = {k: p for k, p in projects.items() if p["features"][family]}
        scores = pair_scores(projects, (family,))
        negatives = [s[family] for (a, b), s in scores.items()
                     if a in authors and b in authors and authors[a] != authors[b]]
        rows = []
        for a, b in product(*RELEASES):
            ids = tuple(sorted((a, b)))
            if a in targets and b in targets and ids in scores:
                value = scores[ids][family]
                rows.append({"artifacts": [a, b], "cosine": value,
                             "negative_comparison": empirical_rank(value, negatives)})
        report[family] = {"omitted_empty_vectors": sorted(set(included) - projects.keys()),
                          "target_pairs": rows}
    by_digest = {}
    for f in files:
        if f["artifact"] in included:
            by_digest.setdefault(f["sha256"], []).append((f["artifact"], f["path"]))
    cross_program = []
    release_lineage = {ident: group[0] for group in RELEASES for ident in group}
    for sha, occurrences in sorted(by_digest.items()):
        ids = {ident for ident, _ in occurrences}
        if len({release_lineage.get(ident, ident) for ident in ids}) > 1:
            cross_program.append({"sha256": sha, "members": sorted(occurrences)})
    return {"exploratory": True, "raw_exposure_totals_omitted": ["name.occurrence", "line.nonblank"],
            "comparison": report, "exact_cross_project_duplicate_files": cross_program,
            "original_member_digests_screened": len(by_digest)}



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fingerprints", default=".cache/fingerprints.json")
    parser.add_argument("--controls", default="evidence/controls.json")
    parser.add_argument("--targets", default="evidence/targets.json")
    parser.add_argument("--validation", default="reports/control_validation.json")
    parser.add_argument("--output", default="reports/comparisons.json")
    parser.add_argument("--secondary-output", help="defaults to exploratory_scores.json alongside primary output")
    args = parser.parse_args()
    files = read_json(args.fingerprints)["files"]
    controls = read_json(args.controls)
    result = compare(files, controls, read_json(args.targets), read_json(args.validation))
    write_json(args.output, result)
    secondary_path = args.secondary_output or Path(args.output).with_name("exploratory_scores.json")
    write_json(secondary_path, exploratory_scores(files, result["project_metadata"], controls))
    print(f"Scored {len(result['target_pairs'])} target release comparisons.")


if __name__ == "__main__":
    main()
