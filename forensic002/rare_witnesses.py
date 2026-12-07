"""Locate all prefiltered conjunction overlaps in held-out same-author controls."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
from math import isclose
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads(path.read_bytes())


def locate(project, metadata, event):
    """Return the first stored source occurrence per contributing file."""
    members = {f["path"]: f["sha256"] for f in metadata["files"]}
    result = []
    for f in project["files"]:
        lines = f["examples"].get("conjunction", {}).get(event)
        if lines:
            if members[f["path"]] != f["sha256"]:
                raise ValueError(f"Member digest mismatch in {metadata['id']}: {f['path']}")
            result.append({"path": f["path"], "member_sha256": f["sha256"], "lines": lines})
    if not result:
        raise ValueError(f"Missing source witness in {metadata['id']}: {event}")
    return result


def audit(registry, projects, validation):
    metadata = {p["id"]: p for p in registry}
    key = validation["control_key"]
    counts = {i: projects[p]["features"]["conjunction"] for i, p in key.items()}

    @lru_cache(maxsize=None)
    def training(train_ids):
        authors = defaultdict(set)
        for i in train_ids:
            authors[metadata[key[i]]["author"]].update(counts[i])
        freq = Counter()
        for events in authors.values():
            freq.update(events)
        eligible = {e for e, n in freq.items() if n >= 2 and 4 * n <= len(authors)}
        return freq, len(authors), eligible

    positives = [r for r in validation["rows"] if r["same"]]
    negatives = [r for r in validation["rows"] if not r["same"]]
    findings = []
    events = set()
    for r in positives:
        left, right = r["ids"]
        freq, n, vocab = training(tuple(r["train_ids"]))
        if n != r["train_authors"]:
            raise ValueError("Outer author denominator mismatch")
        a, b = counts[left], counts[right]
        kept = (a.keys() | b.keys()) & vocab
        mass_a, mass_b = sum(a.get(e, 0) for e in kept), sum(b.get(e, 0) for e in kept)
        score = 0.
        if mass_a and mass_b:
            distance = sum(abs(a.get(e, 0) / mass_a - b.get(e, 0) / mass_b) for e in kept)
            score = (2 - distance) / (2 + distance)
        if not isclose(score, r["fitted"]["conjunction_only"], abs_tol=1e-12):
            raise ValueError("Fold score mismatch")
        shared = sorted(a.keys() & b.keys() & vocab)
        if not shared:
            continue
        pair = [key[i] for i in r["ids"]]
        items = []
        for event in shared:
            sources = []
            for pid, blind_id in zip(pair, r["ids"]):
                sources.append({"id": pid, "artifact_sha256": metadata[pid]["sha256"],
                                "occurrences": counts[blind_id][event],
                                "files": locate(projects[pid], metadata[pid], event)})
            items.append({"event": event, "training_authors_with_event": freq[event],
                          "sources": sources})
        events.update(shared)
        findings.append({"author": metadata[pair[0]]["author"], "programs": pair,
                         "training_authors": n, "conjunction_jaccard": r["fitted"]["conjunction_only"],
                         "heldout_primary_prediction": r["predict"]["primary"], "matches": items})

    support = {}
    for event in sorted(events):
        raw = eligible = eligible_and_present = 0
        for r in negatives:
            left, right = r["ids"]
            shared = event in counts[left] and event in counts[right]
            allowed = event in training(tuple(r["train_ids"]))[2]
            raw += shared
            eligible += allowed
            eligible_and_present += shared and allowed
        support[event] = {"present_in_both": raw, "passes_own_training_filter": eligible,
                          "present_in_both_and_passes_own_filter": eligible_and_present}
    return {
        "scope": "Post-hoc source localization in controls. Enumerates every nonzero prefiltered "
                 "conjunction overlap in the held-out same-author pairs. Counts describe this panel. "
                 "The unrelated dyads reuse authors and programs. No identity inference.",
        "coordinates": "Each witness spans two choices in one function. Lines are inclusive, one-based "
                       "original member coordinates. Each contributing file supplies its first occurrence.",
        "training_rule": "Distinct training authors with event in any of their admitted programs. "
                         "Eligible at 2 or more and at most one quarter of that fold's training authors.",
        "positive_pairs": len(positives), "positive_pairs_with_overlap": len(findings),
        "unrelated_pairs": len(negatives), "positive_matches": findings,
        "unrelated_pair_support_by_event": support,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--panel", type=Path, default=ROOT / ".cache/forensic002/panel.json")
    ap.add_argument("--features", type=Path, default=ROOT / ".cache/forensic002/fingerprints.json")
    ap.add_argument("--validation", type=Path, default=ROOT / "forensic002/results/validation.json")
    ap.add_argument("--out", type=Path, default=ROOT / "forensic002/results/rare_witnesses.json")
    args = ap.parse_args()
    report = audit(load(args.panel), load(args.features)["projects"], load(args.validation))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
