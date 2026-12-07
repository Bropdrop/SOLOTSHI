#!/usr/bin/env python3
"""Recompute the primary ranks and discrimination independently from file counts."""
from collections import Counter
from itertools import combinations
import json
import math
from pathlib import Path
import random
from statistics import median, quantiles


def read(path):
    return json.loads(Path(path).read_text())


def auc_from_rows(rows):
    positive = [v for v, is_same in rows if is_same]
    negative = [v for v, is_same in rows if not is_same]
    if not positive or not negative:
        return None
    return sum((a > b) + .5 * (a == b) for a in positive for b in negative) / (len(positive) * len(negative))


def uncertainty(controls, scored, by_pair):
    """Independently expand resampled cluster rows and use inclusive order statistics."""
    metadata = controls["projects"]
    authors = sorted({m["author"] for m in metadata.values()})
    rng = random.Random(controls["seed"])
    samples = {"auc": [], "fnr": [], "fpr": []}
    for _ in range(controls["draws"]):
        resampled = rng.choices(authors, k=len(authors))
        rows = []
        failures = {True: [], False: []}
        for a, b, same, value in scored:
            left, right = metadata[a]["author"], metadata[b]["author"]
            times = resampled.count(left)
            if left != right:
                times *= resampled.count(right)
            rows.extend([(value, same)] * times)
            predicted = by_pair[(a, b)]["predict_positive"]
            if predicted is not None:
                failures[same].extend([predicted != same] * times)
        stat = auc_from_rows(rows)
        if stat is not None:
            samples["auc"].append(stat)
        for label, key in ((True, "fnr"), (False, "fpr")):
            if failures[label]:
                samples[key].append(sum(failures[label]) / len(failures[label]))
    primary = controls["scores"]["primary"]
    for name, values in samples.items():
        cuts = quantiles(values, n=40, method="inclusive")
        observed = primary["bootstrap"][name]
        assert len(values) == observed["valid_draws"]
        assert all(math.isclose(c, v, abs_tol=1e-13)
                   for c, v in zip((cuts[0], cuts[-1]), observed["ci95"]))

    rng = random.Random(controls["seed"])
    valid = extreme = 0
    ids = sorted(metadata)
    # The entire project receives one shuffled author label.
    assert len(scored) == len(ids) * (len(ids) - 1) // 2, "audit expects every current pair to have a score"
    for _ in range(controls["draws"]):
        labels = [metadata[k]["author"] for k in ids]
        rng.shuffle(labels)
        mapping = dict(zip(ids, labels))
        rows = []
        for a, b, _, sc in scored:
            same = mapping[a] == mapping[b]
            if not same or metadata[a]["year"] != metadata[b]["year"]:
                rows.append((sc, same))
        shuffled = auc_from_rows(rows)
        if shuffled is not None:
            valid += 1
            extreme += shuffled >= primary["auc"]
    perm = primary["permutation"]
    assert (valid, extreme) == (perm["valid_draws"], perm["extreme_draws"])
    assert math.isclose((extreme + 1) / (valid + 1), perm["p"], abs_tol=1e-13)
    ordered = sorted((r["permutation"]["p"], label) for label, r in controls["scores"].items())
    idx = next(i for i, (_, label) in enumerate(ordered) if label == "primary")
    corrected = min(1., max((len(ordered)-i) * p for i, (p, _) in enumerate(ordered[:idx+1])))
    assert math.isclose(corrected, perm["holm_p"], abs_tol=1e-13)


def main():
    controls = read("reports/control_validation.json")
    comparisons = read("reports/comparisons.json")
    metadata = controls["projects"]
    files = read(".cache/fingerprints.json")["files"]
    target = tuple(comparisons["primary_artifacts"])
    projects = set(metadata) | set(target)
    families = ["ast", "expr", "flow", "token"]
    tables = {f: {k: Counter() for k in projects} for f in families}
    for member in files:
        ident = member["artifact"]
        if ident in projects:
            for family in families:
                tables[family][ident].update(member["features"][family])

    def score(a, b):
        similarities = []
        for table in tables.values():
            av, bv = table[a], table[b]
            # Independently compute dot product and norms over sparse intersections.
            dot = sum(av[k] * bv[k] for k in av.keys() & bv.keys())
            similarities.append(dot / (math.hypot(*av.values()) * math.hypot(*bv.values())))
        return math.fsum(similarities) / len(similarities)

    scored = []
    for a, b in combinations(sorted(metadata), 2):
        same = metadata[a]["author"] == metadata[b]["author"]
        if same and metadata[a]["year"] == metadata[b]["year"]:
            continue
        scored.append((a, b, same, score(a, b)))
    by_pair = {(p["a"], p["b"]): p for p in controls["scores"]["primary"]["held_out"]}
    for a, b, same, s in scored:
        observed = by_pair[(a, b)]
        assert same == observed["positive"] and math.isclose(s, observed["score"], abs_tol=1e-13)
        authors = {metadata[k]["author"] for k in (a, b)}
        train = [(pos, sc) for x, y, pos, sc in scored
                 if all(metadata[k]["author"] not in authors for k in (x, y))]
        pos = [sc for positive, sc in train if positive]
        neg = [sc for positive, sc in train if not positive]
        if not pos or not neg:
            assert observed["predict_positive"] is None
            continue
        # Exhaustively enumerate all possible cut points without using model functions.
        cuts = {sc for _, sc in train}
        cuts.add(math.nextafter(max(cuts), math.inf))
        def criterion(t):
            return len(neg) * sum(v >= t for v in pos) + len(pos) * sum(v < t for v in neg), t
        best = max(cuts, key=criterion)
        assert math.isclose(best, observed["threshold"], abs_tol=1e-13)
        assert (s >= best) == observed["predict_positive"]
    pos = [sc for _, _, yes, sc in scored if yes]
    neg = [sc for _, _, yes, sc in scored if not yes]
    auc = sum((a > b) + .5 * (a == b) for a in pos for b in neg) / (len(pos) * len(neg))
    assert math.isclose(auc, controls["scores"]["primary"]["auc"], abs_tol=1e-13)
    uncertainty(controls, scored, by_pair)
    target_score = score(*target)
    official = next(p for p in comparisons["target_pairs"] if tuple(p["artifacts"]) == target)
    assert math.isclose(target_score, official["score"], abs_tol=1e-13)
    rank = 1 + sum(n >= target_score for n in neg)
    assert rank == official["comparisons"]["primary_score"]["all_negative"]["rank_descending"]
    print("Confirmed control scores, thresholds, errors, intervals, permutation test, Holm adjustment and target rank.")
    print(f"Primary AUC {auc:.8f}; target {target_score:.8f}; rank {rank}/{len(neg)+1}")
    lang = comparisons["project_metadata"]
    target_lang = sorted(lang[k]["language"] for k in target)
    gap = abs(lang[target[0]]["year"] - lang[target[1]]["year"])
    cross_lang = [(a, b, s) for a, b, same, s in scored if not same and
                  sorted(lang[k]["language"] for k in (a, b)) == target_lang]
    both = [(a, b, s) for a, b, s in cross_lang if abs(abs(lang[a]["year"] - lang[b]["year"]) - gap) <= 3]
    for label, subset in [("language", cross_lang), ("language plus gap", both)]:
        v = [val for _, _, val in subset]
        if v:
            print(f"Exploratory {label}, {len(v)} negatives, range {min(v):.6f} to {max(v):.6f}, "
                  f"median {median(v):.6f}, rank {1+sum(s >= target_score for s in v)}/{len(v)+1}")


if __name__ == "__main__":
    main()
