#!/usr/bin/env python3
"""Validate the frozen FORENSIC-002 rule using a control-only panel."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import gzip
import json
from math import ceil, floor, fsum, sqrt
from pathlib import Path
import random
import re


FAMILIES = ("exit", "resource", "guard", "decomposition", "conversion_buffer")
RAW = (*FAMILIES, "behavior_mean", "conjunction_raw", "component_raw")
FITTED = ("primary", "isolated", "conjunction_only", "component_only")
MODELS = (*FAMILIES, "behavior_mean", *FITTED)
SEED = 20081102
DRAWS = 1999


def opaque(kind, value):
    return sha256(f"F002/{kind}/{value}".encode()).hexdigest()[:18]


def categories(value):
    return {str(v).lower() for v in (value if isinstance(value, list) else [value])
            if v and str(v).lower() not in {"unknown", "unspecified", "n/a"}}


def verify_control_registry(registry):
    for m in registry:
        identity = " ".join(str(m.get(k, "")) for k in ("id", "author", "lineage", "project")).lower()
        if re.search(r"bitcoin|nakamoto|le roux|leroux|e4m|\bbtc(?:[-_.0-9]|\b)", identity):
            raise ValueError("Historical targets cannot enter control validation")
        if m.get("role", "control") == "target":
            raise ValueError("Historical targets cannot enter control validation")


def eligible_panel(registry, fingerprints):
    """Use metadata only for eligibility. Keep project and author names out of the scorer."""
    verify_control_registry(registry)
    if set(fingerprints) - {r["id"] for r in registry}:
        raise ValueError("Unexpected fingerprint outside the blinded control registry")
    by_id = {}
    owners = defaultdict(set)
    for m in registry:
        i = m["id"]
        if i in by_id:
            raise ValueError(f"Duplicate control endpoint {i}")
        if not all(m.get(k) for k in ("author", "lineage", "project")):
            raise ValueError(f"Missing required control author/project/lineage for {i}")
        by_id[i] = m
        for kind in ("lineage", "project"):
            owners[kind, m[kind]].add(m["author"])
    valid = {}
    exclusions = {}
    for i, m in by_id.items():
        if any(len(owners[k, m[k]]) > 1 for k in ("lineage", "project")):
            exclusions[i] = "project or lineage shared by multiple control authors"
        elif i not in fingerprints:
            exclusions[i] = "missing fingerprint"
        elif not any(fingerprints[i]["features"].get(f) for f in FAMILIES):
            exclusions[i] = "no behavioral observations"
        elif m["language"] == "c" and 1995 <= m["year"] <= 2000 or m["language"] == "cpp" and 2005 <= m["year"] <= 2010:
            valid[i] = m
        else:
            exclusions[i] = "outside language/time endpoint windows"
    pairs = []
    for i, early in sorted(valid.items()):
        if early["language"] != "c":
            continue
        for j, late in sorted(valid.items()):
            if late["language"] != "cpp" or not 7 <= late["year"] - early["year"] <= 13:
                continue
            if early["lineage"] == late["lineage"] or early["project"] == late["project"]:
                continue
            if not categories(early["domain"]) or not categories(late["domain"]) or categories(early["domain"]) & categories(late["domain"]):
                continue
            if any(not categories(early.get(k)) & categories(late.get(k)) for k in ("os", "compiler")):
                continue
            pairs.append((opaque("project", i), opaque("project", j)))
    key = {opaque("project", i): i for i in valid}
    auth = {kid: opaque("author", valid[i]["author"]) for kid, i in key.items()}
    features = {kid: fingerprints[i]["features"] for kid, i in key.items()}
    return sorted(pairs), auth, features, key, exclusions


def jaccard(a, b, vocabulary=None):
    if vocabulary is not None:
        a = {k: v for k, v in a.items() if k in vocabulary}
        b = {k: v for k, v in b.items() if k in vocabulary}
    x, y = sum(a.values()), sum(b.values())
    if not x or not y:
        return 0.
    overlap = sum(min(a[k] * y, b[k] * x) for k in a.keys() & b.keys())
    return overlap / (2 * x * y - overlap)


def threshold(examples):
    positives = sum(label for label, _ in examples)
    negatives = len(examples) - positives
    if not positives or negatives < 20:
        return None
    by_score = defaultdict(lambda: [0, 0])
    for label, score in examples:
        by_score[score][int(label)] += 1
    # Every model is bounded by one. This cutoff always predicts different.
    best = (0, 0, 2.)
    fp = tp = 0
    for score in sorted(by_score, reverse=True):
        neg, pos = by_score[score]
        fp, tp = fp + neg, tp + pos
        if fp * 20 <= negatives:
            best = max(best, (tp, -fp, score))
    return best[2]


class BlindScorer:
    """Only opaque keys and feature counts enter this scoring object."""
    def __init__(self, features):
        self.features = features
        self.raw_cache = {}

    def raw(self, i, j):
        if (i, j) in self.raw_cache:
            return self.raw_cache[i, j]
        a, b = self.features[i], self.features[j]
        data = {f: jaccard(a.get(f, {}), b.get(f, {})) for f in FAMILIES}
        data["behavior_mean"] = fsum(data.values()) / len(FAMILIES)
        for f in ("conjunction", "component"):
            data[f + "_raw"] = jaccard(a.get(f, {}), b.get(f, {}))
        self.raw_cache[i, j] = data
        return data

    def fitted(self, i, j, vocabulary):
        a, b = self.features[i], self.features[j]
        values = self.raw(i, j)
        shared = fsum(values[f] for f in FAMILIES)
        c, s = (jaccard(a.get(f, {}), b.get(f, {}), vocabulary[f]) for f in ("conjunction", "component"))
        return {**{f: values[f] for f in (*FAMILIES, "behavior_mean")},
                "conjunction_only": c, "component_only": s,
                "primary": (shared + c) / 6, "isolated": (shared + s) / 6}


def score_controls(pairs, auth, features):
    scorer = BlindScorer(features)
    authors = {p: frozenset(auth[i] for i in p) for p in pairs}
    positive = {p: len(s) == 1 for p, s in authors.items()}

    @lru_cache(maxsize=None)
    def training(held):
        return tuple(p for p in pairs if authors[p].isdisjoint(held))

    @lru_cache(maxsize=None)
    def vocabulary(held):
        members = {i for p in training(held) for i in p}
        groups = defaultdict(list)
        for i in members:
            groups[auth[i]].append(i)
        vocab = {}
        for f in ("conjunction", "component"):
            counts = Counter()
            for ids in groups.values():
                counts.update(set().union(*(features[i].get(f, {}).keys() for i in ids)))
            vocab[f] = frozenset(k for k,n in counts.items() if n >= 2 and 4 * n <= len(groups))
        return len(groups), vocab

    @lru_cache(maxsize=None)
    def calibrate(held):
        inner = []
        for p in training(held):
            n, vocab = vocabulary(held | authors[p])
            if n:
                inner.append((positive[p], scorer.fitted(*p, vocab)))
        cuts = {m: threshold([(y, d[m]) for y, d in inner]) for m in MODELS}
        return {"cuts": cuts, "training_programs": sorted({i for p in training(held) for i in p}),
                "inner_positive": sum(y for y, d in inner), "inner_negative": sum(not y for y, d in inner),
                "inner_unfit": len(training(held)) - len(inner)}

    rows = []
    for p in pairs:
        outer = authors[p]
        n, vocab = vocabulary(outer)
        cal = calibrate(outer)
        values = scorer.fitted(*p, vocab) if n else {}
        cuts = cal["cuts"]
        pred = {m: values[m] >= cuts[m] if m in values and cuts[m] is not None else None for m in MODELS}
        supported = {name: [len(vocab[name].intersection(features[i].get(name, {}))) for i in p]
                     for name in ("component", "conjunction")}
        rows.append({"ids": p, "authors": sorted(outer), "same": positive[p], "raw": scorer.raw(*p),
                     "fitted": values, "predict": pred, "thresholds": cuts,
                     "train_ids": cal["training_programs"], "train_authors": n,
                     "inner_positive": cal["inner_positive"], "inner_negative": cal["inner_negative"],
                     "inner_unfit": cal["inner_unfit"], "vocabulary_sizes": {k: len(v) for k,v in vocab.items()},
                     "rare_features_present_per_endpoint": supported,
                     "zero_support_endpoints": {f: sum(not features[i].get(f) for i in p) for f in FAMILIES}})
    return rows


def quantile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    x = (len(values) - 1) * q
    lo, hi = floor(x), ceil(x)
    return ordered[lo] + (x - lo) * (ordered[hi] - ordered[lo])


def median_weighted(values):
    items = sorted((v, n) for v,n in values if n)
    total = sum(n for _, n in items)
    if not total:
        return None
    limits = ((total - 1) // 2, total // 2)
    found = []
    count = 0
    for val, n in items:
        found.extend(val for p in limits if count <= p < count + n)
        count += n
        if count > limits[1]:
            break
    return fsum(found) / 2


def wilson(success, n):
    if not n:
        return [None, None]
    z = 1.959963984540054
    p, zz = success / n, z * z
    center = p + zz / (2 * n)
    delta = z * sqrt(p * (1-p) / n + zz / (4 * n * n))
    den = 1 + zz / n
    return [max(0., (center-delta)/den), min(1., (center+delta)/den)]


def model_rates(rows, model):
    stats = {}
    for same, rate in ((True, "sensitivity"), (False, "fpr")):
        valid = [r for r in rows if r["same"] == same and r["predict"][model] is not None]
        hit = sum(r["predict"][model] for r in valid)
        stats[rate] = {"numerator": hit, "denominator": len(valid), "rate": hit / len(valid) if valid else None,
                       "wilson95": wilson(hit, len(valid)), "author_groups": len({a for r in valid for a in r["authors"]})}
    return stats


def measurements(rows, weights):
    vals = {}
    for f in (*RAW, *FITTED):
        key = "raw" if f in RAW else "fitted"
        drift = {}
        for same, label in ((True, "positive"), (False, "negative")):
            drift[label] = median_weighted([(1 - r[key][f], w) for r,w in zip(rows,weights)
                                             if r["same"] == same and f in r[key]])
            vals[f"drift/{f}/{label}"] = drift[label]
        vals[f"drift/{f}/negative_minus_positive"] = (
            drift["negative"] - drift["positive"] if all(d is not None for d in drift.values()) else None)
    for model in MODELS:
        for same, rate in ((True, "sensitivity"), (False, "fpr")):
            usable = [(r["predict"][model], w) for r,w in zip(rows,weights)
                      if r["same"] == same and r["predict"][model] is not None]
            den = sum(w for _,w in usable)
            vals[f"operating/{model}/{rate}"] = sum(w for hit,w in usable if hit) / den if den else None
    for rate in ("sensitivity", "fpr"):
        a, b = (vals[f"operating/{m}/{rate}"] for m in ("primary", "isolated"))
        vals["paired/" + rate + "/primary_minus_isolated"] = a-b if a is not None and b is not None else None
    for a, b, field in (("primary", "isolated", "fitted"), ("conjunction_raw", "component_raw", "raw")):
        diff = [(r[field][a]-r[field][b], w) for r,w in zip(rows,weights)
                if r["same"] and a in r[field] and b in r[field]]
        den = sum(w for _,w in diff)
        vals[f"paired/positive_mean_similarity/{a}_minus_{b}"] = fsum(v*w for v,w in diff)/den if den else None
    return vals


def summarize(rows, draws):
    point = measurements(rows, [1]*len(rows))
    samples = {k: [] for k in point}
    group = sorted({a for r in rows for a in r["authors"]})
    rng = random.Random(SEED)
    if group:
        for _ in range(draws):
            counts = Counter(rng.choices(group, k=len(group)))
            weights = [counts[r["authors"][0]] * (1 if r["same"] else counts[r["authors"][1]]) for r in rows]
            for key, v in measurements(rows, weights).items():
                if v is not None:
                    samples[key].append(v)
    return {k: {"value": v, "ci95": [quantile(samples[k], .025), quantile(samples[k], .975)],
                "valid_draws": len(samples[k])} for k,v in point.items()}


def evaluate(registry, fingerprints, draws=DRAWS):
    pairs, auth, features, key, excluded = eligible_panel(registry, fingerprints)
    rows = score_controls(pairs, auth, features)
    stats = summarize(rows, draws)
    rates = {m: model_rates(rows, m) for m in MODELS}
    tpr, fpr = rates["primary"]["sensitivity"], rates["primary"]["fpr"]
    t_ci, f_ci = (stats["operating/primary/" + k] for k in ("sensitivity", "fpr"))
    ge = lambda x, limit: x is not None and x >= limit
    le = lambda x, limit: x is not None and x <= limit
    check = {
        "twenty_positive_program_pairs": tpr["denominator"] >= 20,
        "one_hundred_negative_pairs": fpr["denominator"] >= 100,
        "twenty_positive_authors": tpr["author_groups"] >= 20,
        "complete_predictions": bool(rows) and tpr["denominator"] + fpr["denominator"] == len(rows),
        "sensitivity_at_least_80pct": ge(tpr["rate"], .8),
        "fpr_at_most_5pct": le(fpr["rate"], .05),
        "author_bootstrap_sensitivity_lower_at_least_60pct": ge(t_ci["ci95"][0], .6),
        "author_bootstrap_fpr_upper_at_most_10pct": le(f_ci["ci95"][1], .1),
        "enough_valid_cluster_draws": min(t_ci["valid_draws"],f_ci["valid_draws"]) >= .95*draws,
        "wilson_sensitivity_lower_at_least_60pct": ge(tpr["wilson95"][0], .6),
        "wilson_fpr_upper_at_most_10pct": le(fpr["wilson95"][1], .1),
    }
    positive = [r for r in rows if r["same"]]
    independent = {}
    for r in positive:
        independent.setdefault(r["authors"][0], list(r["ids"]))
    lookup = {m["id"]: m for m in registry}
    used = {key[i] for r in rows for i in r["ids"]}
    def support(model):
        field = "raw" if model in RAW else "fitted"
        subset = [r for r in rows if model in r[field]]
        return {name: {"pairs": len(s), "authors": len({a for r in s for a in r["authors"]})}
                for name, s in (("positive", [r for r in subset if r["same"]]),
                                ("negative", [r for r in subset if not r["same"]]))}
    return {"study": "FORENSIC-002", "target_evaluated": False, "seed": SEED, "draws": draws,
            "gate": {"passes": all(check.values()), "criteria": check}, "exclusions": excluded,
            "control_key": key, "project_counts": {"registered": len(registry), "in_dyads": len(used),
            "distinct_authors": len({lookup[i]["author"] for i in used}),
            "distinct_lineages": len({lookup[i]["lineage"] for i in used})},
            "pair_counts": {"positive": len(positive), "negative": len(rows)-len(positive),
            "positive_author_project_lineage_disjoint": len(independent), "disjoint_witness_pairs": list(independent.values()),
            "endpoints_in_multiple_dyads": sum(n>1 for n in Counter(i for r in rows for i in r["ids"]).values())},
            "opportunities": {kid: fingerprints[i].get("opportunities", {}) for kid,i in key.items()},
            "support": {m:support(m) for m in (*RAW, *FITTED)}, "rates": rates, "estimates": stats, "rows": rows,
            "insufficient_training_reason": (
                "Thresholds need inner out-of-author scores for at least one positive and twenty negatives, "
                "each with a nonempty remaining author training panel."
                if any(r["predict"]["primary"] is None for r in rows) or not rows else None)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projects", default=".cache/forensic002/panel.json")
    parser.add_argument("--features", default=".cache/forensic002/fingerprints.json")
    parser.add_argument("--output", default="forensic002/results/validation.json")
    parser.add_argument("--replay-recorded", action="store_true", help="use published control event counts and locked endpoint registry")
    args = parser.parse_args()
    if args.replay_recorded:
        import sys
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))
        from forensic002.study import load_registry
        base = root / "forensic002/results"
        selected = set(json.loads((base / "panel.json").read_text())["selected"])
        registry = [r for r in load_registry() if r["id"] in selected]
        verify_control_registry(registry)
        fps = json.loads(gzip.decompress((base / "control-fingerprints.json.gz").read_bytes()))["projects"]
    else:
        registry = json.loads(Path(args.projects).read_text())
        registry = registry if isinstance(registry,list) else registry["projects"]
        verify_control_registry(registry)
        fps = json.loads(Path(args.features).read_text())["projects"]
    result = evaluate(registry, fps)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False)+"\n")
    print(f"FORENSIC-002 control gate: {result['gate']['passes']}. "
          f"{result['pair_counts']['positive']} positive and {result['pair_counts']['negative']} negative dyads.")


if __name__ == "__main__":
    main()
