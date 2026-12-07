#!/usr/bin/env python3
"""Validate scores using independent control programs before target comparisons."""
import argparse
from collections import Counter
from itertools import groupby
import math
import random

from stats_common import (DRAWS, FAMILIES, SEED, aggregate, config_hash, mean_score,
                          pair_scores, percentile, read_json, select_controls, write_json)


def label_pairs(scores, metadata, authors, drop=None):
    pairs = []
    for (a, b), families in sorted(scores.items()):
        positive = authors[a] == authors[b]
        if positive and metadata[a]["year"] == metadata[b]["year"]:
            continue
        pairs.append({"a": a, "b": b, "authors": tuple(sorted({authors[a], authors[b]})),
                      "positive": positive, "score": mean_score(families, drop)})
    return pairs


def choose_threshold(pairs):
    positives = sum(p["positive"] for p in pairs)
    negatives = len(pairs) - positives
    if not positives or not negatives:
        return None
    ranked = sorted(pairs, key=lambda p: p["score"], reverse=True)
    threshold = math.nextafter(ranked[0]["score"], math.inf)
    tp, tn = 0, negatives
    best = positives * tn
    for score, tied in groupby(ranked, key=lambda p: p["score"]):
        for pair in tied:
            tp += int(pair["positive"])
            tn -= int(not pair["positive"])
        objective = tp * negatives + tn * positives
        if objective > best:
            best, threshold = objective, score
    return threshold


def held_out_predictions(pairs):
    folds = {}
    results = []
    for pair in pairs:
        held = pair["authors"]
        if held not in folds:
            remaining = [p for p in pairs if set(held).isdisjoint(p["authors"])]
            folds[held] = (choose_threshold(remaining),
                           sorted({i for p in remaining for i in (p["a"], p["b"])}))
        threshold, train_ids = folds[held]
        prediction = pair["score"] >= threshold if threshold is not None else None
        results.append({**pair, "threshold": threshold, "predict_positive": prediction,
                        "training_ids": train_ids})
    return results


def weight(pair, multiplicities):
    if multiplicities is None:
        return 1
    return math.prod(multiplicities[a] for a in pair["authors"])


def area(pairs, multiplicities=None):
    positive = negative = twice_wins = 0
    for _, tied in groupby(sorted(pairs, key=lambda p: p["score"]), key=lambda p: p["score"]):
        tied_positive = tied_negative = 0
        for pair in tied:
            count = weight(pair, multiplicities)
            if pair["positive"]:
                tied_positive += count
            else:
                tied_negative += count
        twice_wins += tied_positive * (2 * negative + tied_negative)
        positive += tied_positive
        negative += tied_negative
    return twice_wins / (2 * positive * negative) if positive and negative else None


def errors(predictions, multiplicities=None):
    tp = fp = tn = fn = skipped_pos = skipped_neg = 0
    for p in predictions:
        predicted = p["predict_positive"]
        count = weight(p, multiplicities)
        if predicted is None:
            if p["positive"]:
                skipped_pos += count
            else:
                skipped_neg += count
        elif p["positive"]:
            if predicted:
                tp += count
            else:
                fn += count
        elif predicted:
            fp += count
        else:
            tn += count
    return {"fp": fp, "fn": fn, "positive_denominator": fn + tp,
            "negative_denominator": fp + tn, "skipped_positive": skipped_pos,
            "skipped_negative": skipped_neg, "fpr": fp / (fp + tn) if fp + tn else None,
            "fnr": fn / (fn + tp) if fn + tp else None}


def cluster_bootstrap(pairs, predictions, authors):
    rng = random.Random(SEED)
    samples = {"auc": [], "fpr": [], "fnr": []}
    for _ in range(DRAWS):
        multiplicities = Counter(rng.choices(authors, k=len(authors))) if authors else Counter()
        err = errors(predictions, multiplicities)
        values = {"auc": area(pairs, multiplicities), "fpr": err["fpr"], "fnr": err["fnr"]}
        for key, value in values.items():
            if value is not None:
                samples[key].append(value)
    return {k: {"ci95": [percentile(v, .025), percentile(v, .975)],
                "valid_draws": len(v), "undefined_draws": DRAWS - len(v)}
            for k, v in samples.items()}


def permutation(scores, metadata, auth, observed, drop):
    if observed is None:
        return {"p": None, "valid_draws": 0, "extreme_draws": 0}
    rng = random.Random(SEED)
    ids = sorted(auth)
    valid = extreme = 0
    for _ in range(DRAWS):
        labels = [auth[i] for i in ids]
        rng.shuffle(labels)
        pairs = label_pairs(scores, metadata, dict(zip(ids, labels)), drop)
        stat = area(pairs)
        if stat is not None:
            valid += 1
            extreme += stat >= observed
    return {"p": (1 + extreme) / (1 + valid) if valid else None,
            "valid_draws": valid, "extreme_draws": extreme}


def holm(pvalues):
    total = len(pvalues)
    adjusted = dict.fromkeys(pvalues)
    running = 0.
    for i, (label, p) in enumerate(sorted(
            ((k, p) for k, p in pvalues.items() if p is not None), key=lambda kp: kp[1])):
        running = max(running, min(1., (total - i) * p))
        adjusted[label] = running
    return adjusted


def validate(files, descriptors):
    selected, omitted = select_controls(descriptors)
    projects, missing = aggregate(files, selected)
    metadata = {i: selected[i] for i in projects}
    scores = pair_scores(projects)
    authors = {k: v["author"] for k, v in metadata.items()}
    panel_authors = sorted(set(authors.values()))
    runs = {}
    for drop in (None, *FAMILIES):
        label = "primary" if drop is None else "drop_" + drop
        pairs = label_pairs(scores, metadata, authors, drop)
        predictions = held_out_predictions(pairs)
        stat = area(pairs)
        runs[label] = {"auc": stat, "errors": errors(predictions),
                       "bootstrap": cluster_bootstrap(pairs, predictions, panel_authors),
                       "permutation": permutation(scores, metadata, authors, stat, drop)}
        if drop is None:
            runs[label]["held_out"] = predictions
    corrected = holm({k: v["permutation"]["p"] for k, v in runs.items()})
    for label, p in corrected.items():
        runs[label]["permutation"]["holm_p"] = p
    primary = runs["primary"]
    positives = [p for p in primary["held_out"] if p["positive"]]
    positive_authors = sorted({p["authors"][0] for p in positives})
    err = primary["errors"]
    lower = primary["bootstrap"]["auc"]["ci95"][0]
    criteria = {
        "at_least_three_positive_authors": len(positive_authors) >= 3,
        "at_least_five_held_out_positive_pairs": err["positive_denominator"] >= 5,
        "at_least_twenty_held_out_negative_pairs": err["negative_denominator"] >= 20,
        "false_positive_rate_at_most_quarter": err["fpr"] is not None and err["fpr"] <= .25,
        "false_negative_rate_at_most_quarter": err["fnr"] is not None and err["fnr"] <= .25,
        "bootstrap_auc_lower_above_chance": lower is not None and lower > .5,
        "holm_primary_at_most_point_zero_five": corrected["primary"] is not None and corrected["primary"] <= .05,
    }
    return {"schema": 1, "seed": SEED, "draws": DRAWS, "control_input_sha256": config_hash(metadata, projects),
            "projects": {k: {"author": authors[k], "year": m["year"], "project": m["project"],
                             **projects[k]["info"]} for k, m in metadata.items()},
            "excluded": {**omitted, **missing}, "author_count": len(panel_authors),
            "positive_authors": positive_authors, "gate": {"passes": all(criteria.values()), "criteria": criteria},
            "scores": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fingerprints", default=".cache/fingerprints.json")
    parser.add_argument("--controls", default="evidence/controls.json")
    parser.add_argument("--output", default="reports/control_validation.json")
    args = parser.parse_args()
    result = validate(read_json(args.fingerprints)["files"], read_json(args.controls))
    write_json(args.output, result)
    print(f"Validated {len(result['projects'])} independent control projects. "
          f"Passed prespecified gate: {result['gate']['passes']}.")


if __name__ == "__main__":
    main()
