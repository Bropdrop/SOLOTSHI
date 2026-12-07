#!/usr/bin/env python3
"""Reference audit of primary/control ablation folds and clustered intervals."""
import argparse
from collections import Counter
from functools import lru_cache
from itertools import product
import json
import math
from pathlib import Path
import random
from statistics import median, quantiles, NormalDist


BASE = ("exit", "resource", "guard", "decomposition", "conversion_buffer")
EXTRA = ("conjunction", "component")


def require(test, message):
    if not test:
        raise ValueError(message)


def near(left, right):
    if left is None or right is None:
        return left is right
    return math.isclose(left, right, abs_tol=2e-13, rel_tol=2e-13)


def similarity(left, right, keep=None):
    keys = left.keys() | right.keys()
    if keep is not None:
        keys &= keep
    a = sum(left.get(k, 0) for k in keys)
    b = sum(right.get(k, 0) for k in keys)
    if not a or not b:
        return 0.
    # L1 identity for the weighted Jaccard, using common integer denominators.
    distance = sum(abs(b * left.get(k, 0) - a * right.get(k, 0)) for k in keys)
    size = 2 * a * b
    return (size - distance) / (size + distance)


def check_folds(registry, fingerprints, result):
    by_id = {r["id"]: r for r in registry}
    key = result["control_key"]
    scores = {k: fingerprints[i]["features"] for k, i in key.items()}
    author = {k: by_id[i]["author"] for k, i in key.items()}
    def eligible(a, b):
        l, r = (by_id[key[i]] for i in (a,b))
        return (l["language"] == "c" and r["language"] == "cpp"
                and 1995 <= l["year"] <= 2000 and 2005 <= r["year"] <= 2010
                and 7 <= r["year"]-l["year"] <= 13
                and all(l[k] != r[k] for k in ("lineage","project","domain"))
                and all(set(l[k]) & set(r[k]) for k in ("os","compiler")))
    all_pairs = {(a,b) for a,b in product(key, repeat=2) if eligible(a,b)}
    supplied = {tuple(r["ids"]): r for r in result["rows"]}
    require(len(supplied) == len(result["rows"]) and all_pairs == supplied.keys(), "Dyad inventory disagrees")
    @lru_cache(None)
    def training(held):
        return tuple(sorted(p for p in all_pairs if all(author[i] not in held for i in p)))
    @lru_cache(None)
    def vocab(held):
        endpoints = {i for p in training(held) for i in p}
        people = {author[i] for i in endpoints}
        out = {}
        for family in EXTRA:
            observed = {}
            for i in endpoints:
                for f in scores[i].get(family, {}):
                    observed.setdefault(f,set()).add(author[i])
            out[family] = {k for k, owners in observed.items() if 2 <= len(owners) <= len(people)/4}
        return people, out
    @lru_cache(None)
    def main_families(p):
        a, b = (scores[i] for i in p)
        return {k: similarity(a.get(k,{}), b.get(k,{})) for k in (*BASE,*EXTRA)}
    def refit(p, held):
        people, allowed = vocab(held)
        if not people:
            return None
        a, b = (scores[i] for i in p)
        total = math.fsum(main_families(p)[k] for k in BASE)
        return {m: (total + similarity(a.get(f,{}), b.get(f,{}), allowed[f]))/6
                for m,f in (("primary","conjunction"),("isolated","component"))}
    @lru_cache(None)
    def recalibrate(held):
        positives = []
        negatives = []
        for p in training(held):
            linked = frozenset(author[i] for i in p)
            val = refit(p, held | linked)
            if val is not None:
                (positives if len(linked)==1 else negatives).append(val)
        thresholds = {}
        for model in ("primary","isolated"):
            if not positives or len(negatives) < 20:
                thresholds[model] = None
                continue
            candidates = {x[model] for x in positives+negatives} | {2.}
            choices = []
            for c in candidates:
                tp = sum(x[model] >= c for x in positives)
                fp = sum(x[model] >= c for x in negatives)
                if fp <= len(negatives)//20:
                    choices.append((tp,-fp,c))
            thresholds[model] = max(choices)[2]
        return thresholds
    for p, row in supplied.items():
        held = frozenset(author[i] for i in p)
        require(row["same"] == (len(held)==1), "Wrong comparison label")
        train = {i for pair in training(held) for i in pair}
        require(train == set(row["train_ids"]), "Training membership disagrees")
        require(all(author[i] not in held for i in train), "Author leakage")
        ra = main_families(p)
        for family,val in ra.items():
            field = family if family in BASE else family+"_raw"
            require(near(val,row["raw"][field]), "Fit-free weighted Jaccard mismatch")
        scores2 = refit(p, held)
        cut = recalibrate(held)
        for model in ("primary","isolated"):
            val = scores2[model] if scores2 is not None else None
            require(near(val, row["fitted"].get(model)), "Fitted score disagrees")
            require(near(cut[model], row["thresholds"][model]), "Nested threshold disagrees")
            pred = val >= cut[model] if val is not None and cut[model] is not None else None
            require(pred == row["predict"][model], "Held-out prediction disagrees")


def check_bootstrap(result):
    rows = result["rows"]
    groups = sorted({k for r in rows for k in r["authors"]})
    rng = random.Random(result["seed"])
    samples = {}
    for _ in range(result["draws"] if groups else 0):
        multiplicity = Counter(rng.choices(groups,k=len(groups)))
        expanded = {True: [], False: []}
        for r in rows:
            count = math.prod(multiplicity[k] for k in r["authors"])
            expanded[r["same"]].extend([r]*count)
        for family in BASE:
            medians = {}
            for label, same in (("positive",True), ("negative",False)):
                if expanded[same]:
                    value = median([1-r["raw"][family] for r in expanded[same]])
                    medians[label] = value
                    samples.setdefault(f"drift/{family}/{label}",[]).append(value)
            if len(medians)==2:
                name = f"drift/{family}/negative_minus_positive"
                samples.setdefault(name,[]).append(medians["negative"]-medians["positive"])
        for model in ("primary","isolated"):
            for label,same in (("sensitivity",True),("fpr",False)):
                predictions = [r["predict"][model] for r in expanded[same] if r["predict"][model] is not None]
                if predictions:
                    samples.setdefault(f"operating/{model}/{label}",[]).append(sum(predictions)/len(predictions))
    for name, observed in result["estimates"].items():
        group, family, _ = name.split("/")
        if not ((group=="drift" and family in BASE) or (group=="operating" and family in ("primary","isolated"))):
            continue
        vals = samples.get(name,[])
        require(len(vals)==observed["valid_draws"], "Bootstrap support disagrees")
        if len(vals)>1:
            cuts = quantiles(vals, n=40, method="inclusive")
            expected = [cuts[0],cuts[-1]]
        else:
            expected = [vals[0],vals[0]] if vals else [None,None]
        require(all(near(a,b) for a,b in zip(expected,observed["ci95"])), "Bootstrap interval disagrees")


def check_gate(result):
    rows = result["rows"]
    limits = {}
    z = NormalDist().inv_cdf(.975)
    for model in ("primary", "isolated"):
        for name, same in (("sensitivity", True), ("fpr", False)):
            subset = [r for r in rows if r["same"] == same and r["predict"][model] is not None]
            n = len(subset)
            k = sum(r["predict"][model] for r in subset)
            rate = k/n if n else None
            # Wilson endpoints are roots of n(x - k/n)^2 = z^2 x(1-x).
            if n:
                a, b, c = n+z*z, -2*k-z*z, k*k/n
                disc = math.sqrt(max(0., b*b-4*a*c))
                ci = [(-b-disc)/(2*a), (-b+disc)/(2*a)]
            else:
                ci = [None,None]
            expected = result["rates"][model][name]
            require((k,n) == (expected["numerator"],expected["denominator"])
                    and near(rate,expected["rate"]), "Reported operating rate disagrees")
            require(all(near(x,y) for x,y in zip(ci,expected["wilson95"])), "Wilson interval disagrees")
            limits[model,name] = k,n,rate,ci
    tp,np,t,tc = limits["primary","sensitivity"]
    fp,nn,f,fc = limits["primary","fpr"]
    au = {a for r in rows if r["same"] and r["predict"]["primary"] is not None for a in r["authors"]}
    intervals = [result["estimates"][f"operating/primary/{k}"] for k in ("sensitivity","fpr")]
    passed = (np >= 20 and nn >= 100 and np + nn == len(rows) and len(au) >= 20
              and t >= .8 and f <= .05 and tc[0] >= .6 and fc[1] <= .1
              and all(x["valid_draws"] >= .95 * result["draws"] for x in intervals)
              and intervals[0]["ci95"][0] >= .6 and intervals[1]["ci95"][1] <= .1)
    require(passed == result["gate"]["passes"], "Final gate disagrees")
    require(result["target_evaluated"] is False, "Unexpected target evaluation in independent control audit")


def audit(registry, fingerprints, result):
    check_folds(registry,fingerprints,result)
    check_bootstrap(result)
    check_gate(result)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--projects", default=".cache/forensic002/panel.json")
    cli.add_argument("--features", default=".cache/forensic002/fingerprints.json")
    cli.add_argument("--validation", default="forensic002/results/validation.json")
    args = cli.parse_args()
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from forensic002.validate import verify_control_registry
    registry = json.loads(Path(args.projects).read_text())
    registry = registry if isinstance(registry,list) else registry["projects"]
    verify_control_registry(registry)
    features = json.loads(Path(args.features).read_text())["projects"]
    results = json.loads(Path(args.validation).read_text())
    audit(registry, features, results)
    print("Verified eligible dyads, both nested fits, raw families, clustered drift, operating intervals and final gate.")


if __name__ == "__main__":
    main()
