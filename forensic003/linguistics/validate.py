"""Author-held-out decisions on fixed, identically sized mailing-list samples."""

from collections import Counter, defaultdict
from datetime import date
from functools import lru_cache
import json
import math
from pathlib import Path
import random
from statistics import median

HERE = Path(__file__).resolve().parent
FAMILIES = ("function", "punctuation", "length")
MODELS = {
    "primary": FAMILIES,
    **{f"without_{f}": tuple(g for g in FAMILIES if g != f) for f in FAMILIES},
}


def affinity(a, b):
    total = sum(a.values()) * sum(b.values())
    return (
        math.fsum(math.sqrt(a[k] * b[k]) for k in sorted(a.keys() & b.keys()))
        / math.sqrt(total)
        if total
        else 0.0
    )


def cutoff(pos, neg):
    if not pos or len(neg) < 20:
        return None
    values = sorted(set(pos + neg), reverse=True)
    best = (0, 0, math.nextafter(values[0], math.inf))
    hit = fp = 0
    positives, negatives = Counter(pos), Counter(neg)
    for v in values:
        hit += positives[v]
        fp += negatives[v]
        if fp * 20 > len(neg):
            break
        best = max(best, (hit, -fp, v))
    return best[2]


def comparison(endpoints):
    ends = sorted(endpoints, key=lambda e: e["id"])
    for a in ends:
        if a["era"] != 0:
            continue
        for b in ends:
            if b["era"] != 1 or a["list"] != b["list"]:
                continue
            if not 7 <= (b["median_ordinal"] - a["median_ordinal"]) / 365.2425 <= 13:
                continue
            f = {k: affinity(a["features"][k], b["features"][k]) for k in FAMILIES}
            yield {
                "endpoints": [a["id"], b["id"]],
                "authors": [a["author"], b["author"]],
                "list": a["list"],
                "same": a["author"] == b["author"],
                "family_scores": f,
                "scores": {
                    model: sum(f[k] for k in items) / len(items)
                    for model, items in MODELS.items()
                },
            }


def heldout(ends):
    rows = list(comparison(ends))
    bylist = defaultdict(list)
    for r in rows:
        bylist[r["list"]].append(r)

    @lru_cache(maxsize=None)
    def fit(board, held):
        train = [r for r in bylist[board] if set(r["authors"]).isdisjoint(held)]
        pos = [r for r in train if r["same"]]
        neg = [r for r in train if not r["same"]]
        cuts = {
            m: cutoff([r["scores"][m] for r in pos], [r["scores"][m] for r in neg])
            for m in MODELS
        }
        return len(pos), len(neg), cuts

    for r in rows:
        p, n, cuts = fit(r["list"], frozenset(r["authors"]))
        r.update(
            train_positives=p,
            train_negatives=n,
            cutoffs=cuts,
            predict={
                m: (None if t is None else r["scores"][m] >= t) for m, t in cuts.items()
            },
        )
    return rows


def counts(rows, model, weights=None):
    cm = Counter()
    for r in rows:
        y = r["predict"][model]
        if y is None:
            continue
        a, b = r["authors"]
        w = 1 if weights is None else weights[a] * (1 if a == b else weights[b])
        cm[("tp" if y else "fn") if r["same"] else ("fp" if y else "tn")] += w
    return {k: cm[k] for k in ("tp", "fn", "fp", "tn")}


def rates(cm):
    return {
        k: (cm[n] / (cm[n] + cm[d]) if cm[n] + cm[d] else None)
        for k, n, d in (
            ("sensitivity", "tp", "fn"),
            ("false_positive", "fp", "tn"),
            ("false_negative", "fn", "tp"),
        )
    }


def wilson(k, n):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    d = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / (1 + z * z / n)
    return [max(0, c - d), min(1, c + d)]


def pct(v, p):
    u = (len(v) - 1) * p
    return v[math.floor(u)] + (u - math.floor(u)) * (v[math.ceil(u)] - v[math.floor(u)])


def clustered(rows, draws=1999):
    rng = random.Random(3001)
    groups = defaultdict(set)
    for r in rows:
        groups[r["list"]].update(r["authors"])
    groups = {b: sorted(a) for b, a in sorted(groups.items())}
    out = defaultdict(list)
    for _ in range(draws):
        w = Counter()
        for authors in groups.values():
            w.update(rng.choices(authors, k=len(authors)))
        for k, v in rates(counts(rows, "primary", w)).items():
            if v is not None:
                out[k].append(v)
    return {
        k: {
            "usable_draws": len(v),
            "ci95": [pct(sorted(v), 0.025), pct(sorted(v), 0.975)],
        }
        for k, v in out.items()
    }


def evaluate(corpus, draws=1999):
    ends = []
    seen = {}
    threads = set()
    for e in corpus["endpoints"]:
        mids = {m["message_id_hash"] for m in e["messages"]}
        th = {m["thread_hash"] for m in e["messages"]}
        if (
            len(e["messages"]) != 8
            or len(mids) != 8
            or len(th) != 8
            or mids & seen.keys()
            or th & threads
        ):
            raise ValueError("Thread/message overlap or incomplete endpoint")
        if (
            sum(e["features"]["function"].values()) != 400
            or sum(e["features"]["length"].values()) != 400
        ):
            raise ValueError("Unexpected sample size")
        seen.update(dict.fromkeys(mids, e["id"]))
        threads.update(th)
        day = median(date.fromisoformat(m["date"]).toordinal() for m in e["messages"])
        # No identifying headers, date text, thread subject or prose reaches the scorer.
        ends.append(
            dict(
                id=e["id"],
                author=e["author"],
                list=e["list"],
                era=e["era"],
                features=e["features"],
                median_ordinal=day,
            )
        )
    rows = heldout(ends)
    cm = counts(rows, "primary")
    rs = rates(cm)
    boots = clustered(rows, draws)
    ws = {
        k: wilson(cm[n], cm[n] + cm[d])
        for k, n, d in (
            ("sensitivity", "tp", "fn"),
            ("false_positive", "fp", "tn"),
            ("false_negative", "fn", "tp"),
        )
    }

    def interval_good(k, index, limit, lower):
        if k not in boots or ws[k] is None:
            return False
        vals = [boots[k]["ci95"][index], ws[k][index]]
        return all(v >= limit if lower else v <= limit for v in vals)

    checks = {
        "all_eligible_dyads_scored": len(rows) > 0 and sum(cm.values()) == len(rows),
        "twenty_positive_authors": len(
            {
                r["authors"][0]
                for r in rows
                if r["same"] and r["predict"]["primary"] is not None
            }
        )
        >= 20,
        "one_hundred_negatives": cm["fp"] + cm["tn"] >= 100,
        "sensitivity_point": rs["sensitivity"] is not None
        and rs["sensitivity"] >= 0.80,
        "false_positive_point": rs["false_positive"] is not None
        and rs["false_positive"] <= 0.05,
        "sensitivity_lower_limits": interval_good("sensitivity", 0, 0.60, True),
        "false_positive_upper_limits": interval_good("false_positive", 1, 0.10, False),
        "sufficient_bootstraps": len(boots) == 3
        and all(b["usable_draws"] >= draws * 0.95 for b in boots.values()),
    }
    bylist = {}
    for b in sorted({r["list"] for r in rows}):
        sub = [r for r in rows if r["list"] == b]
        c = counts(sub, "primary")
        bylist[b] = {"counts": c, "rates": rates(c), "eligible_dyads": len(sub)}
    ablations = {
        m: {"counts": counts(rows, m), "rates": rates(counts(rows, m))}
        for m in MODELS
        if m != "primary"
    }
    return {
        "scope": "Public developer-list controls only",
        "eligible_dyads": len(rows),
        "counts": cm,
        "rates": rs,
        "bootstrap_clustered_by_author_stratified_by_list": boots,
        "bootstrap_draws": draws,
        "wilson95": ws,
        "gate_passed": all(checks.values()),
        "checks": checks,
        "by_list": bylist,
        "ablations": ablations,
        "rows": rows,
    }


def main():
    report = evaluate(json.loads((HERE / "corpus.json").read_text()))
    # A stable compact row file retains all 4 predictions and thresholds per dyad.
    rows = report.pop("rows")
    (HERE / "folds.jsonl").write_text(
        "".join(
            json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n" for r in rows
        )
    )
    (HERE / "validation.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n"
    )
    print(report["counts"], report["gate_passed"], report["by_list"], flush=True)


if __name__ == "__main__":
    main()
