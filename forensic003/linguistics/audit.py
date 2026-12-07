#!/usr/bin/env python3
"""Independently reconstruct linguistic control folds from the frozen histograms."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import date
import gzip
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
import random
from statistics import median, NormalDist, quantiles

HERE = Path(__file__).resolve().parent
FAMILIES = ("function", "punctuation", "length")
DRAWS = 1999
RATE_KEYS = {"sensitivity": ("tp", "fn"), "false_positive": ("fp", "tn"),
             "false_negative": ("fn", "tp")}


def require(condition, description):
    if not condition:
        raise ValueError(f"Linguistic reference audit failed: {description}")


def equivalent(a, b):
    if isinstance(a, (tuple, list)):
        return isinstance(b, (tuple, list)) and len(a) == len(b) and all(
            equivalent(x, y) for x, y in zip(a, b))
    if a is None or b is None:
        return a is b
    return math.isclose(a, b, rel_tol=0, abs_tol=1e-13)


def check_roster(corpus):
    seen = {key: set() for key in ("thread_hash", "message_id_hash", "sample_sha256", "record_sha256")}
    strata, medians = defaultdict(dict), {}
    by_author = defaultdict(list)
    for e in corpus["endpoints"]:
        require(e["id"] not in medians, "endpoint reused")
        by_author[e["author"]].append((e["list"], e["era"]))
        require(e["era"] in {0, 1} and len(e["messages"]) == 8, "endpoint era or quota")
        dates = []
        for m in e["messages"]:
            for key, values in seen.items():
                require(m[key] not in values, f"reused {key}")
                values.add(m[key])
            day = date.fromisoformat(m["date"])
            require(day.year in ((1999, 2000), (2008, 2009))[e["era"]], "message outside era")
            dates.append(day.toordinal())
        require(set(e["features"]) == set(FAMILIES), "feature families")
        for family, hist in e["features"].items():
            require(all(type(n) is int and n >= 0 for n in hist.values()), "invalid frequency")
            if family != "punctuation":
                require(sum(hist.values()) == 400, f"{family} quota")
        medians[e["id"]] = median(dates)
        strata[e["list"]][e["id"]] = e
    require(set(by_author) == set(corpus["authors"]), "contributor roster")
    for author, values in by_author.items():
        board = corpus["authors"][author]["list"]
        require(sorted(values) == [(board, 0), (board, 1)], "cross-list or repeated author")
    return strata, medians


def check_archived_messages(corpus):
    """Recover each sampled message with the pinned cleaner, re-tokenize and recount independently."""
    import re
    from datetime import timezone
    from email import message_from_bytes
    from email.parser import BytesHeaderParser
    from email.utils import parseaddr, parsedate_to_datetime
    if __package__:
        from . import acquire, prepare
    else:
        import acquire
        import prepare

    manifest = {r["id"]: r for r in json.loads((HERE / "sources.json").read_text())}
    messages = defaultdict(dict)
    hist = defaultdict(lambda: {f: Counter() for f in FAMILIES})
    words = re.compile(r"[a-zA-Z]+(?:'[a-zA-Z]+)*")
    vocabulary = set((HERE / "PROTOCOL.md").read_text().split("```")[1].split())
    punct = dict(comma=",", period=".", colon=":", semicolon=";", question="?",
                 exclamation="!", parenthesis="()", quotation='"“”', apostrophe="'", hyphen="-")
    for e in corpus["endpoints"]:
        for m in e["messages"]:
            by_ordinal = messages[m["source"]]
            require(m["mbox_record"] not in by_ordinal, "archival locator collision")
            by_ordinal[m["mbox_record"]] = (e, m)
    restored = 0
    graph, membership = defaultdict(set), {}
    header_parser = BytesHeaderParser()
    for key, pin in manifest.items():
        if pin["kind"] != "mbox":
            continue
        selected = messages.get(key, {})
        archive = acquire.canonical(manifest[key], gzip.decompress((acquire.CACHE / key).read_bytes()))
        require(sha256(archive).hexdigest() == manifest[key]["canonical_sha256"], "archive pin")
        for i, raw in enumerate(prepare.envelope_parts(archive), 1):
            headers = header_parser.parsebytes(raw)
            ids = prepare.MID.findall(str(headers.get("Message-ID", "")))
            try:
                sent = parsedate_to_datetime(str(headers["Date"]))
                day = sent.astimezone(timezone.utc).date() if sent.tzinfo else sent.date()
            except (ValueError, TypeError, OverflowError, IndexError):
                continue
            if len(ids) != 1 or day.year not in {1999, 2000, 2008, 2009}:
                continue
            mid = ids[0].lower()
            subject = prepare.normalized(prepare.bare_subject(prepare.decoded(headers.get("Subject"))))
            links = [v.lower() for col in ("References", "In-Reply-To")
                     for v in prepare.MID.findall(str(headers.get(col, "")))]
            if subject:
                links.append(f"subject:{pin['list']}:{day.year}:{subject}")
            graph[mid].update(links)
            for neighbor in links:
                graph[neighbor].add(mid)
            if i not in selected:
                continue
            e, m = selected[i]
            require(day.isoformat() == m["date"] and sha256(mid.encode()).hexdigest() == m["message_id_hash"],
                    "original message date or ID")
            membership[mid] = m["thread_hash"]
            require(sha256(raw).hexdigest() == m["record_sha256"], "selected message bytes")
            name = corpus["authors"][e["author"]]["normalized_name"]
            require(prepare.normalized(parseaddr(prepare.decoded(headers.get("From")))[0]) == name,
                    "selected sender differs from cohort")
            text, _ = prepare.sample(prepare.plain(message_from_bytes(raw)), name)
            require(sha256(text.encode()).hexdigest() == m["sample_sha256"], "cleaned sample pin")
            tokens = words.findall(text.lower())
            require(len(tokens) == 50, "per-message word quota")
            for word in tokens:
                hist[e["id"]]["function"][word if word in vocabulary else "_other"] += 1
                n = len(word.replace("'", ""))
                hist[e["id"]]["length"][str(n) if n <= 10 else "11-12" if n <= 12 else "13+"] += 1
            for category, marks in punct.items():
                count = sum(text.count(mark) for mark in marks)
                if count:
                    hist[e["id"]]["punctuation"][category] += count
            restored += 1
    require(restored == len(corpus["endpoints"]) * 8, "missing source record")
    for e in corpus["endpoints"]:
        require(hist[e["id"]] == e["features"], "recounted histograms")
    visited = set()
    for start in membership:
        require(start not in visited, "two selected messages in connected original thread")
        component, todo = {start}, [start]
        while todo:
            new = graph[todo.pop()] - component
            component.update(new)
            todo.extend(new)
        require(sha256(min(component).encode()).hexdigest() == membership[start],
                "thread ID differs from connected component minimum")
        visited.update(component)
    return restored


def coefficient(left, right):
    n, m = sum(left.values()), sum(right.values())
    return math.fsum(math.sqrt(v / n) * math.sqrt(right.get(k, 0) / m)
                     for k, v in left.items()) if n and m else 0.0


def select_threshold(rows):
    positive, negative = (sorted(r["score"] for r in rows if r["same"] == truth)
                          for truth in (True, False))
    if not positive or len(negative) < 20:
        return None
    allowed = len(negative) // 20
    choices = [*positive, *negative, math.nextafter(max(max(positive), max(negative)), math.inf)]
    options = []
    for cutoff in choices:
        fp = len(negative) - bisect_left(negative, cutoff)
        if fp <= allowed:
            tp = len(positive) - bisect_left(positive, cutoff)
            options.append((tp, -fp, cutoff))
    return max(options)[2]


def reconstruct(strata, medians, published):
    actual = {tuple(r["endpoints"]): r for r in published}
    require(len(actual) == len(published), "duplicate published dyad")
    reconstructed = []
    for board, es in strata.items():
        local = []
        for a, b in product(es.values(), repeat=2):
            if (a["era"], b["era"]) != (0, 1):
                continue
            ids = (a["id"], b["id"])
            gap = (medians[b["id"]] - medians[a["id"]]) / 365.2425
            if not 7 <= gap <= 13:
                continue
            observed = actual.pop(ids, None)
            require(observed is not None, "missing eligible dyad")
            authors = (a["author"], b["author"])
            require(tuple(observed["authors"]) == authors and observed["list"] == board
                    and observed["same"] == (authors[0] == authors[1]), "dyad label")
            families = [coefficient(a["features"][f], b["features"][f]) for f in FAMILIES]
            for family, v in zip(FAMILIES, families):
                require(equivalent(v, observed["family_scores"][family]), "family score")
            score = math.fsum(families) / 3
            require(equivalent(score, observed["scores"]["primary"]), "normalized primary score")
            local.append(dict(authors=authors, same=authors[0] == authors[1], score=score,
                              board=board, observed=observed))
        for r in local:
            held = set(r["authors"])
            training = [x for x in local if held.isdisjoint(x["authors"])]
            p = sum(x["same"] for x in training)
            o = r["observed"]
            require((p, len(training) - p) == (o["train_positives"], o["train_negatives"]),
                    "author-disjoint training counts")
            cutoff = select_threshold(training)
            require(equivalent(cutoff, o["cutoffs"]["primary"]), "fold operating point")
            decision = None if cutoff is None else r["score"] >= cutoff
            require(decision is o["predict"]["primary"], "held-out decision")
            r["result"] = None if decision is None else (
                ("tp" if decision else "fn") if r["same"] else ("fp" if decision else "tn"))
        reconstructed.extend(local)
    require(not actual, "ineligible published dyads")
    return reconstructed


def rates(cm):
    return {k: cm[a] / (cm[a] + cm[b]) if cm[a] + cm[b] else None
            for k, (a, b) in RATE_KEYS.items()}


def uncertainty(rows, strata, cm, official):
    rng = random.Random(3001)
    draws = defaultdict(list)
    groups = [sorted({e["author"] for e in strata[k].values()}) for k in sorted(strata)]
    z = NormalDist().inv_cdf(0.975)
    for rate, (a, b) in RATE_KEYS.items():
        success, n = cm[a], cm[a] + cm[b]
        ci = None
        if n:
            center = (success + z*z/2) / (n + z*z)
            radius = z * math.sqrt(success*(1-success/n) + z*z/4) / (n+z*z)
            ci = [max(0., center-radius), min(1., center+radius)]
        require(equivalent(ci, official["wilson95"][rate]), "Wilson interval")
    for _ in range(DRAWS):
        weights = Counter(author for g in groups for author in rng.choices(g, k=len(g)))
        weighted = Counter()
        for r in rows:
            a, b = r["authors"]
            if r["result"]:
                weighted[r["result"]] += weights[a] * (1 if a == b else weights[b])
        for rate, v in rates(weighted).items():
            if v is not None:
                draws[rate].append(v)
    for rate, values in draws.items():
        percentiles = quantiles(values, n=1000, method="inclusive")
        ci = [percentiles[24], percentiles[974]]
        comparison = official["bootstrap_clustered_by_author_stratified_by_list"][rate]
        require(equivalent(ci, comparison["ci95"]) and len(values) == comparison["usable_draws"],
                "stratified author bootstrap")
    require(official["bootstrap_draws"] == DRAWS, "bootstrap size")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archives", action="store_true",
                    help="Also recount every selected 50-word sample from the local pinned archives.")
    args = ap.parse_args()
    corpus = json.loads((HERE / "corpus.json").read_text())
    strata, medians = check_roster(corpus)
    restored = check_archived_messages(corpus) if args.archives else None
    folds = [json.loads(line) for line in (HERE / "folds.jsonl").read_text().splitlines()]
    official = json.loads((HERE / "validation.json").read_text())
    rows = reconstruct(strata, medians, folds)
    cm = Counter(r["result"] for r in rows if r["result"])
    require(all(cm[k] == official["counts"][k] for k in ["tp", "fn", "fp", "tn"]), "overall counts")
    require(official["eligible_dyads"] == len(rows), "eligible denominator")
    outcomes = rates(cm)
    require(all(equivalent(v, official["rates"][k]) for k, v in outcomes.items()), "pooled rates")
    uncertainty(rows, strata, cm, official)
    intervals = official["bootstrap_clustered_by_author_stratified_by_list"]
    adequate = all(intervals.get(r, {}).get("usable_draws", 0) >= 0.95*DRAWS for r in RATE_KEYS)
    lower, upper = ("sensitivity", 0, 0.60), ("false_positive", 1, 0.10)
    interval_pass = []
    for k, i, limit in (lower, upper):
        bounds = (official["wilson95"].get(k), intervals.get(k, {}).get("ci95"))
        interval_pass.append(all(b is not None and (b[i] >= limit if i == 0 else b[i] <= limit)
                                 for b in bounds))
    positives, negatives = cm["tp"] + cm["fn"], cm["fp"] + cm["tn"]
    gate = (len(rows) == sum(cm.values()) and positives >= 20 and negatives >= 100 and adequate
            and outcomes["sensitivity"] >= 0.8 and outcomes["false_positive"] <= 0.05
            and all(interval_pass))
    require(bool(gate) is official["gate_passed"], "frozen gate decision")
    by_list = {}
    for board in strata:
        local = [r for r in rows if r["board"] == board]
        c = Counter(r["result"] for r in local if r["result"])
        require(all(c[k] == official["by_list"][board]["counts"][k] for k in ["tp","fn","fp","tn"]),
                "list counts")
        by_list[board] = dict(eligible=len(local), missing=len(local)-sum(c.values()),
                              counts={k: c[k] for k in ("tp", "fn", "fp", "tn")})
    print(json.dumps(dict(by_list=by_list, gate_passed=bool(gate), eligible=len(rows), predicted=sum(cm.values()), withheld=len(rows)-sum(cm.values()),
                          positive_denominator=cm["tp"]+cm["fn"], negative_denominator=cm["fp"]+cm["tn"],
                          counts=dict(cm), authors=len(corpus["authors"]), unique_threads=len(medians)*8,
                          archived_samples_recounted=restored), indent=2))


if __name__ == "__main__":
    main()
