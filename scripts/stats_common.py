"""Fit-free feature aggregation and label-blind pair scoring."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
import math
from pathlib import Path


FAMILIES = ("ast", "flow", "token", "expr")
SEED = 20081101
DRAWS = 999


def read_json(path):
    return json.loads(Path(path).read_text())


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def digest(obj):
    encoded = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    return sha256(encoded).hexdigest()


def select_controls(items):
    """Only independently attributed programs, one release per lineage."""
    seen = set()
    selected = {}
    omitted = {}
    for row in sorted(items, key=lambda r: (r.get("year") or 9999, r["id"])):
        ident = row["id"]
        if not row.get("corpus"):
            omitted[ident] = "outside control corpus"
        elif row.get("attribution_level") not in {"confirmed", "verified", "authenticated"}:
            omitted[ident] = "unverified author label"
        elif not all(row.get(k) for k in ("author", "project", "year")):
            omitted[ident] = "missing author, independent project or year"
        elif row["project"] in seen:
            omitted[ident] = "duplicate project lineage"
        else:
            selected[ident] = row
            seen.add(row["project"])
    return selected, omitted


def aggregate(files, ids):
    grouped = defaultdict(list)
    for record in files:
        if record["artifact"] in ids:
            grouped[record["artifact"]].append(record)
    projects = {}
    omitted = {}
    for ident in sorted(ids):
        counts = {family: Counter() for family in FAMILIES}
        coverage = Counter()
        languages = Counter()
        for record in grouped[ident]:
            cv = record["coverage"]
            for family in FAMILIES:
                counts[family].update(record["features"][family])
            eligible_bytes = cv.get("eligible_bytes", cv["bytes"])
            coverage["bytes"] += eligible_bytes
            coverage["original_bytes"] += cv["bytes"]
            for key in ("lines", "functions", "flow_functions", "body_bytes", "error_nodes",
                        "missing_nodes", "function_candidates"):
                if key not in cv:
                    continue
                coverage[key] += cv[key]
            languages[record["language"]] += eligible_bytes
        if not coverage["functions"] or not all(counts.values()):
            omitted[ident] = {"reason": "no eligible functions or empty primary family",
                              "files": len(grouped[ident]), **coverage,
                              "empty": [f for f in FAMILIES if not counts[f]]}
            continue
        majority = min(languages, key=lambda k: (-languages[k], k))
        projects[ident] = {"features": counts, "files": grouped[ident],
                           "info": {"files": len(grouped[ident]), **coverage,
                                    "language_bytes": dict(languages), "language": majority}}
    return projects, omitted


def blinded_scores(vectors, families=FAMILIES):
    """The only numerical pairing routine takes opaque IDs and feature counts."""
    norms = {opaque: {f: math.sqrt(sum(n * n for n in features[f].values()))
                      for f in families} for opaque, features in vectors.items()}
    out = []
    for a, b in combinations(sorted(vectors), 2):
        scores = {}
        for family in families:
            left, right = vectors[a][family], vectors[b][family]
            if len(left) > len(right):
                left, right = right, left
            numerator = sum(n * right.get(k, 0) for k, n in left.items())
            scores[family] = min(1., numerator / (norms[a][family] * norms[b][family]))
        out.append((a, b, scores))
    return out


def pair_scores(projects, families=FAMILIES):
    key = {digest(["FORENSIC-001-blind", ident]): ident for ident in projects}
    scores = blinded_scores({opaque: projects[ident]["features"] for opaque, ident in key.items()}, families)
    return {tuple(sorted((key[a], key[b]))): scores for a, b, scores in scores}


def mean_score(families, drop=None):
    values = [families[f] for f in FAMILIES if f != drop]
    return math.fsum(values) / len(values)


def config_hash(metadata, projects):
    # Authenticate exactly those inputs which establish eligibility and scores.
    return digest({"metadata": metadata, "features": {
        k: {"features": p["features"], "info": p["info"],
            "members": sorted((f["path"], f["sha256"]) for f in p["files"])}
        for k, p in projects.items()}})


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    left = int(pos)
    return ordered[left] + (ordered[min(left + 1, len(ordered) - 1)] - ordered[left]) * (pos - left)
