"""Target-free contamination audit of raw member bytes and exact retained body tokens."""
import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from forensic002.study import CACHE, STUDY, save
from forensic002.validate import verify_control_registry
from scripts.acquire_sources import digest
from scripts.extract_fingerprints import canonical_file, parser, span, walk


MIN_TOKENS = 20
ATOMIC = {"string_literal", "raw_string_literal", "char_literal", "number_literal", "user_defined_literal"}


def body_key(body):
    stream = sha256()
    count = 0
    stack = [body]
    while stack:
        n = stack.pop()
        if n.type == "comment" or n.is_missing:
            continue
        if n.children and n.type not in ATOMIC:
            stack.extend(reversed(n.children))
            continue
        raw = n.text
        stream.update(len(raw).to_bytes(8, "big"))
        stream.update(raw)
        count += 1
    return stream.hexdigest(), count


def intervals(member, length):
    include = member.get("include_lines")
    spans = sorted(include if include is not None else [[1, length]] if length else [])
    merged = []
    for a, b in spans:
        if not 1 <= a <= b <= length:
            raise ValueError("invalid inclusive admission range")
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    for x, y in member.get("exclude_lines", []):
        if not 1 <= x <= y <= length:
            raise ValueError("invalid exclusion")
        new = []
        for a, b in merged:
            if x > b or y < a:
                new.append([a, b])
                continue
            if a < x:
                new.append([a, x - 1])
            if y < b:
                new.append([y + 1, b])
        merged = new
    return merged


def duplicates(index, key_name, descriptions):
    results = []
    for key, hits in sorted(index.items()):
        ids = sorted({h["endpoint"] for h in hits})
        if len(ids) < 2:
            continue
        pairs = []
        for a, b in combinations(ids, 2):
            left, right = descriptions[a], descriptions[b]
            pairs.append({"endpoints": [a, b], "same_person": left["author"] == right["author"],
                          "same_declared_lineage": left["lineage"].strip().casefold() == right["lineage"].strip().casefold(),
                          "same_declared_project": left["project"].strip().casefold() == right["project"].strip().casefold()})
        results.append({key_name: key, "endpoint_pairs": pairs, "occurrences": hits})
    return results


def audit(rows, src, archive_root=None):
    raw_members, bodies = defaultdict(list), defaultdict(list)
    meta, corpus_counts = {}, Counter()
    for row in sorted(rows, key=lambda r: r["id"]):
        ident = row["id"]
        if archive_root is not None and digest(archive_root / ident) != row["sha256"]:
            raise ValueError(f"archive mismatch for {ident}")
        stats = Counter()
        meta[ident] = {k: row[k] for k in ("author", "project", "lineage", "language", "year", "sha256")}
        for f in sorted(row["files"], key=lambda m: m["path"]):
            path = f["path"]
            data = canonical_file(src, ident, path).read_bytes()
            h = sha256(data).hexdigest()
            if h != f["sha256"]:
                raise ValueError(f"source member mismatch for {ident}/{path}")
            language = f.get("language", row["language"])
            ranges = intervals(f, len(data.splitlines()))
            base = {"endpoint": ident, "path": path, "file_sha256": h}
            raw_members[h].append({**base, "language": language, "admitted_line_intervals": ranges})
            stats["source_members"] += 1
            root = parser(language).parse(data).root_node
            for n in walk(root):
                if n.type != "function_definition":
                    continue
                stats["candidate_functions"] += 1
                a, b = span(n)
                if not any(low <= a and b <= high for low, high in ranges):
                    stats["outside_admission"] += 1
                    continue
                body = n.child_by_field_name("body")
                if n.has_error or body is None or body.type != "compound_statement":
                    stats["parse_omissions"] += 1
                    continue
                if any(ch.type in {"lambda_expression", "function_definition"} or ch.type.startswith("preproc_")
                       for ch in walk(body)):
                    stats["nested_or_preprocessor_omissions"] += 1
                    continue
                key, size = body_key(body)
                bodies[key].append({**base, "function_lines": [a, b], "body_lines": span(body), "token_count": size})
                stats["admitted_functions"] += 1
                if size >= MIN_TOKENS:
                    stats["at_least_20_tokens"] += 1
        meta[ident]["coverage"] = dict(stats)
        corpus_counts.update(stats)
    raw = duplicates(raw_members, "member_sha256", meta)
    matches = duplicates(bodies, "body_token_sha256", meta)
    long = [r for r in matches if r["occurrences"][0]["token_count"] >= MIN_TOKENS]
    short = [r for r in matches if r["occurrences"][0]["token_count"] < MIN_TOKENS]
    return {
        "protocol": "All registered controls. First compare complete raw member bytes, even when attribution restricts line ranges. Separately compare exact source-order tree-sitter body tokens in wholly admitted functions, including punctuation, identifier spelling and literal bytes. Remove comments and inter-token layout. Hash each token's 8-byte big-endian length followed by its bytes with SHA-256. Cross-endpoint groups use distinct endpoint IDs and include same-author and shared-lineage annotations.",
        "nontrivial_threshold_body_tokens_including_braces": MIN_TOKENS,
        "limitations": "A raw file match can cover disjoint attributed lines. Equal short or long bodies can arise from boilerplate or convergent conventional implementation. Absence does not screen renamed, edited, partial, generated, preprocessed, externally copied code outside this finite corpus, or parser omissions. Signatures and C++ constructor initializer lists precede the compound body and are outside the token comparison. Identical spelling can denote different behavior. Grammar-specific token boundaries can differ across dialects.",
        "endpoints": meta, "coverage": dict(corpus_counts),
        "counts": {"endpoints": len(rows), "distinct_raw_member_digests": len(raw_members),
                   "distinct_body_token_digests": len(bodies), "cross_endpoint_raw_groups": len(raw),
                   "cross_endpoint_nontrivial_body_groups": len(long), "cross_endpoint_short_body_groups": len(short)},
        "identical_raw_members": raw, "exact_nontrivial_bodies": long, "exact_short_bodies": short,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, default=CACHE)
    p.add_argument("--output", type=Path, default=STUDY / "results/source_audit.json")
    args = p.parse_args()
    rows = []
    for path in sorted((STUDY / "corpus").glob("*.json")):
        rows.extend(json.loads(path.read_text()))
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("duplicate endpoint identifier")
    verify_control_registry(rows)
    report = audit(rows, args.cache / "src", args.cache / "artifacts")
    save(args.output, report)
    print(report["counts"])


if __name__ == "__main__":
    main()
