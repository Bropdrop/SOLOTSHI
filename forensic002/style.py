"""Exploratory raw-style rates on admitted control functions and eligible control pairs."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from forensic002.audit import body_key, intervals
from forensic002.study import CACHE, STUDY, save
from forensic002.validate import eligible_panel, verify_control_registry
from scripts.extract_fingerprints import canonical_file, parser, span, walk


MEASURES = {
    "indent_starts_tab": ("first_tab", "indented_lines", 1),
    "trailing_horizontal_space": ("trailing_space", "nonblank_lines", 1),
    "blank_interior_lines": ("blank_lines", "interior_lines", 1),
    "identifiers_containing_underscore": ("underscore_names", "identifier_occurrences", 1),
    "identifiers_lower_camel": ("lower_camel_names", "identifier_occurrences", 1),
    "comments_per_100_code_tokens": ("comments", "code_tokens", 100),
    "line_comment_share": ("line_comments", "comments", 1),
    "comment_ends_sentence_punctuation": ("terminal_punctuation", "nonempty_comments", 1),
    "mean_words_per_comment": ("comment_words", "comments", 1),
}
NAME_TYPES = {"identifier", "field_identifier", "type_identifier", "namespace_identifier", "statement_identifier"}


def raw_body(body, lines):
    tally = Counter()
    examples = {}
    def event(name, loc, count=1):
        tally[name] += count
        if count:
            examples.setdefault(name, loc)
    # Exclude the first and last physical lines, even if the braces stand alone.
    for index in range(body.start_point.row + 1, body.end_point.row):
        text = lines[index].rstrip(b"\r\n")
        loc = [index + 1] * 2
        event("interior_lines", loc)
        if not text.strip():
            event("blank_lines", loc)
            continue
        event("nonblank_lines", loc)
        if text.startswith((b" ", b"\t")):
            event("indented_lines", loc)
            if text.startswith(b"\t"):
                event("first_tab", loc)
        if text.endswith((b" ", b"\t")):
            event("trailing_space", loc)
    _, count = body_key(body)
    tally["code_tokens"] += count
    for n in walk(body):
        if n.type in NAME_TYPES:
            loc = span(n)
            event("identifier_occurrences", loc)
            if b"_" in n.text:
                event("underscore_names", loc)
            if re.fullmatch(rb"[a-z][A-Za-z0-9]*", n.text) and re.search(rb"[A-Z]", n.text):
                event("lower_camel_names", loc)
        if n.type != "comment":
            continue
        loc = span(n)
        event("comments", loc)
        raw = n.text
        if raw.startswith(b"//"):
            event("line_comments", loc)
            raw = raw[2:]
        elif raw.startswith(b"/*") and raw.endswith(b"*/"):
            raw = raw[2:-2]
        raw = raw.strip()
        if raw:
            event("nonempty_comments", loc)
            if raw.endswith((b".", b"!", b"?")):
                event("terminal_punctuation", loc)
        words = len(re.findall(rb"[A-Za-z]+", raw))
        event("comment_words", loc, words)
    return tally, examples


def raw_project(row, src):
    tally, witnesses = Counter(), {}
    num_functions = 0
    for f in row["files"]:
        data = canonical_file(src, row["id"], f["path"]).read_bytes()
        if sha256(data).hexdigest() != f["sha256"]:
            raise ValueError(f"source member mismatch: {row['id']}/{f['path']}")
        lines = data.splitlines(keepends=True)
        allowed = intervals(f, len(lines))
        root = parser(f.get("language", row["language"])).parse(data).root_node
        for n in walk(root):
            if n.type != "function_definition" or n.has_error:
                continue
            a, b = span(n)
            if not any(lo <= a and b <= hi for lo, hi in allowed):
                continue
            body = n.child_by_field_name("body")
            if body is None or body.type != "compound_statement" or any(
                ch.type in {"lambda_expression", "function_definition"} or ch.type.startswith("preproc_")
                for ch in walk(body)
            ):
                continue
            num_functions += 1
            counts, anchors = raw_body(body, lines)
            tally.update(counts)
            for key, loc in anchors.items():
                witnesses.setdefault(key, {"path": f["path"], "file_sha256": f["sha256"], "lines": loc})
    rates = {}
    for key, (a, b, scale) in MEASURES.items():
        rates[key] = {"numerator": tally[a], "denominator": tally[b],
                      "rate": scale * tally[a] / tally[b] if tally[b] else None,
                      "first_positive_numerator_example": witnesses.get(a)}
    return {"admitted_functions": num_functions, "counts": dict(tally), "rates": rates}


def summarize(pairs, auth, key, projects):
    result = {}
    for measure in MEASURES:
        groups = {"same_author": [], "different_author": []}
        missing = Counter()
        for a, b in pairs:
            label = "same_author" if auth[a] == auth[b] else "different_author"
            x = projects[key[a]]["rates"][measure]["rate"]
            y = projects[key[b]]["rates"][measure]["rate"]
            if x is None or y is None:
                missing[label] += 1
            else:
                groups[label].append(abs(x - y))
        result[measure] = {label: {"observed_pairs": len(vals), "missing_pairs": missing[label],
                                  "median_absolute_rate_difference": median(vals) if vals else None}
                           for label, vals in groups.items()}
    return result


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, default=CACHE)
    p.add_argument("--output", type=Path, default=STUDY / "results/raw_style.json")
    args = p.parse_args()
    rows = json.loads((args.cache / "panel.json").read_text())
    verify_control_registry(rows)
    fingerprints = json.loads((args.cache / "fingerprints.json").read_text())["projects"]
    projects = {row["id"]: raw_project(row, args.cache / "src") for row in rows}
    for i, project in projects.items():
        if project["admitted_functions"] != fingerprints[i]["coverage"].get("functions", 0):
            raise ValueError(f"style and structural admission disagree: {i}")
    pairs, auth, _, key, omissions = eligible_panel(rows, fingerprints)
    save(args.output, {
        "scope": "Exploratory control-only summaries. Raw bytes of the same admitted compound bodies; no score, classifier fit, threshold or gate inference. Positive and negative pairs use the structural study's metadata eligibility.",
        "definitions": {k: {"numerator": a, "denominator": b, "multiplier": m} for k, (a,b,m) in MEASURES.items()},
        "units": "Raw style rates count occurrences. Lines exclude both brace endpoints of every body. Indented means a nonblank interior line beginning with a space or tab. Lower camel means ASCII lower-leading alphanumeric identifier containing an uppercase letter. ASCII word runs comprise one or more A–Z/a–z. Comment punctuation is final period, question mark or exclamation mark after stripping delimiters and edge whitespace. Code tokens follow the exact-token audit including braces. Null means zero exposure.",
        "limitations": "Identifier counts include library and API names. Interior lines include comments. One-line bodies supply no line-layout observations. Different endpoint sizes, dialects and domains affect opportunity. Pairs share endpoints, and these medians are descriptive.",
        "projects": projects, "eligible_pairs": len(pairs), "omissions": omissions,
        "drift": summarize(pairs, auth, key, projects),
    })


if __name__ == "__main__":
    main()
