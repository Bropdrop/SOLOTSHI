#!/usr/bin/env python3
"""Exploratory text and redundancy screens. A hit is a review lead."""
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import re

from extract_fingerprints import canonical_file, exclude_ranges, parser, span, walk
from stats_common import read_json, select_controls, write_json

WORDS = re.compile(rb"\b[A-Za-z]+\b")
FUNCTION_WORDS = set(b"a an and as at by for from in is it of on or that the this to was were with".split())
PRIMARY = ("e4m201", "btc010")


def observations(data, language):
    root = parser(language).parse(data).root_node
    for node in walk(root):
        if node.type == "comment":
            words = WORDS.findall(node.text.lower())
            for i in range(len(words) - 4):
                phrase = b" ".join(words[i:i + 5])
                yield "comment_five_words", hashlib.sha256(phrase).hexdigest(), span(node)
            for w, v in zip(words, words[1:]):
                if w == v and w in FUNCTION_WORDS:
                    yield "repeated_comment_word", w.decode(), span(node)
        elif node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (op is not None and op.type in {"&&", "||", "==", "!="}
                    and left is not None and right is not None
                    and left.type == right.type == "identifier" and left.text == right.text):
                yield "same_identifier_both_operands", op.type, span(node)


def main():
    if not Path("reports/control_validation.json").exists():
        raise SystemExit("run control validation first")
    controls, _ = select_controls(read_json("evidence/controls.json"))
    files = read_json(".cache/boundaries.json")["files"]
    present = defaultdict(lambda: defaultdict(set))
    example = defaultdict(dict)
    totals = defaultdict(Counter)
    for row in files:
        art, path = row["artifact"], row["path"]
        if not row["include"] or art not in {*PRIMARY, *controls}:
            continue
        original = canonical_file(Path(".cache/src"), art, path).read_bytes()
        source = exclude_ranges(original, row["exclude_lines"])
        for family, key, lines in observations(source, row["language"]):
            totals[art][family] += 1
            entry = family, key
            present[entry][art].add(path)
            if art in PRIMARY:
                example[entry].setdefault(art, {"artifact": art, "path": path, "lines": lines,
                                                  "file_sha256": row["sha256"]})
    shared = []
    counts = Counter()
    for (family, key), hits in sorted(present.items()):
        if not all(art in hits for art in PRIMARY):
            continue
        counts[family] += 1
        if family == "comment_five_words" and any(len(hits[x]) < 2 for x in PRIMARY):
            continue
        shared.append({"family": family, "id": key, "files_per_target": [len(hits[x]) for x in PRIMARY],
                       "control_authors": sorted({controls[k]["author"] for k in hits if k in controls}),
                       "examples": example[family, key]})
    write_json("reports/idioms.json", {
        "observations": totals, "shared_distinct_in_any_files": counts,
        "review_candidates": shared,
        "scope": "Unweighted, exploratory. Lowercased five-word comment windows within one comment; reporting requires two files per target. Repeated English function words and identical bare-name operands of four comparisons are narrow redundancy proxies. Intent or error requires manual review. No broad equivalence or common-bug claim."
    })


if __name__ == "__main__":
    main()
