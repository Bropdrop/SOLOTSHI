#!/usr/bin/env python3
"""Post-unblinding sensitivity to parsing source before locating excluded line ranges."""
from collections import Counter
from pathlib import Path

from compare_authors import PRIMARY, compare
from extract_fingerprints import (FlowGraph, Observations, canonical_file, exclude_ranges,
                                  parser, span, structural, walk)
from stats_common import FAMILIES, read_json, write_json
from validate_controls import validate


def admitted(root, ranges):
    functions = {}
    for fn in walk(root):
        if fn.type != "function_definition" or fn.has_error:
            continue
        start, end = span(fn)
        if any(a <= end and b >= start for a, b in ranges):
            continue
        body = fn.child_by_field_name("body")
        if body is None or body.type != "compound_statement":
            continue
        if any(n.type in {"function_definition", "lambda_expression"} or n.type.startswith("preproc_")
               for n in walk(body)):
            continue
        functions[(start, end, fn.start_byte, fn.end_byte)] = body
    return functions


def audit():
    if not Path("reports/comparisons.json").exists():
        raise SystemExit("Post hoc audit runs after published primary comparisons")
    records = read_json(".cache/fingerprints.json")["files"]
    changes = []
    for record in records:
        bounds = record["coverage"]["excluded_line_ranges"]
        if not bounds:
            continue
        source = canonical_file(Path(".cache/src"), record["artifact"], record["path"]).read_bytes()
        grammar = parser(record["language"])
        original = admitted(grammar.parse(source).root_node, bounds)
        masked = admitted(grammar.parse(exclude_ranges(source, bounds)).root_node, bounds)
        out = Observations()
        coverage = Counter()
        for body in original.values():
            structural(body, out)
            graph = FlowGraph()
            graph.emit(body, out)
            coverage["body_bytes"] += body.end_byte - body.start_byte
            coverage["functions"] += 1
            coverage["flow_functions"] += int(not graph.unsupported)
        changed = [f for f in FAMILIES if out.counts[f] != record["features"][f]]
        if changed or original.keys() != masked.keys():
            changes.append({"artifact": record["artifact"], "path": record["path"], "sha256": record["sha256"],
                            "original_only": [list(k[:2]) for k in sorted(original.keys() - masked.keys())],
                            "masked_only": [list(k[:2]) for k in sorted(masked.keys() - original.keys())],
                            "changed_families": changed, "original_functions": len(original),
                            "masked_functions": len(masked)})
            for f in FAMILIES:
                record["features"][f] = out.counts[f]
                record["examples"][f] = out.examples[f]
            for key in ("functions", "flow_functions", "body_bytes"):
                record["coverage"][key] = coverage[key]
    controls = read_json("evidence/controls.json")
    validation = validate(records, controls)
    comparisons = compare(records, controls, read_json("evidence/targets.json"), validation)
    def summary(v, c):
        primary = next(p for p in c["target_pairs"] if p["artifacts"] == list(PRIMARY))
        s = v["scores"]["primary"]
        return {"gate_passes": v["gate"]["passes"], "control_auc": s["auc"],
                "errors": s["errors"], "holm_p": s["permutation"]["holm_p"],
                "target": primary["comparisons"]["primary_score"],
                "rare_counts": c["primary_pattern_screen"]["counts"]}
    answer = {
        "timing": "Post-result boundary sensitivity. Frozen primary parses after masking. Alternate parses the full original file then excludes each function whose original span touches any mask.",
        "unit": "Admitted original bytes and reviewed line intervals are identical; same structural and statistical algorithms used on both function selections.",
        "files_with_changed_spans_or_primary_features": changes,
        "frozen": summary(read_json("reports/control_validation.json"), read_json("reports/comparisons.json")),
        "original_span": summary(validation, comparisons)}
    write_json("reports/masking_sensitivity.json", answer)


if __name__ == "__main__":
    audit()
