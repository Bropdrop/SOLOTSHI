#!/usr/bin/env python3
"""Exhaustive zero/nonzero truth tables for a restricted, side-effect-free predicate language."""
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path

if __package__:
    from .extract_fingerprints import canonical_file, exclude_ranges, named, parser, span, walk
    from .stats_common import select_controls, write_json
else:
    from extract_fingerprints import canonical_file, exclude_ranges, named, parser, span, walk
    from stats_common import select_controls, write_json


class Unsupported(ValueError):
    pass


def integral_type(n, language):
    if n is None or n.type not in {"primitive_type", "sized_type_specifier"}:
        raise Unsupported("non-builtin scalar type")
    words = n.text.split()
    if words == [b"bool"] and language == "cpp" or words == [b"_Bool"] and language == "c":
        return "bool"
    if words and set(words) <= {b"char", b"signed", b"unsigned", b"short", b"int", b"long"}:
        return "int"
    raise Unsupported("non-integral or environment-defined type")


def expression(n, args, width):
    """Return truth-vector, Boolean-valued flag and syntactically literal-zero flag."""
    if n is None:
        raise Unsupported("no expression")
    children = named(n)
    if n.type in {"parenthesized_expression", "condition_clause"} and len(children) == 1:
        return expression(children[0], args, width)
    if n.type == "identifier" and n.text in args:
        value, typ = args[n.text]
        return value, typ == "bool", False
    if n.type in {"true", "false"} or n.type == "number_literal" and n.text in {b"0", b"1"}:
        zero = n.text in {b"false", b"0"}
        return (0 if zero else width), True, zero
    op = n.child_by_field_name("operator")
    op = op.type if op else None
    if n.type == "unary_expression" and op in {"!", "not"}:
        inner = expression(n.child_by_field_name("argument"), args, width)
        return width ^ inner[0], True, False
    if n.type == "binary_expression":
        a, ab, az = expression(n.child_by_field_name("left"), args, width)
        b, bb, bz = expression(n.child_by_field_name("right"), args, width)
        if op in {"&&", "and"}:
            return a & b, True, False
        if op in {"||", "or"}:
            return a | b, True, False
        # Equality of arbitrary integers is not characterized by truth values.
        if op in {"==", "!=", "not_eq"} and (ab and bb or az or bz):
            return ((width ^ (a ^ b)) if op == "==" else a ^ b), True, False
    raise Unsupported("expression outside predicate fragment")


def paths(stmt, active, args, width, result, returned):
    kind = stmt.type
    if kind in {"compound_statement", "else_clause"}:
        for child in named(stmt):
            result, returned = paths(child, active & ~returned, args, width, result, returned)
        return result, returned
    if kind == "if_statement":
        cond = expression(stmt.child_by_field_name("condition"), args, width)[0]
        result, returned = paths(stmt.child_by_field_name("consequence"), active & cond, args, width, result, returned)
        alt = stmt.child_by_field_name("alternative")
        if alt is not None:
            result, returned = paths(alt, active & ~cond, args, width, result, returned)
        return result, returned
    if kind == "return_statement" and len(named(stmt)) == 1:
        value, binary, _ = expression(named(stmt)[0], args, width)
        if not binary and args[None] != "bool":
            raise Unsupported("raw integer return")
        return result | (active & value), returned | active
    raise Unsupported("statement outside predicate fragment")


def signature(fn, language):
    if fn.has_error:
        raise Unsupported("syntax recovery")
    result_type = integral_type(fn.child_by_field_name("type"), language)
    decl = fn.child_by_field_name("declarator")
    if decl is None or decl.type != "function_declarator":
        raise Unsupported("complex declarator")
    parameters = named(decl.child_by_field_name("parameters"))
    if not 1 <= len(parameters) <= 4:
        raise Unsupported("unsupported arity")
    vectors = tuple(product((False, True), repeat=len(parameters)))
    width = (1 << len(vectors)) - 1
    args = {None: result_type}
    for i, p in enumerate(parameters):
        typ = p.child_by_field_name("type")
        var = p.child_by_field_name("declarator")
        if p.type != "parameter_declaration" or var is None or var.type != "identifier":
            raise Unsupported("complex parameter")
        for child in named(p):
            if child not in (typ, var) and not (child.type == "type_qualifier" and child.text == b"const"):
                raise Unsupported("nontrivial parameter modifier")
        if var.text in args:
            raise Unsupported("ambiguous parameter")
        table = sum(1 << j for j, row in enumerate(vectors) if row[i])
        args[var.text] = (table, integral_type(typ, language))
    body = fn.child_by_field_name("body")
    if body is None or body.type != "compound_statement":
        raise Unsupported("unmodeled body")
    truth, returned = paths(body, width, args, width, 0, 0)
    if returned != width:
        raise Unsupported("possible fallthrough")
    # Encode outputs in lexicographic argument order 00, 01, 10, 11, etc.
    table = "".join("1" if truth & (1 << i) else "0" for i in range(len(vectors)))
    return f"arity{len(parameters)}:{table}"


def analyze(files, controls, src):
    projects = {}
    occurrences = defaultdict(lambda: defaultdict(list))
    for row in files:
        if row.get("include") is not True:
            continue
        ident = row["artifact"]
        record = projects.setdefault(ident, {"candidate_functions": 0, "eligible_functions": 0,
                                             "omission_reasons": Counter(), "signatures": Counter()})
        original = canonical_file(src, ident, row["path"]).read_bytes()
        actual_hash = hashlib.sha256(original).hexdigest()
        if actual_hash != row["sha256"]:
            raise ValueError(f"Unexpected member digest for {ident}/{row['path']}")
        excluded = row.get("exclude_lines", [])
        root = parser(row["language"]).parse(exclude_ranges(original, excluded)).root_node
        for fn in walk(root):
            if fn.type != "function_definition":
                continue
            record["candidate_functions"] += 1
            start, end = span(fn)
            try:
                if any(a <= end and b >= start for a, b in excluded):
                    raise Unsupported("overlap with masked lines")
                key = signature(fn, row["language"])
            except Unsupported as err:
                record["omission_reasons"][str(err)] += 1
                continue
            record["eligible_functions"] += 1
            record["signatures"][key] += 1
            occurrences[key][ident].append({"path": row["path"], "lines": [start, end],
                                            "sha256": row["sha256"]})
    all_authors = sorted({r["author"] for i, r in controls.items() if i in projects})
    pairs = {}
    for left in ("e4m201", "e4m200"):
        for right in ("btc010", "btc-nov08", "btc013"):
            if left not in projects or right not in projects:
                continue
            shared = set(projects[left]["signatures"]) & set(projects[right]["signatures"])
            pairs[f"{left}/{right}"] = sorted(shared)
    frequencies = {}
    for key, hits in sorted(occurrences.items()):
        frequencies[key] = sorted({controls[i]["author"] for i in hits if i in controls})
    return {
        "scope": "Exact behavior on lexicographic zero/nonzero inputs within the documented pure built-in predicate fragment. No checks outside this fragment.",
        "projects": projects, "witnesses_by_signature_and_project": occurrences,
        "control_authors_in_corpus": all_authors, "control_authors_with_signature": frequencies,
        "shared_signatures": pairs, "primary_pair": ["e4m201", "btc010"],
    }


def main():
    if not Path("reports/control_validation.json").is_file():
        raise SystemExit("Run the control-validation stage before opening the target comparison")
    files = json.loads(Path(".cache/boundaries.json").read_text())["files"]
    controls, _ = select_controls(json.loads(Path("evidence/controls.json").read_text()))
    result = analyze(files, controls, Path(".cache/src"))
    write_json("reports/semantic.json", result)


if __name__ == "__main__":
    main()
