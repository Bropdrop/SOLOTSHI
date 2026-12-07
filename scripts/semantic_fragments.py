#!/usr/bin/env python3
"""Post-null semantic experiment for pure parameter guards and trivial return bodies."""
from collections import Counter, defaultdict
import hashlib
from itertools import product
from pathlib import Path
import re

if __package__:
    from .extract_fingerprints import canonical_file, named, parser, span, walk
    from .semantic_clones import Unsupported, expression, integral_type
    from .stats_common import read_json, select_controls, write_json
else:
    from extract_fingerprints import canonical_file, named, parser, span, walk
    from semantic_clones import Unsupported, expression, integral_type
    from stats_common import read_json, select_controls, write_json


def canonical_type(n, lang):
    cat = integral_type(n, lang)
    if cat == "bool":
        return cat
    words = n.text.decode("ascii").split()
    if "char" in words:
        return " ".join(w for w in ("signed", "unsigned", "char") if w in words)
    sign = "unsigned" if "unsigned" in words else "signed"
    width = "short" if "short" in words else ("long " * words.count("long")).strip() or "int"
    return sign + " " + width


def bare_types(fn, lang):
    decl = fn.child_by_field_name("declarator")
    if decl is None or decl.type != "function_declarator":
        raise Unsupported("non-ordinary signature")
    fields = named(decl.child_by_field_name("parameters"))
    scalars = {}
    stable = True
    for idx, p in enumerate(fields):
        if p.type != "parameter_declaration":
            stable = False
            continue
        typ = p.child_by_field_name("type")
        var = p.child_by_field_name("declarator")
        if len(fields) == 1 and typ is not None and typ.text == b"void" and var is None:
            continue
        # An unused pointer/reference parameter has no class destructor on return.
        if var is not None and var.type in {"pointer_declarator", "reference_declarator"}:
            continue
        try:
            cat = canonical_type(typ, lang)
        except Unsupported:
            stable = False
            continue
        if any(c not in (var, typ) and not (c.type == "type_qualifier" and c.text == b"const")
               for c in named(p)):
            stable = False
            continue
        if var is None:
            continue
        if var.type != "identifier" or var.text in scalars:
            stable = False
            continue
        scalars[var.text] = (idx, cat)
    return scalars, stable


def constant(n, lang):
    t = n.type
    if t in {"true", "false"} and lang == "cpp":
        return int(t == "true")
    if t == "number_literal" and re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})", n.text):
        number = int(n.text)
        if number <= 127:
            return number
    args = named(n)
    if t == "parenthesized_expression" and len(args) == 1:
        return constant(args[0], lang)
    if t == "cast_expression":
        descriptor = n.child_by_field_name("type")
        if descriptor is not None and len(named(descriptor)) == 1:
            typ = canonical_type(descriptor.child_by_field_name("type"), lang)
            number = constant(n.child_by_field_name("value"), lang)
            return int(bool(number)) if typ == "bool" else number
    raise Unsupported("not an in-range scalar literal")


def leaf(fn, lang, scalars, stable):
    typ = canonical_type(fn.child_by_field_name("type"), lang)
    body = fn.child_by_field_name("body")
    if not stable or len(named(body)) != 1:
        raise Unsupported("complex body or parameters")
    stmt, = named(body)
    if stmt.type != "return_statement" or len(named(stmt)) != 1:
        raise Unsupported("not a direct return")
    value, = named(stmt)
    while value.type == "parenthesized_expression" and len(named(value)) == 1:
        value, = named(value)
    if value.type == "identifier" and value.text in scalars:
        index, actual = scalars[value.text]
        if actual == typ:
            return f"identity:{index}:{typ}"
    v = constant(value, lang)
    return f"constant:{typ}:{int(bool(v)) if typ == 'bool' else v}"


def guards(fn, scalars):
    body = fn.child_by_field_name("body")
    shadow = set()
    for n in walk(body):
        if n.type in {"parameter_declaration", "declaration", "init_declarator", "structured_binding_declarator"}:
            # Conservatively treat every declared name as shadowed for this entire function.
            for decl in n.children_by_field_name("declarator"):
                shadow.update(x.text for x in walk(decl) if x.type == "identifier")
    for n in walk(body):
        if n.type not in {"if_statement", "for_statement", "while_statement", "do_statement"}:
            continue
        cond = n.child_by_field_name("condition")
        if cond is None:
            continue
        used = {node.text for node in walk(cond) if node.type == "identifier"}
        if not 1 <= len(used) <= 4 or used - scalars.keys() or used & shadow:
            continue
        ordered = sorted(used, key=lambda name: scalars[name][0])
        vectors = tuple(product((False, True), repeat=len(ordered)))
        mask = (1 << len(vectors)) - 1
        args = {k: (sum(1 << j for j, row in enumerate(vectors) if row[i]),
                    "bool" if scalars[k][1] == "bool" else "int") for i, k in enumerate(ordered)}
        try:
            truth, _, _ = expression(cond, args, mask)
        except Unsupported:
            continue
        table = "".join("1" if truth & (1 << i) else "0" for i in range(len(vectors)))
        yield f"guard:{len(ordered)}:{table}", cond


def signatures(fn, lang):
    if fn.has_error:
        return []
    body = fn.child_by_field_name("body")
    if body is None or body.type != "compound_statement" or any(
        n.type in {"lambda_expression", "function_definition"} or n.type.startswith("preproc_")
        for n in walk(body)
    ):
        return []
    try:
        scalars, stable = bare_types(fn, lang)
    except Unsupported:
        return []
    hits = list(guards(fn, scalars))
    try:
        hits.append((leaf(fn, lang, scalars, stable), body))
    except Unsupported:
        pass
    return hits


def main():
    if not Path("reports/semantic.json").exists():
        raise SystemExit("Run the original pure predicate experiment first")
    meta, _ = select_controls(read_json("evidence/controls.json"))
    witnesses = defaultdict(lambda: defaultdict(list))
    projects = {}
    for row in read_json(".cache/boundaries.json")["files"]:
        if row.get("include") is not True:
            continue
        ident = row["artifact"]
        record = projects.setdefault(ident, {"candidate_functions": 0, "functions_with_hits": 0,
                                             "signatures": Counter()})
        src = canonical_file(Path(".cache/src"), ident, row["path"]).read_bytes()
        if hashlib.sha256(src).hexdigest() != row["sha256"]:
            raise ValueError("member digest mismatch")
        root = parser(row["language"]).parse(src).root_node
        for fn in walk(root):
            if fn.type != "function_definition":
                continue
            start, end = span(fn)
            if any(x <= end and y >= start for x, y in row.get("exclude_lines", [])):
                continue
            record["candidate_functions"] += 1
            hits = signatures(fn, row["language"])
            record["functions_with_hits"] += int(bool(hits))
            for sig, n in hits:
                record["signatures"][sig] += 1
                witnesses[sig][ident].append({"path": row["path"], "lines": span(n), "sha256": row["sha256"]})
    frequencies = {s: sorted({meta[i]["author"] for i in hits if i in meta})
                   for s, hits in witnesses.items()}
    matches = {a + "/" + b: sorted(projects[a]["signatures"].keys() & projects[b]["signatures"].keys())
               for a, b in product(("e4m201", "e4m200"), ("btc010", "btc-nov08", "btc013"))}
    write_json("reports/semantic_fragments.json", {
        "timing": "Post hoc after zero eligible whole-function predicates. Separate from frozen primary and original semantic screen.",
        "scope": "Trivial constant/identity return values on direct invocation and pure control conditions on their currently observed built-in integer/Boolean parameters. Guard equivalence says nothing about the branches' effects.",
        "projects": projects, "control_authors": sorted({m["author"] for m in meta.values()}),
        "control_authors_with_signature": frequencies, "witnesses_by_signature_and_project": witnesses,
        "shared_signatures": matches,
    })


if __name__ == "__main__":
    main()
