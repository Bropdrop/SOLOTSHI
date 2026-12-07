"""Extract FORENSIC-002 counts from source bytes using original attribution boundaries."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import re

from scripts.extract_fingerprints import named, parser, span, walk


FAMILIES = ("exit", "resource", "guard", "decomposition", "conversion_buffer")
ALL_FAMILIES = (*FAMILIES, "component", "conjunction")
CONTROL = {"if_statement": "if", "while_statement": "while", "do_statement": "do",
           "for_statement": "for", "for_range_loop": "range", "switch_statement": "switch",
           "catch_clause": "handler", "conditional_expression": "ternary"}
EXIT = {"return_statement": "return", "throw_statement": "throw", "goto_statement": "goto",
        "throw_expression": "throw"}
JUMP = set(EXIT) | {"break_statement", "continue_statement"}
OP = {
    "==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge", "!": "not",
    "&&": "and", "||": "or", "and": "and", "or": "or", "not": "not", "not_eq": "ne",
    "+": "plus", "-": "minus", "*": "star", "/": "divide", "%": "mod", "<<": "lshift",
    ">>": "rshift", "|": "bit_or", "&": "bit_and", "^": "xor", "~": "bit_not",
}
RESOURCE = {
    "malloc": "heap.acquire", "calloc": "heap.acquire", "realloc": "heap.reallocate",
    "free": "heap.release", "fopen": "file.acquire", "fdopen": "file.acquire",
    "freopen": "file.acquire", "fclose": "file.release",
    "CreateThread": "handle.acquire", "OpenProcess": "handle.acquire", "CloseHandle": "handle.release",
    "pthread_mutex_lock": "lock.acquire", "EnterCriticalSection": "lock.acquire",
    "pthread_mutex_unlock": "lock.release", "LeaveCriticalSection": "lock.release",
}
for _name in ("CreateFile", "CreateEvent", "CreateMutex"):
    RESOURCE.update({_name + suffix: "handle.acquire" for suffix in ("", "A", "W")})
BUFFER = {word: group for group, words in {
    "copy": "memcpy memmove CopyMemory RtlCopyMemory", "fill": "memset bzero explicit_bzero SecureZeroMemory ZeroMemory",
    "read": "fread read ReadFile", "write": "fwrite write WriteFile",
}.items() for word in words.split()}
CAST_NAMES = {"static_cast", "const_cast", "reinterpret_cast", "dynamic_cast"}
INT = re.compile(rb"(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)([uUlL]*)\Z")


def bucket(n):
    return str(n) if n <= 2 else "3-4" if n <= 4 else "5-8" if n <= 8 else "9+"


def collapse(node):
    while node is not None and node.type in {
        "parenthesized_expression", "condition_clause", "compound_statement", "else_clause",
        "subscript_argument_list",
    }:
        children = named(node)
        if len(children) != 1:
            break
        node = children[0]
    return node


def operator(n):
    op = n.child_by_field_name("operator")
    return OP.get(op.type, "other") if op is not None else "other"


def operand(n):
    n = collapse(n)
    if n is None:
        return "absent"
    t = n.type
    if t == "number_literal":
        if n.text.startswith(b"-"):
            return "negative_literal"
        m = INT.fullmatch(n.text.removeprefix(b"+"))
        if m:
            val = m[1].lower().removeprefix(b"0x").lstrip(b"0")
            if val in {b"", b"1"}:
                return "one" if val else "zero"
        return "number"
    if t == "unary_expression" and operator(n) == "minus":
        arg = n.child_by_field_name("argument")
        if arg is not None and arg.type == "number_literal":
            return "negative_literal"
    if t in {"identifier", "field_identifier", "qualified_identifier"}:
        return "name"
    if t in {"true", "false", "null", "string_literal", "char_literal"}:
        return {"true": "true", "false": "false", "null": "null", "string_literal": "string",
                "char_literal": "char"}[t]
    if t == "pointer_expression":
        return "ptr_" + operator(n)
    return {"call_expression": "call", "subscript_expression": "index", "field_expression": "member",
            "binary_expression": "binary", "unary_expression": "unary", "cast_expression": "cast",
            "update_expression": "update", "assignment_expression": "assignment",
            "conditional_expression": "ternary"}.get(t, "other")


def predicate(n):
    n = collapse(n)
    if n.type == "unary_expression" and operator(n) == "not":
        return "not." + operand(n.child_by_field_name("argument"))
    if n.type == "binary_expression":
        op = operator(n)
        if op in {"lt", "le", "gt", "ge", "eq", "ne", "and", "or"}:
            return ".".join((op, operand(n.child_by_field_name("left")), operand(n.child_by_field_name("right"))))
    return "truth." + operand(n)


def effect(node):
    node = collapse(node)
    if node is None:
        return "absent"
    if node.type == "expression_statement":
        cc = named(node)
        return operand(cc[0]) if cc else "empty"
    if node.type in JUMP:
        return EXIT.get(node.type, node.type.split("_")[0])
    if node.type in CONTROL:
        return CONTROL[node.type]
    return {"compound_statement": "block", "declaration": "declaration"}.get(node.type, "other")


def ancestors(n):
    n = n.parent
    while n is not None and n.type != "function_definition":
        yield n
        n = n.parent


def identifier(n):
    """Follow only the called entity. Names in receiver expressions are never call names."""
    if n is None:
        return ""
    if n.type in {"identifier", "field_identifier", "type_identifier"}:
        return n.text.decode("ascii", "ignore")
    if n.type in {"qualified_identifier", "template_function", "template_method", "field_expression"}:
        return identifier(n.child_by_field_name("name") or n.child_by_field_name("field"))
    return ""


def callee(n):
    if n is None:
        return "other"
    return {"identifier": "bare", "field_expression": "member", "qualified_identifier": "qualified",
            "pointer_expression": "indirect", "parenthesized_expression": "indirect"}.get(n.type, "other")


def type_category(n):
    if n is None:
        return "unknown"
    kinds = {x.type for x in walk(n)}
    words = set(re.findall(rb"[A-Za-z_][A-Za-z_0-9]*", n.text))
    if kinds & {"abstract_pointer_declarator", "pointer_declarator"}:
        return "pointer"
    if kinds & {"abstract_reference_declarator", "reference_declarator"}:
        return "reference"
    if words & {b"bool", b"_Bool"}:
        return "boolean"
    if words & {b"float", b"double"}:
        return "floating"
    if b"unsigned" in words or any(re.fullmatch(rb"uint(?:8|16|32|64)_t", w) for w in words):
        return "unsigned"
    if words & {b"char", b"short", b"int", b"signed", b"long"} or any(
        re.fullmatch(rb"int(?:8|16|32|64)_t", w) for w in words
    ):
        return "integer"
    return "other"


class FunctionEvents:
    def __init__(self):
        self.events = defaultdict(list)
        self.choices = {}

    def put(self, family, key, n, *, choice=True):
        self.events[family].append((key, span(n)))
        if choice:
            self.choices.setdefault(family, (f"{family}={key}", span(n)))

    def conjunctions(self):
        ordered = [self.choices[f] for f in FAMILIES if f in self.choices]
        if len(ordered) >= 2:
            self.events["component"].extend(ordered)
            for (a, x), (b, y) in combinations(ordered, 2):
                self.events["conjunction"].append((a + "&&" + b, [min(x[0], y[0]), max(x[1], y[1])]))


def analyze_body(body):
    events = FunctionEvents()
    resources = []
    exits = []
    statements = branch_count = 0
    direct = named(body)
    last = direct[-1] if direct else None
    for n in walk(body):
        t = n.type
        statements += int(t.endswith("_statement") and t != "compound_statement")
        branch_count += int(t in CONTROL)
        field = n.child_by_field_name
        if t in EXIT:
            args = named(n)
            ctx = next((CONTROL[a.type] for a in ancestors(n) if a.type in CONTROL), "top")
            terminal = "terminal" if n == last else "nonterminal"
            events.put("exit", ".".join([EXIT[t], operand(args[0] if args else None), ctx, terminal]), n)
            exits.append(n)
        if t in {"if_statement", "for_statement", "while_statement", "do_statement"} and field("condition") is not None:
            key = ".".join([CONTROL[t], predicate(field("condition")), effect(field("consequence") or field("body"))])
            events.put("guard", key, n)
            if t == "if_statement":
                events.put("guard", "else." + effect(field("alternative")), n, choice=False)
        name = ""
        resource = None
        if t == "call_expression":
            fn = field("function")
            name = identifier(fn)
            argnode = field("arguments")
            args = named(argnode) if argnode is not None else []
            if name in CAST_NAMES:
                template = fn.child_by_field_name("arguments")
                ty = named(template) if template is not None else []
                key = ".".join([name, type_category(ty[0] if ty else None), operand(args[0] if args else None)])
                events.put("conversion_buffer", key, n)
            else:
                events.put("decomposition", f"call.{callee(fn)}.{bucket(len(args))}", n)
            resource = RESOURCE.get(name)
            if name in BUFFER:
                roles = ".".join(operand(arg) for arg in args[:4]) or "none"
                events.put("conversion_buffer", f"buffer.{BUFFER[name]}.{roles}", n)
        if t in {"new_expression", "delete_expression"}:
            resource = "cpp.acquire" if t == "new_expression" else "cpp.release"
        if resource:
            events.put("resource", "event." + resource, n)
            resources.append((n, resource))
        if t == "cast_expression":
            events.put("conversion_buffer", "c_cast." + type_category(field("type")) + "." + operand(field("value")), n)
        if t == "number_literal" and (m := INT.fullmatch(n.text.lstrip(b"+-"))):
            ctx = next((a.type for a in ancestors(n) if a.is_named and a.type != "parenthesized_expression"), "none")
            unsigned = "unsigned" if b"u" in m[2].lower() else "unmarked"
            events.put("conversion_buffer", f"int.{unsigned}.{ctx}", n)
        if t == "subscript_expression":
            index = collapse(field("index") or field("indices"))
            key = operator(index) if index is not None and index.type == "binary_expression" else operand(index)
            events.put("conversion_buffer", f"index.{operand(field('argument'))}.{key}", n)
        if t == "switch_statement":
            arms = [x for x in walk(n) if x.type == "case_statement"
                    and next((a for a in ancestors(x) if a.type == "switch_statement"), None) == n]
            events.put("decomposition", "switch." + bucket(len(arms)), n)
            for arm in arms:
                children = [c for c in named(arm) if c != arm.child_by_field_name("value")]
                armend = collapse(children[-1]) if children else None
                outcome = "empty" if armend is None else effect(armend) if armend.type in JUMP else "possible_fallthrough"
                events.put("decomposition", "arm." + outcome, arm, choice=False)
    if exits:
        events.put("exit", "count." + bucket(len(exits)), body, choice=False)
    events.put("decomposition", "statements." + bucket(statements), body, choice=False)
    events.put("decomposition", "branches." + bucket(branch_count), body, choice=False)
    for (a, x), (_, y) in zip(resources, resources[1:]):
        events.put("resource", f"pair.{x}.{y}", a, choice=False)
    for idx, (n, kind) in enumerate(resources):
        if kind.endswith(".release"):
            until = resources[idx+1][0].start_byte if idx + 1 < len(resources) else body.end_byte
            found = any(n.start_byte < e.start_byte < until for e in exits)
            events.put("resource", "next.exit" if found else "next.no_exit", n, choice=False)
    events.conjunctions()
    return events


def extract_project(records):
    """Aggregate source records; file witnesses remain outside model features and labels."""
    totals = {f: Counter() for f in ALL_FAMILIES}
    opportunities = {f: {"events": 0, "functions": 0} for f in ALL_FAMILIES}
    coverage = Counter()
    files = []
    for record in records:
        data = record["source"]
        if not isinstance(data, bytes):
            raise TypeError("source must contain bytes")
        language = record["language"]
        h = sha256(data).hexdigest()
        if record.get("sha256") and h != record["sha256"]:
            raise ValueError("member hash mismatch")
        exc = record.get("exclude_lines", [])
        if any(not 1 <= a <= b <= len(data.splitlines()) for a, b in exc):
            raise ValueError("invalid inclusive line exclusion")
        stats = Counter({"source_bytes": len(data)})
        examples = {f: {} for f in ALL_FAMILIES}
        root = parser(language).parse(data).root_node
        for n in walk(root):
            if n.type != "function_definition":
                continue
            stats["function_candidates"] += 1
            start, end = span(n)
            body = n.child_by_field_name("body")
            if any(a <= end and b >= start for a, b in exc):
                stats["excluded_overlap"] += 1
                continue
            if n.has_error or body is None or body.type != "compound_statement":
                stats["excluded_parse"] += 1
                continue
            if any(c.type in {"function_definition", "lambda_expression"} or c.type.startswith("preproc_")
                   for c in walk(body)):
                stats["excluded_nested_or_preproc"] += 1
                continue
            stats["functions"] += 1
            stats["body_bytes"] += body.end_byte - body.start_byte
            for family, events in analyze_body(body).events.items():
                if not events:
                    continue
                opportunities[family]["functions"] += 1
                opportunities[family]["events"] += len(events)
                for key, lines in events:
                    totals[family][key] += 1
                    examples[family].setdefault(key, lines)
        coverage.update(stats)
        files.append({"path": record["path"], "language": language, "sha256": h,
                      "coverage": dict(stats), "examples": examples})
    return {"features": totals, "opportunities": opportunities, "coverage": dict(coverage), "files": files}


def project_features(row, source_root):
    """Read registered source members and translate inclusive keep-ranges to exclusions."""
    from pathlib import Path
    from scripts.extract_fingerprints import canonical_file

    def records():
        for member in row["files"]:
            data = canonical_file(Path(source_root), row["id"], member["path"]).read_bytes()
            excluded = list(member.get("exclude_lines", []))
            if "include_lines" in member:
                keep = sorted(member["include_lines"])
                end = len(data.splitlines())
                if any(not 1 <= a <= b <= end for a, b in keep):
                    raise ValueError("invalid inclusion range")
                pos = 1
                for a, b in keep:
                    if a > pos:
                        excluded.append([pos, a-1])
                    pos = max(pos, b+1)
                if pos <= end:
                    excluded.append([pos, end])
            yield {"path": member["path"], "language": member.get("language", row["language"]),
                   "source": data, "exclude_lines": excluded, "sha256": member["sha256"]}
    return extract_project(records())
