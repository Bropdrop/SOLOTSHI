#!/usr/bin/env python3
"""Extract file-level observations from explicitly admitted C/C++ source, without a build."""
import argparse
from collections import Counter, defaultdict, deque
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re

from tree_sitter import Language, Parser
import tree_sitter_c
import tree_sitter_cpp


FAMILIES = ("ast", "flow", "token", "expr", "raw", "behavior", "dependence", "clone")
ID_TYPES = {
    "identifier", "field_identifier", "namespace_identifier", "statement_identifier",
    "type_identifier", "field_name", "operator_name", "literal_suffix",
}
LITERALS = {
    "number_literal": "NUM", "string_literal": "STR", "raw_string_literal": "STR",
    "char_literal": "CHAR", "concatenated_string": "STR", "system_lib_string": "STR",
    "true": "BOOL", "false": "BOOL", "null": "NULL",
}
SKIP = {"comment", "ERROR", "preproc_arg", "preproc_directive"}
TRANSPARENT = {"parenthesized_expression", "condition_clause", "compound_statement", "else_clause"}
FAMILIES_RAW = {"raw", "behavior"}
SPELLINGS = (
    "colour", "color", "initialise", "initialize", "initialisation", "initialization",
    "behaviour", "behavior", "optimise", "optimize", "serialise", "serialize",
    "centre", "center", "cancelled", "canceled", "neighbour", "neighbor",
)
HUNGARIAN = re.compile(rb"^(psz|sz|lp|dw|cb|str|map|vec|p|n|f|b|v|i|u|h)(?=[A-Z])")
WINDOWS_CALL = re.compile(
    rb"^(?:Create(?:File|Thread|Mutex|Event|Window(?:Ex)?)|ReadFile|WriteFile|CloseHandle|"
    rb"GetLastError|GetProcAddress|GetModuleHandle|LoadLibrary|FreeLibrary|DeviceIoControl|"
    rb"VirtualAlloc|VirtualFree|GetTickCount|WaitForSingleObject|GetWindowText|SetWindowText|"
    rb"SendMessage|MessageBox|DialogBoxParam|GetDlgItem|SetDlgItemText)(?:A|W)?$"
)
CALL_CLASSES = {
    "heap_allocate": rb"^(?:malloc|calloc|realloc|HeapAlloc|VirtualAlloc)$",
    "heap_release": rb"^(?:free|HeapFree|VirtualFree)$",
    "wipe": rb"^(?:memset|explicit_bzero|SecureZeroMemory|ZeroMemory|burn)$",
    "memory_copy": rb"^(?:memcpy|memmove|CopyMemory|RtlCopyMemory)$",
    "assert": rb"^(?:assert|ASSERT|assertion_failed)$",
    "byte_order": rb"^(?:hton[ls]|ntoh[ls]|bswap(?:_?(?:16|32|64))?|le(?:16|32|64)toh|htole(?:16|32|64))$",
    "rng": rb"^(?:rand|srand|random|RAND_(?:bytes|add|seed|poll|status)|CryptGenRandom|"
           rb"BCryptGenRandom|GetRand(?:Int)?|Rand(?:getBytes|addByte|init))$",
    "serialize_name": rb"^(?:Serialize|Unserialize|ReadCompactSize|WriteCompactSize|"
                       rb"serialize|deserialize|unserialize)$",
    "stream_io": rb"^(?:fread|fwrite|read|write|ReadFile|WriteFile)$",
}
CALL_CLASSES = {name: re.compile(pattern) for name, pattern in CALL_CLASSES.items()}


@lru_cache(maxsize=2)
def parser(language):
    grammar = {"c": tree_sitter_c, "cpp": tree_sitter_cpp}[language]
    return Parser(Language(grammar.language()))


def digest(parts):
    """Hash a JSON sequence with unambiguous boundaries; store 96 bits."""
    buf = json.dumps(parts, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(buf).hexdigest()[:24]


def walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def span(node):
    end = node.end_point.row + int(node.end_point.column > 0)
    return [node.start_point.row + 1, max(node.start_point.row + 1, end)]


def label(node):
    kind = node.type
    if kind in ID_TYPES or kind.endswith("_identifier"):
        return "ID"
    if kind in LITERALS:
        return LITERALS[kind]
    return kind


def named(node):
    return [child for child in node.named_children if child.type not in SKIP]


class Observations:
    def __init__(self, explain=None):
        self.counts = {family: Counter() for family in FAMILIES}
        self.examples = {family: {} for family in FAMILIES}
        self.explain = explain
        self.matches = []

    def add(self, family, key, lines, descriptor=None, count=1):
        self.counts[family][key] += count
        self.examples[family].setdefault(key, lines)
        if self.explain == (family, key):
            self.matches.append({"lines": lines, "descriptor": descriptor or key})


def raw_observations(src, root, out):
    """Spelling inventory is restricted to comment words. Names are counted per occurrence."""
    for i, line in enumerate(src.splitlines(), 1):
        if line.strip():
            out.add("raw", "line.nonblank", [i, i])
            if line.startswith(b"\t"):
                out.add("raw", "line.leading_tab", [i, i])
            if line.startswith(b" "):
                out.add("raw", "line.leading_space", [i, i])
            if line.lstrip().startswith(b"{"):
                out.add("raw", "line.brace_first", [i, i])
        if line.endswith((b" ", b"\t")) and line.strip():
            out.add("raw", "line.trailing_whitespace", [i, i])
    compiler_marker = re.compile(rb"\b(?:_MSC_VER|__GNUC__|__BORLANDC__|_WIN32|WIN32|__cplusplus)\b")
    for n in walk(root):
        kind = n.type
        where = span(n)
        if kind == "comment":
            comment = n.text
            out.add("raw", "comment.block" if comment.startswith(b"/*") else "comment.line", where)
            prose = comment.rstrip(b"*/ \r\n\t")
            if prose.endswith(b"."):
                out.add("raw", "comment.period_end", where)
            if re.search(rb"[.!?] {2}[A-Z]", comment):
                out.add("raw", "comment.double_space_after_stop", where)
            words = Counter(re.findall(rb"[a-z]+", comment.lower()))
            for word in SPELLINGS:
                count = words[word.encode()]
                if count:
                    out.add("raw", "comment.word." + word, where, count=count)
        elif kind in ID_TYPES:
            name = n.text
            out.add("raw", "name.occurrence", where)
            if re.fullmatch(rb"[a-z][A-Za-z0-9]*", name) and re.search(rb"[A-Z]", name):
                out.add("raw", "name.lower_camel", where)
            if re.fullmatch(rb"[A-Z][A-Za-z0-9]*", name) and re.search(rb"[a-z]", name):
                out.add("raw", "name.upper_camel", where)
            if b"_" in name:
                out.add("raw", "name.contains_underscore", where)
            match = HUNGARIAN.match(name)
            if match:
                out.add("raw", "name.prefix." + match[1].decode(), where)
            if compiler_marker.fullmatch(name):
                out.add("behavior", "platform.name." + name.decode(), where)


def behavior(n, out):
    t = n.type
    where = span(n)
    if t == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is not None:
            # Last identifier allows qualified and method calls, without resolving overloads.
            names = [x.text for x in walk(fn) if x.type in ID_TYPES]
            if names:
                name = names[-1]
                for family, pattern in CALL_CLASSES.items():
                    if pattern.fullmatch(name):
                        out.add("behavior", "call." + family, where)
                if WINDOWS_CALL.fullmatch(name):
                    out.add("behavior", "call.win32", where)
    if t in {"pointer_expression", "pointer_declarator", "subscript_expression",
             "new_expression", "delete_expression", "try_statement", "catch_clause",
             "throw_statement", "throw_expression", "goto_statement", "return_statement",
             "cast_expression", "static_cast_expression", "sizeof_expression"}:
        out.add("behavior", "syntax." + t, where)
    if t in {"binary_expression", "unary_expression", "assignment_expression", "pointer_expression"}:
        op = n.child_by_field_name("operator")
        if op is not None and op.type in {"==", "!=", "<", "<=", ">", ">=", "&", "|", "^", "~",
                                           "<<", ">>", "&=", "|=", "^=", "<<=", ">>=", "*"}:
            out.add("behavior", "operator." + t + "." + op.type, where)
    if t == "if_statement":
        arm = n.child_by_field_name("consequence")
        if arm is not None and arm.type == "compound_statement":
            children = named(arm)
            arm = children[0] if len(children) == 1 else None
        if arm is not None and arm.type in {"return_statement", "goto_statement", "throw_statement"}:
            out.add("behavior", "guard." + arm.type, where)
    if t in {"sized_type_specifier", "primitive_type", "type_identifier"}:
        if re.search(rb"\b(?:unsigned|u?int(?:8|16|32|64)(?:_t)?|DWORD|BYTE|WORD|UINT)\b", n.text):
            out.add("behavior", "type.explicit_integer_marker", where)


class FlowGraph:
    """Structured statement CFG, conservatively omit unsupported transfers from flow comparisons."""
    def __init__(self):
        self.labels = []
        self.locations = []
        self.edges = defaultdict(list)
        self.unsupported = set()
        self.gotos = []
        self.targets = {}

    def vertex(self, kind, node):
        pos = len(self.labels)
        self.labels.append(kind)
        self.locations.append(span(node))
        return pos

    def link(self, a, kind, b):
        self.edges[a].append((kind, b))

    def sequence(self, nodes, after, brk, cont):
        for child in reversed(nodes):
            after = self.fragment(child, after, brk, cont)
        return after

    def fragment(self, n, after, brk, cont):
        kind = n.type
        field = n.child_by_field_name
        if kind in {"compound_statement", "else_clause"}:
            return self.sequence(named(n), after, brk, cont)
        if kind == "if_statement":
            head = self.vertex("branch", n)
            yes = self.fragment(field("consequence"), after, brk, cont)
            alt = field("alternative")
            no = self.fragment(alt, after, brk, cont) if alt is not None else after
            self.link(head, "true", yes)
            self.link(head, "false", no)
            return head
        if kind in {"for_statement", "while_statement", "do_statement"}:
            test = self.vertex("loop", n)
            update = field("update")
            back = self.fragment(update, test, after, test) if update is not None else test
            body = self.fragment(field("body"), back, after, back)
            self.link(test, "true", body)
            if field("condition") is not None:
                self.link(test, "false", after)
            init = field("initializer")
            if kind == "do_statement":
                return body
            return self.fragment(init, test, brk, cont) if init is not None else test
        if kind == "switch_statement":
            head = self.vertex("switch", n)
            cases = named(field("body"))
            if any(case.type != "case_statement" for case in cases):
                self.unsupported.add("unstructured_switch")
            follow = after
            has_default = False
            for case in reversed(cases):
                if case.type != "case_statement":
                    continue
                value = case.child_by_field_name("value")
                statements = [child for child in named(case) if child != value]
                follow = self.sequence(statements, follow, after, cont)
                self.link(head, "case" if value is not None else "default", follow)
                has_default |= value is None
            if not has_default:
                self.link(head, "unmatched", after)
            return head
        if kind == "labeled_statement":
            target = field("label")
            pos = self.sequence([c for c in named(n) if c != target], after, brk, cont)
            if target is not None:
                self.targets[target.text] = pos
            return pos
        if kind == "goto_statement":
            pos = self.vertex("jump", n)
            target = field("label")
            if target is None:
                self.unsupported.add("computed_goto")
            else:
                self.gotos.append((pos, target.text))
            return pos
        if kind in {"break_statement", "continue_statement", "return_statement"}:
            pos = self.vertex(kind.removesuffix("_statement"), n)
            dest = {"break_statement": brk, "continue_statement": cont, "return_statement": 0}[kind]
            if dest is None:
                self.unsupported.add("unresolved_transfer")
            else:
                self.link(pos, "jump", dest)
            return pos
        if kind.startswith("preproc_") or kind in {"try_statement", "throw_statement", "case_statement",
                                                    "for_range_loop", "seh_try_statement", "asm_statement"}:
            self.unsupported.add(kind)
        # Straight-line expressions, declarations and calls are single vertices.
        op = named(n)[0].type if kind == "expression_statement" and named(n) else kind
        pos = self.vertex(op, n)
        self.link(pos, "next", after)
        return pos

    def emit(self, body, out):
        self.vertex("exit", body)
        head = self.fragment(body, 0, None, None)
        entry = self.vertex("entry", body)
        self.link(entry, "start", head)
        for pos, target in self.gotos:
            if target in self.targets:
                self.link(pos, "jump", self.targets[target])
            else:
                self.unsupported.add("unresolved_goto")
        # Omit the whole graph when nested non-local flow is outside this model.
        for n in walk(body):
            if n.type in {"lambda_expression", "throw_expression", "co_return_statement",
                          "co_yield_statement", "function_definition", "gnu_asm_expression"}:
                self.unsupported.add(n.type)
        if self.unsupported:
            return
        visited = set()
        stack = [entry]
        while stack:
            a = stack.pop()
            if a in visited:
                continue
            visited.add(a)
            for name, b in self.edges[a]:
                label1 = (self.labels[a], name, self.labels[b])
                key = "/".join(label1)
                # Locate the smallest real statement participating in the edge/walk.
                where = self.locations[b if a == entry else a]
                out.add("flow", key, where)
                for name2, c in self.edges[b]:
                    out.add("flow", key + "/" + name2 + "/" + self.labels[c], where)
                stack.append(b)


def dependencies(body, out):
    """Restricted local def-use chains, reset at every control boundary or indirect effect."""
    for block in walk(body):
        if block.type != "compound_statement":
            continue
        defs = {}
        for stmt in named(block):
            if stmt.type not in {"declaration", "expression_statement", "return_statement"}:
                defs.clear()
                continue
            if any(n.type in {"call_expression", "pointer_expression", "field_expression",
                              "subscript_expression", "lambda_expression", "update_expression",
                              "conditional_expression", "comma_expression"} for n in walk(stmt)):
                defs.clear()
                continue
            children = named(stmt)
            lhs = None
            read = stmt
            if stmt.type == "declaration":
                decl = stmt.children_by_field_name("declarator")
                if len(decl) != 1 or decl[0].type != "init_declarator":
                    defs.clear()
                    continue
                lhs = decl[0].child_by_field_name("declarator")
                read = decl[0].child_by_field_name("value")
            elif stmt.type == "expression_statement":
                if len(children) != 1 or children[0].type != "assignment_expression":
                    defs.clear()
                    continue
                assign = children[0]
                op = assign.child_by_field_name("operator")
                lhs = assign.child_by_field_name("left")
                read = assign.child_by_field_name("right") if op is not None and op.type == "=" else assign
            if read is None or (lhs is not None and lhs.type != "identifier"):
                defs.clear()
                continue
            if any(n.type == "assignment_expression" for n in walk(read) if n != read) or (
                read.type == "assignment_expression" and read != children[0]
            ):
                defs.clear()
                continue
            for use in walk(read):
                if use.type == "identifier" and use.text in defs:
                    source, start = defs[use.text]
                    out.add("dependence", source + "->" + stmt.type, [start, span(use)[1]])
            if lhs is not None:
                defs[lhs.text] = (stmt.type, span(stmt)[0])


def structural(body, out):
    """Iterative postorder computes depth-two features and Merkleized full expression shapes."""
    token_window = deque(maxlen=5)
    shapes = {}
    stack = [(body, False)]
    while stack:
        n, done = stack.pop()
        t = n.type
        if t in SKIP or n.is_missing:
            continue
        kind = label(n)
        terminal = not n.children or kind in {"ID", *LITERALS.values()}
        if not done:
            stack.append((n, True))
            if not terminal:
                stack.extend((child, False) for child in reversed(n.children))
            else:
                token_window.append((kind, span(n)))
                if len(token_window) == 5:
                    gram = tuple(item[0] for item in token_window)
                    out.add("token", digest(gram), [token_window[0][1][0], span(n)[1]], gram)
            continue
        behavior(n, out)
        # Include named operands and operator field tokens. Child order retains directionality.
        kids = [
            shapes[ch.id] for i, ch in enumerate(n.children)
            if ch.id in shapes and (ch.is_named or n.field_name_for_child(i) == "operator")
        ]
        if t in TRANSPARENT and len(kids) == 1:
            shapes[n.id] = kids[0]
            continue
        child_kinds = tuple(k[0] for k in kids)
        subtree = (kind, tuple((k[0], k[1]) for k in kids))
        merkle = digest((kind, tuple(k[2] for k in kids)))
        shapes[n.id] = (kind, child_kinds, merkle)
        if kids and n.is_named:
            out.add("ast", digest(subtree), span(n), subtree)
        if t.endswith("_expression") and kids:
            out.add("expr", merkle, span(n), (kind, child_kinds))
    # Whole-body exact normalized shape; avoids claiming behavioral equivalence.
    body_shape = shapes.get(body.id)
    if body_shape:
        out.add("clone", body_shape[2], span(body), (body_shape[0], body_shape[1]))


def exclude_ranges(src, ranges):
    lines = src.splitlines(keepends=True)
    masked = list(lines)
    for first, last in ranges:
        if not 1 <= first <= last <= len(lines):
            raise ValueError(f"invalid 1-based inclusive line exclusion {first}-{last}")
        for index in range(first - 1, last):
            masked[index] = re.sub(rb"[^\r\n]", b" ", lines[index])
    return b"".join(masked)


def extract(src, language, ranges=(), explain=None):
    source = exclude_ranges(src, ranges) if ranges else src
    tree = parser(language).parse(source)
    root = tree.root_node
    out = Observations(explain)
    raw_observations(source, root, out)
    counts = Counter()
    unsupported = Counter()
    for n in walk(root):
        counts["error_nodes"] += int(n.is_error)
        counts["missing_nodes"] += int(n.is_missing)
        if n.type != "function_definition":
            continue
        counts["function_candidates"] += 1
        start, end = span(n)
        if any(start <= last and first <= end for first, last in ranges):
            counts["skipped_overlap_functions"] += 1
            continue
        body = n.child_by_field_name("body")
        if body is None or n.has_error or body.type != "compound_statement":
            counts["skipped_recovered_or_unmodeled_functions"] += 1
            continue
        # Nested function/lambda bodies cannot be independently attributed to a CFG.
        if any(child.type in {"lambda_expression", "function_definition"} for child in walk(body)):
            counts["skipped_nested_functions"] += 1
            continue
        if any(child.type.startswith("preproc_") for child in walk(body)):
            counts["skipped_directive_functions"] += 1
            continue
        structural(body, out)
        dependencies(body, out)
        graph = FlowGraph()
        graph.emit(body, out)
        if graph.unsupported:
            unsupported.update(graph.unsupported)
        else:
            counts["flow_functions"] += 1
        counts["functions"] += 1
        counts["body_bytes"] += body.end_byte - body.start_byte
    original_lines = src.splitlines(keepends=True)
    excluded = {index for first, last in ranges for index in range(first - 1, last)}
    eligible_bytes = len(src) - sum(len(original_lines[index]) for index in excluded)
    coverage = {
        "bytes": len(src), "eligible_bytes": eligible_bytes, "lines": len(original_lines),
        "excluded_line_ranges": list(ranges),
        **{k: counts[k] for k in (
            "function_candidates", "functions", "flow_functions", "body_bytes",
            "skipped_recovered_or_unmodeled_functions", "skipped_nested_functions",
            "skipped_directive_functions", "skipped_overlap_functions", "error_nodes", "missing_nodes",
        )},
        "flow_unsupported": dict(unsupported),
    }
    result = {"language": language, "sha256": hashlib.sha256(src).hexdigest(),
              "coverage": coverage, "features": out.counts, "examples": out.examples}
    if explain:
        result["matches"] = out.matches
    return result


def canonical_file(root, artifact, member):
    if Path(artifact).name != artifact or artifact in {"", ".", ".."} or Path(member).is_absolute():
        raise ValueError("invalid corpus path")
    relative = Path(artifact) / member
    if ".." in relative.parts:
        raise ValueError("invalid corpus path")
    resolved = (root / relative).resolve()
    if not resolved.is_relative_to((root / artifact).resolve()):
        raise ValueError("source escaped artifact directory")
    return resolved


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inventory", "--boundaries", type=Path, default=Path(".cache/boundaries.json"))
    p.add_argument("--source-root", type=Path, default=Path(".cache/src"))
    p.add_argument("--output", type=Path, default=Path(".cache/fingerprints.json"))
    p.add_argument("--artifact", action="append", help="restrict to artifact ID (repeatable)")
    p.add_argument("--path", help="restrict to one exact member path")
    p.add_argument("--explain", nargs=2, metavar=("FAMILY", "ID"), help="show normalized descriptor and matching lines")
    args = p.parse_args()
    inventory = json.loads(args.inventory.read_text())
    records = []
    seen = set()
    for row in inventory["files"]:
        if row.get("include") is not True:
            continue
        artifact, path = row["artifact"], row["path"]
        if args.artifact and artifact not in args.artifact or args.path and path != args.path:
            continue
        if (artifact, path) in seen:
            raise ValueError(f"duplicate admitted file {artifact}/{path}")
        seen.add((artifact, path))
        src = canonical_file(args.source_root, artifact, path).read_bytes()
        language = row.get("language") or ("c" if path.lower().endswith(".c") else "cpp")
        result = extract(src, language, row.get("exclude_lines", []), tuple(args.explain or []))
        if row.get("sha256") and row["sha256"] != result["sha256"]:
            raise ValueError(f"source hash mismatch for {artifact}/{path}")
        if args.explain:
            if result["matches"]:
                print(json.dumps({"artifact": artifact, "path": path, "matches": result["matches"]}))
        else:
            records.append({"artifact": artifact, "path": path, **result})
    if not seen:
        raise SystemExit("no admitted files matched")
    if not args.explain:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w") as f:
            json.dump({"schema_version": 1, "files": records}, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
        print(f"Fingerprint records written for {len(records)} files")


if __name__ == "__main__":
    main()
