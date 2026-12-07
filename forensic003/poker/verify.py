"""Read historical source as inert text. Verify the pinned poker evidence channel."""
import argparse
from collections import defaultdict
from difflib import SequenceMatcher
from hashlib import sha256
import json
from math import exp
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from forensic003.common import acquire_channel, records
from scripts.acquire_sources import read_limited

HERE = Path(__file__).resolve().parent
ARCHIVES = ("nov", "jan", "013", "th", "ps", "op", "skat")
EXTENSIONS = {".cpp", ".cc", ".c", ".h", ".hh", ".erl", ".hrl", ".py"}
SOURCE_EXT = EXTENSIONS | {".fbp", ".txt"}
SYMBOLS = ("AdvertRemoveSource", "AdvertStartPublish", "AdvertStopPublish", "MSG_TABLE",
           "mapTables", "cs_mapTables", "CTable", "wxEVT_TABLEADDED")
OUTBOUND = {"subscribe", "sub-cancel", "publish", "pub-cancel"}
SCAN = {
    "th": lambda p: p.startswith("src/net/"),
    "ps": lambda p: p.startswith("pokernetwork/"),
    "op": lambda p: p.startswith("src/"),
    "skat": lambda p: "/" not in p and p.startswith("SecureSkat"),
}
# Strings and comments are discarded, numeric literals and punctuation retained. Only
# a C++ comparison uses normalized tokens; applying its grammar to Erlang is misleading.
LEX = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|'
                 r'[A-Za-z_][A-Za-z_0-9]*|0[xX][0-9a-fA-F]+|[0-9]+|::|->|\+\+|--|!=|==|<=|>=|&&|\|\||[^\s]')
KEYWORDS = {"for", "while", "if", "else", "return", "case", "this", "const", "unsigned",
            "int", "typename", "template", "class", "struct", "bool", "void", "switch",
            "true", "false", "break", "continue", "static", "try", "catch", "new", "delete"}


def hexdigest(data):
    return sha256(data).hexdigest()


def archive(path):
    contents = {}
    with tarfile.open(path, "r:*") as tape:
        for f in tape:
            member = Path(f.name)
            if not f.isfile() or (member.suffix.lower() not in SOURCE_EXT and member.name not in {"README", "NEWS", "ChangeLog", "AUTHORS", "COPYING"}):
                continue
            if f.name in contents:
                raise ValueError("duplicate archive member " + f.name)
            with tape.extractfile(f) as stream:
                contents[f.name] = read_limited(stream, f.size)
    return contents


def suffix(tree, ending):
    matches = [(k, v) for k, v in tree.items() if k == ending or k.endswith("/" + ending)]
    if len(matches) != 1:
        raise ValueError(f"expected one member ending {ending}, found {len(matches)}")
    return matches[0]


def as_text(b):
    return b.decode("latin1").replace("\r\n", "\n")


def section(data, lo, hi):
    lines = as_text(data).split("\n")
    if not 1 <= lo <= hi <= len(lines):
        raise ValueError(f"invalid line range {lo}–{hi}")
    return "\n".join(lines[lo-1:hi])


def lexemes(text, normalized=False):
    out = []
    for m in LEX.finditer(text):
        w = m[0]
        if w.startswith(("//", "/*", '"', "'")):
            continue
        if normalized and re.fullmatch(r'[a-zA-Z_]\w*', w) and w not in KEYWORDS:
            w = "IDENT"
        out.append((w, m.start(), m.end()))
    return out


def toks(text, normalized=False):
    return [w for w, _, _ in lexemes(text, normalized)]


def spans(text, pattern):
    return [i for i, line in enumerate(text.split("\n"), 1) if re.search(pattern, line)]


def clone_search(query, candidates):
    answer = {}
    for norm in (False, True):
        needle = toks(query, norm)
        hits = []
        for path, raw in candidates.items():
            text = as_text(raw)
            lex = lexemes(text, norm)
            tokens = [w for w,_,_ in lex]
            # Keep repeated syntax tokens in the search index.
            query_index, index, size = SequenceMatcher(None, needle, tokens, autojunk=False).find_longest_match()
            if size:
                lo = 1+text.count("\n",0,lex[index][1])
                hi = 1+text.count("\n",0,lex[index+size-1][2])
                hits.append((size, path, index, query_index, lo, hi))
        mx = max((x[0] for x in hits), default=0)
        answer["identifier_masked" if norm else "exact_tokens"] = {
            "query_tokens": len(needle), "max_contiguous_tokens": mx,
            "full_match_files": sum(r[0] == len(needle) for r in hits),
            "best_members": [{"member": p, "member_token_offset": i, "query_token_offset": j, "lines": [lo, hi]}
                             for size, p, i, j, lo, hi in sorted(hits) if size == mx],
        }
    return answer


def protocol_scan(members):
    return {name: sorted(p for p, raw in members.items() if re.search(r'\b' + name + r'\b', as_text(raw))) for name in SYMBOLS}


def source_observations(a):
    nov = a["nov"]
    node = suffix(nov, "node.cpp")[1]
    main = suffix(nov, "main.cpp")[1]
    teardown = section(node, 211, 213)
    table_role_substitution = {"cs_mapTables": "cs_mapProducts", "CTable": "CProduct",
                              "mapTables": "mapProducts", "MSG_TABLE": "MSG_PRODUCT"}
    def comparison(left, right):
        return {"tokens": len(toks(left)),
                "equal_after_four_declared_substitutions": [table_role_substitution.get(t, t) for t in toks(left)] == toks(right),
                "equal_after_masking_identifiers": toks(left, True) == toks(right, True)}
    out = {"november_within_source": {
        "cleanup": comparison(teardown, section(node, 214, 216)),
        "inventory_lookup": comparison(section(main, 1336, 1336), section(main, 1335, 1335)),
        "substitutions": table_role_substitution}, "control_sources": {}, "bitcoin": {}}
    for key, use in SCAN.items():
        members = {p: v for p, v in a[key].items() if Path(p).suffix.lower() in EXTENSIONS and use(p.split("/", 1)[-1])}
        if not members:
            raise ValueError("no selected files for " + key)
        out["control_sources"][key] = {
            "source_file_count": len(members), "sha256_by_member": {p: hexdigest(v) for p, v in sorted(members.items())},
            "exact_identifier_files": protocol_scan(members),
            "le_roux_author_name_files": sorted(p for p, raw in members.items() if re.search(rb'\bPaul\s+(?:Calder\s+)?Le\s*Roux\b', raw, re.I)),
        }
        if key in {"th", "skat"}:
            out["control_sources"][key]["november_cleanup_clone_search"] = clone_search(teardown, members)
    for key in ("nov", "jan", "013"):
        code = {p: as_text(v) for p, v in a[key].items() if Path(p).suffix.lower() in {".h", ".cpp", ".c"}}
        main_file = as_text(suffix(a[key], "main.cpp")[1])
        handlers = sorted(set(re.findall(r'\bstrCommand\s*==\s*"([^"]+)"', main_file)))
        sends = defaultdict(list)
        for p, text in code.items():
            for i, line in enumerate(text.split("\n"), 1):
                m = re.search(r'\bPushMessage\(\s*"(subscribe|sub-cancel|publish|pub-cancel)"', line)
                if m:
                    sends[m[1]].append([p, i])
        manual = {p: v for p, v in code.items() if Path(p).name not in {"uibase.cpp", "uibase.h"}}
        out["bitcoin"][key] = {
            "code_files": len(code), "manual_search_files_including_libraries": len(manual),
            "dispatch_string_literals": handlers, "outbound_publication_calls": dict(sends),
            "publication_literals_dispatched": sorted(set(handlers) & OUTBOUND),
            "manual_identifiers": {symbol: {p: lines for p, text in manual.items() if (lines := spans(text, r'\b'+symbol+r'\b'))}
                                   for symbol in SYMBOLS},
            "poker_window_subclass_or_instantiation": {p: lines for p,t in manual.items()
                if (lines := spans(t,r'\bnew\s+CPoker|:\s*(?:public|protected|private)\s+CPoker'))},
            "table_type_defining_class_head": {p: lines for p,t in manual.items() if
                (lines := spans(t,r'\b(?:class|struct)\s+CTable\s*(?=[:{]|$)'))},
        }
        if key != "nov":
            body = section(suffix(a[key], "uibase.cpp")[1], 1573, 1731)
            header = section(suffix(a[key], "uibase.h")[1], 618, 686)
            out["bitcoin"][key]["generated_poker_classes"] = {
                "connect": body.count("->Connect("), "disconnect": body.count("->Disconnect("),
                "handler_declarations": len(re.findall(r'virtual void \w+\(',header)),
                "skip_only": len(re.findall(r'\{\s*event.Skip\(\);\s*\}',header))}
    return out


def run(paths):
    arts = {key: archive(paths["poker-"+key]) for key in ARCHIVES}
    result = source_observations(arts)
    gambling = r"(?i)\b(?:poker|casino|gambling|gaming|betting|sportsbook|lottery)\b"
    result["company_page_term_search"] = {
        "pattern": gambling,
        "matched_lines": {key: spans(as_text(path.read_bytes()), gambling) for key, path in sorted(paths.items())
                          if key.startswith("poker-corp-") and key != "poker-corp-e4mcontact"},
    }
    result["rendezvous_example"] = {"population": 100000, "publisher_reach": 1000, "subscriber_reach": 1000,
        "bitcoin_comment_model": round(1 - (1 - 1000/100000)**1000, 12),
        "bubblestorm_approximation": round(1-exp(-1000*1000/100000), 12)}
    for item in records("poker", "findings.json"):
        for s in item.get("anchors", []):
            if s["source"] not in item["sources"]:
                raise ValueError(f"undeclared source for {item['id']}")
            key = s["source"].removeprefix("poker-")
            if key in arts:
                member = arts[key][s["member"]]
            else:
                member = paths[s["source"]].read_bytes()
            if hexdigest(member) != s["member_sha256"]:
                raise ValueError(f"anchor digest differs in {item['id']}")
            if s.get("pdf_page"):
                page = str(s["pdf_page"])
                text = subprocess.check_output(["pdftotext","-f",page,"-l",page,"-layout",str(paths[s["source"]]),"-"]).decode("utf8")
            else:
                text = section(member, *s["lines"])
            if not re.search(s["pattern"], text, re.I):
                raise ValueError(f"anchor missing in {item['id']}: {s}")
    return result


def search_projection(payload, schema):
    if schema == "github":
        return {"reported_hits": payload["total_count"], "returned_record_ids": [v.get("sha") or v.get("full_name") for v in payload["items"]],
                "incomplete": payload["incomplete_results"]}
    response = payload["response"]
    return {"reported_hits": response["numFound"], "returned_record_ids": [r["identifier"] for r in response["docs"]], "incomplete": None}


def refresh_searches():
    """Report the live index beside the historical observation, without overwriting it."""
    for row in json.loads((HERE/"searches.json").read_text()):
        request = urllib.request.Request(row["url"], headers={"User-Agent": "SOLOTSHI-Archive-Research/1.0"})
        with urllib.request.urlopen(request, timeout=25) as response:
            raw = response.read(4_000_001)
        if len(raw) > 4_000_000:
            raise ValueError("discovery response too large")
        current = search_projection(json.loads(raw), row["schema"])
        print(json.dumps({"id": row["id"], "current": current, "observed_2026_12_07": row["projected"],
                          "live_response_sha256": hexdigest(raw), "same_projection": current == row["projected"]}))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--offline", action="store_true")
    p.add_argument("--refresh-searches", action="store_true", help="optional live catalogue comparison; never overwrites observations")
    args = p.parse_args()
    if args.refresh_searches:
        if args.offline:
            p.error("--refresh-searches needs network access")
        refresh_searches()
        return
    result = run(acquire_channel("poker", args.offline))
    if result != json.loads((HERE/"measurements.json").read_text()):
        raise ValueError("poker source observations differ")
    print("Poker archives, source anchors, protocols, control measurements and rendezvous example verified.")


if __name__ == "__main__":
    main()
