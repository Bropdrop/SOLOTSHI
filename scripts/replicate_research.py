#!/usr/bin/env python3
"""Independent static recounts of published claims. No target or study code is imported."""
import argparse
import csv
from collections import Counter
from hashlib import sha256
import io
import json
import math
from pathlib import Path, PurePosixPath
import re
import statistics
import tarfile
from urllib.request import Request, urlopen

from acquire_sources import digest, members


ROOT = Path(__file__).resolve().parents[1]
STUDY_NAMES = {
    "e4m201": "e4m", "btc010": "satoshi-v0.1.0", "trottier": "satoshi",
    "nov-incomplete": "satoshi-nov2008",
}
POOL = ["back_hashcash_1.21", "finney_rpow_1.2.0", "leroux_e4m_2.01", "mccaleb_newcoin_2011",
        "mixmaster_3.0_project", "satoshi_nov2008", "satoshi_v0.1.0", "weidai_cryptopp_5.5.2"]
CODE_SUFFIX = {".h", ".c", ".cpp", ".cc", ".cxx", ".hpp", ".hxx"}
IGNORED_BTC = {"uibase.h", "uibase.cpp", "sha.h", "sha.cpp"}
MATO_KEYWORDS = set("""auto break case char const continue default do double else enum extern float for goto
if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void
volatile while _Bool _Complex _Imaginary class namespace template typename public private protected virtual static
friend this new delete operator using try catch throw explicit mutable true false bool nullptr NULL and or not""".split())
TAKEOVER_KEYWORDS = set("""if else for while do switch case return break continue goto sizeof typedef struct class union
enum public private protected virtual static const extern inline unsigned signed int char long short void bool float double
auto register volatile template typename namespace using new delete this true false NULL operator friend throw try catch default
include define ifdef ifndef endif pragma undef elif""".split())
SAT_PREFIX = re.compile(r"^(vch|psz|str|map|set|pindex|pfrom|pto|pnode|ptx|vec|n|f|p|v|ch|hash|wtx|tx)[A-Z]")
WIN_PREFIX = re.compile(r"^(dw|lp|lpsz|sz|w|b|by|u|ul|l|i|h|hwnd|c|cb|ch|pb|pv)[A-Z]")
LEX = re.compile(r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\[^\n]|[^"\\\n])*"?|'(?:\\[^\n]|[^'\\\n])*'?""")
DECL = re.compile(r"\b(?:int|unsigned|char|bool|long|short|double|float|void|string|uint256|int64|DWORD|BOOL|BYTE|size_t|word32|byte|[A-Z]\w*)\s*[*&]?\s*[*&]?\s*([A-Za-z_]\w*)\s*(?=[=;,)\[])")
FUNCTION = re.compile(r"(?:::|^|[\s\*&])([A-Za-z_]\w*)\s*\([^;]*\)\s*(const)?\s*\{?\s*$")
ID = r"\b[A-Za-z_][A-Za-z0-9_]*\b"


def ratio(numerator, denominator, digits=3):
    return round(numerator / denominator, digits) if denominator else None


def census_mato(files, vocabulary):
    """Reproduce the original regex order, nonblank denominator and case-sensitive suffixes."""
    c = Counter()
    words = Counter()
    for data in files.values():
        s = data.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
        blockless, block_count = re.subn(r"/\*.*?\*/", " ", s, flags=re.S)
        plain, line_count = re.subn(r"//[^\n]*", "", blockless)
        plain = re.sub(r'"(?:[^"\\]|\\.)*"', " ", plain)
        plain = re.sub(r"'(?:[^'\\]|\\.)*'", " ", plain)
        ids = [w for w in re.findall(ID, plain) if w not in MATO_KEYWORDS]
        words.update(w for w in ids if w in vocabulary)
        c["identifier_tokens"] += len(ids)
        c["hungarian_C_tokens"] += sum(bool(re.fullmatch(r"C[A-Z][a-zA-Z0-9]*", w)) for w in ids)
        c["block_comments"] += block_count
        c["line_comments"] += line_count
        for line in s.split("\n"):
            if line.strip():
                c["nonblank"] += 1
                c["tabs"] += line.startswith("\t")
                c["spaces"] += line.startswith(" ")
    return dict(files=len(files), **c, function_word_freq={w:1000*words[w]/c["identifier_tokens"] for w in vocabulary}, space_ratio=c["spaces"] / (c["tabs"] + c["spaces"]),
                hungarian_C_ratio=c["hungarian_C_tokens"]/c["identifier_tokens"],
                block_per_kloc=1000*c["block_comments"]/c["nonblank"],
                line_per_kloc=1000*c["line_comments"]/c["nonblank"])


def mask(text):
    comments = []

    def replace(match):
        token = match[0]
        if token.startswith("/"):
            comments.append(token)
            return re.sub("[^\n]", " ", token)
        return token[0] + " " * max(0, len(token) - 2) + token[0]

    return LEX.sub(replace, text), comments


# Regex definitions recover the published operational tests, including their
# narrow whitespace, datatype and API conventions. Counts are not AST declarations.
RATIO_PATTERNS = {
    "kw_space_ratio": (r"\b(?:if|for|while|switch) \(", r"\b(?:if|for|while|switch)\("),
    "comma_space_ratio": (r",[ \t]", r",[^ \t\n]"),
    "assign_spaced_ratio": (r"\w = \w", r"\w=\w"),
    "ptr_type_side_ratio": (r"\b[A-Za-z_]\w*[*&] [A-Za-z_]", r"\b[A-Za-z_]\w* [*&][A-Za-z_]"),
    "preinc_ratio": (r"\+\+[A-Za-z_]", r"[A-Za-z_\]]\+\+"),
    "hex_lower_ratio": (r"0x[0-9a-f]*[a-f][0-9a-f]*\b", r"0x[0-9A-F]*[A-F][0-9A-F]*\b"),
}
KLOC = {
    "goto": r"\bgoto\b", "eq_null": r"[!=]= ?NULL|NULL ?[!=]=",
    "define": r"^#\s*define\b", "return_paren": r"\breturn ?\(",
    "printf_family": r"\b(?:printf|fprintf|sprintf|snprintf|strprintf|_snprintf|wsprintf)\s*\(",
    "cuddled_else": r"^\}\s*else\b",
}
RATIO_PATTERNS = {k: tuple(re.compile(p) for p in pair) for k, pair in RATIO_PATTERNS.items()}
KLOC = {k: re.compile(p) for k, p in KLOC.items()}


def census_takeover(files):
    counts = Counter()
    lengths = []
    declarations = set()
    rationale = Counter()
    for data in files.values():
        raw = data.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
        clean, comments = mask(raw)
        counts["block"] += sum(c.startswith("/*") for c in comments)
        counts["line"] += sum(c.startswith("//") for c in comments)
        rationale["comment_words"] += sum(len(re.findall(r"\b[A-Za-z]+\b", c)) for c in comments)
        rationale["reason_markers"] += sum(len(re.findall(r"\b(?:because|therefore|in order to|so that)\b", c, re.I)) for c in comments)
        rationale["comment_bytes"] += sum(len(c) for c in comments)
        for prefix in re.findall(r"\b(?:bool|BOOL)\s+([fb])[A-Z]\w*", clean):
            counts["bool_" + prefix] += 1
        lines = clean.split("\n")
        for i, (line, original) in enumerate(zip(lines, raw.split("\n"))):
            if not original.strip():
                continue
            lengths.append(len(original.expandtabs(4)))
            stripped = line.strip()
            if not stripped:
                counts["comment_only"] += 1
                continue
            counts["code_lines"] += 1
            indent = line[:len(line)-len(line.lstrip(" \t"))]
            counts["tab"] += indent.startswith("\t")
            counts["space"] += bool(indent) and "\t" not in indent
            counts["solo_brace"] += stripped == "{"
            counts["end_brace"] += stripped.endswith("{") and not stripped.startswith("{")
            for key, (a,b) in RATIO_PATTERNS.items():
                counts[(key,1)] += len(a.findall(stripped))
                counts[(key,0)] += len(b.findall(stripped))
            for key, pattern in KLOC.items():
                counts[key] += len(pattern.findall(stripped))
            counts["oneline_body"] += bool(re.search(r"\{[^{}]*;\s*\}\s*$", stripped) and re.search(r"\)\s*(const\s*)?\{", stripped))
            declarations.update(t for t in DECL.findall(stripped) if len(t) > 1 and t not in TAKEOVER_KEYWORDS)
            for name, gap in re.findall(r"\b([A-Za-z_]\w*)( ?)\(", stripped):
                if name not in TAKEOVER_KEYWORDS and name != "defined":
                    counts[("call", gap)] += 1
            if line.startswith("{") and i>1:
                prev, prev2 = lines[i-1].rstrip(), lines[i-2]
                if (re.match(r"^[A-Za-z_][\w:~]*\s*\(.*\)\s*(const)?$",prev)
                    and re.fullmatch(r"[A-Za-z_][\w\s\*&<>:,]*",prev2.strip())
                    and prev2[:1] not in " \t"):
                    counts["split_return"] += 1
                elif re.match(r"^[A-Za-z_][\w\s\*&<>:,]*\s[\*&]?[A-Za-z_][\w:~]*\s*\(.*\)\s*(const)?$",prev):
                    counts["same_return"] += 1
            if stripped.endswith("{"):
                header = lines[i-1] if stripped == "{" and i else line
                m = FUNCTION.search(header)
                if m and m[1] not in TAKEOVER_KEYWORDS | {"CRITICAL_BLOCK","foreach","BOOST_FOREACH","IMPLEMENT_SERIALIZE"}:
                    counts["funcs"] += 1
                    counts["pascal"] += m[1][0].isupper() and not re.fullmatch(r"[A-Z][A-Z0-9_]+",m[1])
                    counts["camel"] += bool(re.match(r"^[a-z]+[A-Z]",m[1]))
    c = counts
    def two(a,b):
        return ratio(c[a],c[a]+c[b])
    features = {key:two((key,1),(key,0)) for key in RATIO_PATTERNS}
    for key in [*KLOC,"oneline_body"]:
        features[key + "_per_kloc"] = ratio(1000*c[key],c["code_lines"],2)
    features.update(tab_indent_ratio=two("tab","space"), allman_ratio=two("solo_brace","end_brace"),
                    line_comment_ratio=two("line","block"), comment_lines_pct=ratio(100*c["comment_only"],len(lengths),1),
                    mean_line_len=round(statistics.mean(lengths),1), p95_line_len=sorted(lengths)[int(.95*len(lengths))],
                    call_space_before_paren_ratio=two(("call"," "),("call","")),
                    gnu_return_type_own_line_ratio=two("split_return","same_return"),
                    func_name_pascal_pct=ratio(100*c["pascal"],c["funcs"],1),
                    func_name_camel_pct=ratio(100*c["camel"],c["funcs"],1))
    tests = {"satoshi_prefix":SAT_PREFIX.match, "win_hungarian":WIN_PREFIX.match,
             "lowercase_word":re.compile(r"^[a-z][a-z0-9]*$").match,
             "snake":re.compile(r"^[a-z]+(_[a-z0-9]+)+$").match,
             "m_prefix":re.compile(r"^m_?[A-Z]").match,
             "camel_lower":lambda s: re.match(r"^[a-z]{2,}[A-Z]",s) and not SAT_PREFIX.match(s) and not WIN_PREFIX.match(s)}
    for key, test in tests.items():
        features["decl_" + key + "_pct"] = ratio(100*sum(bool(test(w)) for w in declarations),len(declarations),1)
    raw_counts = {k:c[k] for k in ["line","block","tab","space","solo_brace","end_brace","code_lines","goto","bool_f","bool_b","pascal","funcs","same_return","split_return","comment_only"]}
    return dict(features=features,files=len(files),nonblank=len(lengths),distinct_declared=len(declarations),counts=raw_counts,
                comment_proxies=dict(rationale))


def sha(data):
    return sha256(data).hexdigest()


def study_distance(actual, table):
    squares = []
    for k,a in actual["leroux_e4m_2.01"]["features"].items():
        b = actual["satoshi_v0.1.0"]["features"][k]
        # Two fresh rows, six published calibration rows. The target also occurs
        # in the published normalizer. This is an arithmetic replication only.
        vals = [actual[n]["features"][k] if n in actual else float(table[n][k])
                for n in POOL if n in actual or table[n][k] != ""]
        sd = statistics.pstdev(vals) or 1
        if a is not None and b is not None:
            squares.append(((a-b)/sd)**2)
    return round(math.sqrt(statistics.mean(squares)),6), len(squares)


def mato_distances(targets, published):
    fresh = {study:targets[artifact] for artifact,study in STUDY_NAMES.items()}
    values = {}
    for r in published:
        name = r["author"]
        if name in fresh:
            v = fresh[name]
            axes = [v["hungarian_C_ratio"],v["space_ratio"],v["line_per_kloc"]]
            words = v["function_word_freq"]
        else:
            axes = [r["naming_pct"].get("Hungarian_C",0),r["indent"]["space_ratio"],r["line_comments_per_kloc"]]
            words = r["function_word_freq"]
        values[name] = (axes,words)
    result = {}
    for pool, names in [("ten_row_article",[n for n in values if not n.startswith("wright-")]),
                        ("twelve_row_pinned_revision",list(values))]:
        composites = {n:0.0 for n in fresh}
        for i in range(3):
            col = [values[n][0][i] for n in names]
            for n in fresh:
                composites[n] += (values[n][0][i]-statistics.mean(col))/statistics.pstdev(col)
        normalized = []
        for word in values["satoshi"][1]:
            spread = statistics.pstdev(values[n][1][word] for n in names)
            difference = abs(values["satoshi"][1][word] - values["e4m"][1][word])
            normalized.append(difference/(spread or 1))
        result[pool] = {"composites":composites,"e4m_to_trottier_function_word_delta":statistics.mean(normalized),
                        "number_of_rows":len(names),"independently_recounted_rows":len(fresh)}
    return result


def region_mask(data, spans):
    lines = data.splitlines(keepends=True)
    for start,end in spans:
        if not (1 <= start <= end <= len(lines)):
            raise ValueError(f"mask exceeds input: {start}..{end}")
        for i in range(start-1,end):
            lines[i] = re.sub(rb"[^\r\n]",b" ",lines[i])
    return b"".join(lines)


def control_counts(cache, inventory, controls):
    project_flags = {}
    for row in controls:
        n = row["id"]
        if not row["corpus"]:
            continue
        files = {}
        for record in inventory:
            if record["artifact"] == n and record["include"]:
                buf = (cache/"src"/n/record["path"]).read_bytes()
                if sha(buf) != record["sha256"]:
                    raise ValueError(f"Control member mismatch: {record['path']}")
                files[record["path"]] = region_mask(buf,record["exclude_lines"])
        if not files:
            raise ValueError(f"Missing control boundary records for {n}")
        profile = census_takeover(files)
        c = profile["counts"]
        has_registry_query = any(re.search(rb'RegQueryValueEx\s*\(\s*HKEY_PERFORMANCE_DATA\s*,\s*"Global"',v) for v in files.values())
        project_flags[n] = {
            "author":row["author"], "global_performance_query":has_registry_query,
            "any_goto": bool(c["goto"]), "bool_f_no_b": c["bool_f"]>0 and c["bool_b"]==0,
            "bool_b_more_than_f":c["bool_b"]>c["bool_f"], "allman_ratio_at_least_099": (profile["features"]["allman_ratio"] or 0)>=.99,
            "any_reason_marker":bool(profile["comment_proxies"]["reason_markers"]),
            "majority_tab":c["tab"]>c["space"], "pure_space":c["tab"]==0 and c["space"]>0,
        }
    names = {p["author"] for p in project_flags.values()}
    return {"projects":project_flags,"authors":len(names),"positive_authors":{
        k:len({p["author"] for p in project_flags.values() if p[k]})
        for k in next(iter(project_flags.values())) if k!="author"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT/".cache")
    parser.add_argument("--out", type=Path, default=ROOT/"reports/replication.json")
    parser.add_argument("--boundaries", type=Path, help="Reviewed file and region inventory (default CACHE/boundaries.json)")
    parser.add_argument("--check-catalogs", action="store_true",help="Repeat the two live catalog queries; print metadata and current counts only")
    args = parser.parse_args()
    rows = {}
    for registry in ["literature","targets"]:
        rows.update({r["id"]:r for r in json.loads((ROOT/f"evidence/{registry}.json").read_bytes())})
    if args.check_catalogs:
        for name in ["gambling-gh","gambling-ia"]:
            req = Request(rows[name]["url"],headers={"User-Agent":"SOLOTSHI-forensics"})
            with urlopen(req,timeout=30) as response:
                b = response.read(2*1024*1024)
            obj = json.loads(b)
            count = obj["total_count"] if name=="gambling-gh" else obj["response"]["numFound"]
            print(json.dumps({"id":name,"url":req.full_url,"count":count,"response_sha256":sha(b)}))
        return
    def path(name):
        p = args.cache/"artifacts"/name
        if digest(p) != rows[name]["sha256"]:
            raise ValueError(f"Mismatch for {name}")
        return p
    def archives(name):
        return dict(members(path(name),rows[name]["format"]))
    data = {n:archives(n) for n in [*STUDY_NAMES,"btc-nov08"]}
    with tarfile.open(path("mato-stylometry")) as tar:
        m=next(x for x in tar if x.name.endswith("/results/code-style-features.json"))
        published_mato=json.load(tar.extractfile(m))["features"]
    def source_for(n):
        return {p:b for p,b in data[n].items() if PurePosixPath(p).suffix in CODE_SUFFIX
                and (n not in ("trottier","btc010") or PurePosixPath(p).name not in IGNORED_BTC)}
    mato = {}
    for n in data:
        prof = census_mato(source_for(n), published_mato[0]["function_word_freq"])
        published = next((f for f in published_mato if f["author"]==STUDY_NAMES.get(n)),None)
        if published:
            reference = {"files":published["n_files"],"nonblank":published["total_loc"],
                         "identifier_tokens":published["total_identifier_tokens"],"hungarian_C_ratio":published["naming_pct"]["Hungarian_C"],
                         "line_per_kloc":published["line_comments_per_kloc"],"block_per_kloc":published["block_comments_per_kloc"],
                         "space_ratio":published["indent"]["space_ratio"]}
            prof["published_fields_tested"] = list(reference)
            prof["differences_from_published"] = {k:{"calculated":prof[k],"published":v} for k,v in reference.items()
                                                  if not math.isclose(prof[k],v,rel_tol=1e-12)}
        mato[n] = prof
    filenames=json.loads((ROOT/"evidence/replication-roster.json").read_bytes())["takeover_e4m201"]
    target_files = {"leroux_e4m_2.01":{"e4m201/"+p:data["e4m201"]["e4m201/"+p] for p in filenames},
                    "satoshi_v0.1.0":source_for("btc010")}
    table = {r["corpus"]:r for r in csv.DictReader(io.StringIO(path("takeover-metrics-csv").read_text()))}
    profiles = {n:census_takeover(f) for n,f in target_files.items()}
    for n,p in profiles.items():
        p["differences_from_published"] = {k:{"calculated":v,"published":float(table[n][k])}
                                          for k,v in p["features"].items() if v != float(table[n][k])}
        p["bool_counts_match_published"] = all(p["counts"]["bool_"+k]==int(table[n]["bool_"+k+"_prefix"]) for k in "fb")
    dist, count = study_distance(profiles,table)
    library=archives("libgcrypt121")
    anchor_specs = [
        ("e4m201","e4m201/common/Random.c",[(1,2),(474,482),(486,507)]),
        ("e4m201","e4m201/common/Dlgcode.c",[(124,143)]),
        ("btc010","bitcoin/src/util.cpp",[(57,86),(295,308)]),
        ("libgcrypt121","libgcrypt-1.2.1/cipher/rndw32.c",[(1,24),(398,400),(462,495)]),
    ]
    anchors = []
    for n,p,spans in anchor_specs:
        buf = (library if n=="libgcrypt121" else data[n])[p]
        anchors.append({"artifact":n,"artifact_sha256":rows[n]["sha256"],"path":p,"member_sha256":sha(buf),"lines":spans})
    strict = {}
    boundary_file = args.boundaries or args.cache/"boundaries.json"
    inventory = json.loads(boundary_file.read_bytes())["files"]
    for n in ["e4m201","btc010"]:
        selected = {r["path"]:region_mask(data[n][r["path"]],r["exclude_lines"]) for r in inventory
                    if r["artifact"]==n and r["include"]}
        full = census_takeover(selected)
        strict[n] = {key:full[key] for key in ["counts","files","nonblank","comment_proxies"]}
    rates = control_counts(args.cache, inventory, json.loads((ROOT/"evidence/controls.json").read_bytes()))
    composites = mato_distances(mato, published_mato)
    for record in mato.values():
        record.pop("function_word_freq")
    result = {"mato_raw_study_boundaries":mato,"mato_pool_sensitivity":composites,"takeover_raw_study_boundaries":profiles,
              "takeover_distance":{"recomputed":dist,"reported":1.328,"dimensions":count,
                                   "scaling":"Two target rows recomputed from source, six published calibration rows from metrics.csv."},
              "strict_file_comment_sensitivity":strict,"control_frequencies":rates,"manual_audit_anchors":anchors}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    main()
