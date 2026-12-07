#!/usr/bin/env python3
"""Count poker evidence in archived source text, or verify the accompanying ledger anchors."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Trigger terms intentionally omit everyday words such as "table" and generic API "Call".
# Retain exact class/event identifiers and common poker-specific terminology.
QUERIES = {
    "poker_or_specific_game_terms": r"poker|hold.?em|\b(?:ante|wager|flop|showdown|buy.?in|hole cards|side pot)\b|dealhand|ditchplayer",
    "table_protocol_or_events": r"\b(?:MSG_TABLE|CTable|(?:cs_)?mapTables|wxEVT_TABLE(?:ADDED|UPDATED|DELETED))\b",
    "table_type_definition": r"\b(?:class|struct)\s+CTable\s*(?::[^;]+)?\{",
    "poker_window_instantiation_or_derivation": r"(?:\bnew\s+|:\s*(?:(?:virtual|public|private|protected)\s+)*)C(?:PokerLobby|Poker)Dialog\w*",
}


def locate(files, pattern):
    regex = re.compile(pattern, re.I)
    hits = {}
    for name, text in files.items():
        offsets = [text.count("\n", 0, m.start()) + 1 for m in regex.finditer(text)]
        if offsets:
            hits[name] = sorted(set(offsets))
    return hits


def inspect(cache):
    results = {}
    for artifact in ("btc-nov08", "btc010", "btc013"):
        base = cache / "src" / artifact
        paths = sorted(p for p in base.rglob("*") if p.suffix.lower() in {".cpp", ".h", ".c"})
        if not paths:
            raise ValueError(f"Missing source files in {base}")
        sources = {p.relative_to(base).as_posix(): p.read_bytes().decode("latin1").replace("\r\n", "\n")
                   for p in paths if p.name not in {"uibase.cpp", "uibase.h"}}
        result = {"cpp_or_header_files_examined": len(paths), "outside_generated_files": {
            query: locate(sources, pattern) for query, pattern in QUERIES.items()}}
        if artifact != "btc-nov08":
            prefix = "bitcoin/src" if artifact == "btc010" else "src"
            header = (base / prefix / "uibase.h").read_bytes().decode("latin1").splitlines()[617:686]
            cpp = (base / prefix / "uibase.cpp").read_bytes().decode("latin1").splitlines()[1572:1731]
            result["generated"] = {"handlers": sum(bool(re.search(r"virtual void \w+\(", line)) for line in header),
                                   "skip_only_handlers": sum(bool(re.search(r"\{\s*event.Skip\(\);\s*\}", line)) for line in header),
                                   "connections": sum("->Connect(" in line for line in cpp),
                                   "disconnections": sum("->Disconnect(" in line for line in cpp)}
        results[artifact] = result
    return results


CONTROL_TERMS = {
    "PK-001": r"\bCPoker(?:Lobby)?DialogBase\b",
    "PK-002": r"\b(?:MSG_TABLE|mapTables|CTable)\b",
    "PK-003": r"\bwxEVT_TABLE(?:ADDED|UPDATED|DELETED)\b",
    "PK-004": QUERIES["poker_or_specific_game_terms"],
}


def control_frequencies(cache):
    metadata = json.loads((ROOT / "evidence/controls.json").read_text())
    authors = {m["id"]: m["author"] for m in metadata if m.get("corpus")}
    rows = json.loads((cache / "boundaries.json").read_text())["files"]
    patterns = {k: re.compile(v, re.I) for k, v in CONTROL_TERMS.items()}
    seen = {k: set() for k in patterns}
    represented = set()
    for r in rows:
        art = r["artifact"]
        if art not in authors or not r["include"]:
            continue
        represented.add(authors[art])
        text = (cache / "src" / art / r["path"]).read_bytes().decode("latin1").splitlines()
        for a, b in r["exclude_lines"]:
            text[a-1:b] = [""] * (b-a+1)
        text = "\n".join(text)
        for key, pattern in patterns.items():
            if pattern.search(text):
                seen[key].add(authors[art])
    return {k: {"pattern": CONTROL_TERMS[k], "authors_with_term": len(v),
                "authors_searched": len(represented), "observed_authors": sorted(v),
                "scope": "Case-insensitive matched text in admitted control files after line exclusions. This measures term incidence, not program purpose."}
            for k, v in seen.items()}


def verify(cache, ledger):
    findings = json.loads(ledger.read_text())["findings"]
    observed = control_frequencies(cache) if any(f["id"] in CONTROL_TERMS for f in findings) else {}
    for finding in findings:
        if finding["id"] in observed and finding["control_frequency"] != observed[finding["id"]]:
            raise ValueError(f"Control-frequency mismatch for {finding['id']}")
        for anchor in finding["sources"]:
            member = cache / "src" / anchor["artifact"] / anchor["path"]
            data = member.read_bytes()
            a, b = anchor["lines"]
            if not 1 <= a <= b <= len(data.splitlines()):
                raise ValueError(f"Invalid lines in {finding['id']}")
            if hashlib.sha256(data).hexdigest() != anchor["file_sha256"]:
                raise ValueError(f"Member hash mismatch for {member}")
            archive = cache / "artifacts" / anchor["artifact"]
            if hashlib.sha256(archive.read_bytes()).hexdigest() != anchor["artifact_sha256"]:
                raise ValueError(f"Container hash mismatch for {archive}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--control-frequency", action="store_true", help="scan the eligible control roster")
    args = parser.parse_args()
    if args.verify:
        verify(args.cache, ROOT / "evidence/poker.json")
    result = control_frequencies(args.cache) if args.control_frequency else inspect(args.cache)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
