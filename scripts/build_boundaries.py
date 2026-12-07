#!/usr/bin/env python3
"""Apply reviewed file and region boundaries to source-only archive extractions."""
import argparse
import fnmatch
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

SOURCE_SUFFIXES = {".c", ".cpp", ".cxx", ".cc", ".h", ".hh", ".hpp", ".hxx", ".inc"}

# Exact paths inside each release root. Case is folded only for historical Windows targets.
E4M_INCLUDED = set("""
common/cache.c common/combo.c common/dismount.c common/dlgcode.c common/format.c
common/password.c common/progress.c setup/dir.c setup/setup.c volformat/volformat.c
volmount/cmdline.c volmount/volmount.c voltest/voltest.c
""".split())
BTC_INCLUDED = set("""
base58.h db.cpp db.h irc.cpp main.cpp main.h market.cpp market.h net.cpp net.h
script.cpp script.h serialize.h ui.cpp ui.h util.cpp util.h
""".split())
NOV_INCLUDED = {"main.cpp", "main.h", "node.cpp", "node.h"}

# Inclusive, 1-based, on the specific digest-pinned release before newline conversion.
BTC_MASKS = {
    "main.cpp": [(2138, 2180, "SHA-256 padding and Crypto++ SHA-256 adapter")],
    "serialize.h": [(345, 367, "overload-resolution technique explicitly credited to Boost")],
    "util.cpp": [(14, 52, "OpenSSL Win32 locking and process initialization idiom")],
}
NOV_MASKS = {"main.cpp": [(1819, 1861, "SHA-256 padding and Crypto++ SHA-256 adapter")]}


def decision(include, authorship, reason, regions=()):
    return {"include": include, "authorship": authorship, "reason": reason,
            "exclude_lines": [[a, b] for a, b, _ in regions],
            "region_reasons": [why for _, _, why in regions]}


def e4m_boundary(path, data):
    name = path.name
    if path.parts[0] in {"crypto", "tools"} or name.startswith("getopt."):
        return decision(False, "third-party or conventional", "Bundled cryptography, tool or GNU getopt family")
    if name == "resource.h":
        return decision(False, "generated or unknown", "Resource editor definitions")
    if path.suffix == ".h":
        return decision(False, "mixed or generated", "Header may contain mkproto output; omit all E4M headers")
    if path.parts[0] in {"ntdriver", "windriver"}:
        return decision(False, "mixed or unknown", "Unlocalized driver contributions including file hosting or Win9x code")
    if name in {"random.c", "volumes1.c", "sdvol.c"}:
        return decision(False, "mixed or unknown", "Cryptlib/SFS-derived or compatibility code; manual Credits")
    if name in {"crypto.c", "crc.c", "endian.c", "pkcs5.c", "fat.c"}:
        return decision(False, "unknown at implementation level", "Crypto wrapper, table, standard algorithm or format implementation")
    if path.as_posix() not in E4M_INCLUDED:
        return decision(False, "unknown", "Outside reviewed first-party application list")
    if not data or b"Paul Le Roux" not in data.splitlines()[0]:
        return decision(False, "unknown", "No individual notice on otherwise eligible E4M file")
    return decision(True, "probable", "Reviewed application module with individual notice",
                    [(1, 2, "individual rights notice")])


def bitcoin_boundary(artifact, rel, data, source_root):
    nov = artifact == "btc-nov08"
    expected_dir = {"btc010": "bitcoin/src", "btc013": "src", "btc-nov08": "."}[artifact]
    if str(rel.parent) != expected_dir:
        return decision(False, "unknown", "Outside reviewed Bitcoin release source directory")
    name = rel.name
    if name in {"uibase.cpp", "uibase.h"}:
        return decision(False, "generated", "wxFormBuilder generator banner and matching form project")
    if name in {"sha.cpp", "sha.h"}:
        return decision(False, "third-party", "Bundled Crypto++ SHA implementation and header")
    if name not in (NOV_INCLUDED if nov else BTC_INCLUDED):
        return decision(False, "unknown at implementation level", "Omit bignum, key or integer wrappers and non-implementation headers")
    if artifact == "btc013":
        baseline = source_root / "btc010/bitcoin/src" / name
        if data.splitlines() != baseline.read_bytes().splitlines():
            return decision(False, "unknown revision author", "Changed since 0.1.0; January contributors cannot be resolved per line")
    lines = data.splitlines()
    if not lines or b"Satoshi Nakamoto" not in lines[0]:
        return decision(False, "unknown", "No pseudonymous notice on candidate Bitcoin file")
    masks = NOV_MASKS if nov else BTC_MASKS
    return decision(True, "probable", "Reviewed release code with pseudonymous notice",
                    [(1, 19 if nov else 3, "release licence and author notice"), *masks.get(name, [])])


def leading_attribution_range(data):
    """Mask a contiguous leading legal/comment banner and preserve source offsets."""
    lines = data.splitlines()
    last = 0
    block = False
    marked = False
    marker = re.compile(rb"copyright|@author|\bauthor[s]?:|written by|SPDX-License-Identifier", re.I)
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            continue
        if block or stripped.startswith(b"/*"):
            if b"*/" in stripped:
                if stripped.split(b"*/", 1)[1].strip():
                    break  # Code shares the closing line.
                block = False
            else:
                block = True
        elif not stripped.startswith(b"//"):
            break
        marked |= bool(marker.search(stripped))
        last = number
    return [(1, last, "leading attribution or legal banner")] if marked and last and not block else []


def classify(metadata, rel, data, source_root):
    artifact = metadata["id"]
    rel = PurePosixPath(rel)
    if artifact in {"e4m200", "e4m201"}:
        parts = rel.as_posix().lower().split("/")
        if artifact == "e4m201":
            if parts[0] != "e4m201":
                return decision(False, "unknown", "Unexpected E4M release root")
            parts = parts[1:]
        return e4m_boundary(PurePosixPath(*parts), data)
    if artifact in {"btc010", "btc013", "btc-nov08"}:
        return bitcoin_boundary(artifact, rel, data, source_root)
    if any(fnmatch.fnmatchcase(str(rel), pat) for pat in metadata.get("include_globs", [])):
        ranges = metadata.get("exclude_ranges", {}).get(str(rel), [])
        if any(len(pair) != 2 or not all(type(n) is int for n in pair)
               or not 1 <= pair[0] <= pair[1] for pair in ranges):
            raise ValueError(f"Invalid contributed range in {artifact}/{rel}")
        regions = leading_attribution_range(data)
        regions.extend((a, b, "Control provenance review excludes mixed or contributed lines") for a, b in ranges)
        return decision(True, "probable", "Explicitly attributed control file in reviewed manifest", regions)
    return decision(False, "unknown or third-party", "Outside reviewed control file list")


def read_catalog(path):
    obj = json.loads(path.read_text())
    return obj["artifacts"] if isinstance(obj, dict) else obj


def build(artifacts, src):
    records = []
    for meta in sorted(artifacts, key=lambda m: m["id"]):
        if not meta.get("corpus"):
            continue
        target = src / meta["id"]
        if not target.is_dir():
            raise FileNotFoundError(f"Missing source directory {target}")
        paths = sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in SOURCE_SUFFIXES)
        for file in paths:
            rel = file.relative_to(target).as_posix()
            data = file.read_bytes()
            meta_language = str(meta.get("language", "c")).lower()
            header_cpp = meta_language in {"c++", "cpp"} or meta["id"] in {"btc010", "btc013", "btc-nov08"}
            cpp = file.suffix.lower() in {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"} or (
                file.suffix.lower() in {".h", ".inc"} and header_cpp)
            classified = classify(meta, rel, data, src)
            if any(end > len(data.splitlines()) for _, end in classified["exclude_lines"]):
                raise ValueError(f"Invalid exclusion for {meta['id']}/{rel}")
            records.append({"artifact": meta["id"], "path": rel, "sha256": hashlib.sha256(data).hexdigest(),
                            "language": "cpp" if cpp else "c", **classified})
        retained = [r["path"] for r in records if r["artifact"] == meta["id"] and r["include"]]
        if not retained:
            raise ValueError(f"No eligible source files for {meta['id']}")
        for pat in meta.get("include_globs", []):
            if not any(fnmatch.fnmatchcase(p, pat) for p in retained):
                raise ValueError(f"Empty control file selector {meta['id']} {pat}")
    return {"files": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=Path(".cache/src"))
    parser.add_argument("--catalog", type=Path, action="append")
    parser.add_argument("--output", type=Path, default=Path(".cache/boundaries.json"))
    args = parser.parse_args()
    catalogs = args.catalog or [Path("evidence/targets.json"), Path("evidence/controls.json")]
    result = build([a for c in catalogs for a in read_catalog(c)], args.src)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
