"""Verify and materialize only the reviewed control members, then prepare the blinded panel."""
import argparse
from collections import defaultdict
import gzip
import hashlib
from itertools import product
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.acquire_sources import acquire, digest, logical_name, read_limited
from forensic002.features import project_features
from forensic002.validate import verify_control_registry

STUDY = ROOT / "forensic002"
CACHE = ROOT / ".cache/forensic002"


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n")


def load_registry():
    rows = []
    for path in sorted((STUDY / "corpus").glob("*.json")):
        rows.extend(json.loads(path.read_text()))
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("duplicate endpoint ID")
    verify_control_registry(rows)
    for r in rows:
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", r["id"]):
            raise ValueError("invalid endpoint ID")
        for key in ("author", "project", "lineage", "date_evidence", "attribution_evidence", "domain",
                    "environment_evidence", "os", "compiler", "references", "files", "license"):
            if not r.get(key):
                raise ValueError(f"{r['id']} missing {key}")
        if "libraries" not in r or not re.fullmatch("[0-9a-f]{64}", r["sha256"]):
            raise ValueError(f"invalid registration {r['id']}")
    groups = json.loads((STUDY / "domains.json").read_text())
    labels = {label: group for group, names in groups.items() for label in names}
    if len(labels) != sum(map(len, groups.values())):
        raise ValueError("ambiguous domain coding")
    for row in rows:
        row["source_domain"] = row["domain"]
        row["domain"] = labels[row["source_domain"]]
    return sorted(rows, key=lambda r: r["id"])


def selected_members(path, row):
    expected = {logical_name(f["path"]): f for f in row["files"]}
    if len(expected) != len(row["files"]):
        raise ValueError("duplicate registered source path")
    out = {}
    fmt = row["format"]
    if fmt == "plain":
        if len(expected) != 1:
            raise ValueError("plain artifact must have one member")
        out[next(iter(expected))] = path.read_bytes()
    elif fmt == "zip":
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                name = entry.filename
                if name in expected and not entry.is_dir():
                    if name in out or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                        raise ValueError(f"duplicate or linked member {name}")
                    with archive.open(entry) as stream:
                        out[name] = read_limited(stream, entry.file_size)
    elif fmt in {"tar", "tar.gz", "tgz", "tar.xz", "tar.bz2"}:
        with tarfile.open(path, "r|*") as archive:
            for entry in archive:
                if not entry.isfile():
                    continue
                name = logical_name(entry.name)
                if name in expected:
                    if name in out:
                        raise ValueError(f"duplicate member {name}")
                    with archive.extractfile(entry) as stream:
                        out[name] = read_limited(stream, entry.size)
    else:
        raise ValueError("unsupported format " + fmt)
    if set(out) != set(expected):
        raise ValueError(f"missing members in {row['id']}: {set(expected)-set(out)}")
    for name, data in out.items():
        if hashlib.sha256(data).hexdigest() != expected[name]["sha256"]:
            raise ValueError(f"member digest mismatch {row['id']}/{name}")
    return out


def prepare_sources(rows, cache, offline):
    for row in rows:
        blob = acquire(row, cache, offline)
        for name, body in selected_members(blob, row).items():
            destination = cache / "src" / row["id"] / logical_name(name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(body)
        print(f"Verified {row['id']} ({len(row['files'])} members)", flush=True)


def nominations(rows, signatures):
    by_author = defaultdict(list)
    available = []
    omissions = []
    for row in rows:
        if not signatures[row["id"]]["coverage"].get("functions"):
            omissions.append({"id": row["id"], "reason": "zero wholly attributable parsed functions"})
            continue
        by_author[row["author"]].append(row)
    for author, choices in sorted(by_author.items()):
        early = [r for r in choices if r["language"] == "c" and 1995 <= r["year"] <= 2000]
        late = [r for r in choices if r["language"] == "cpp" and 2005 <= r["year"] <= 2010]
        valid = []
        for a, b in product(early, late):
            gap = b["year"] - a["year"]
            if not (7 <= gap <= 13 and a["domain"] != b["domain"] and a["lineage"] != b["lineage"] and a["project"] != b["project"]):
                continue
            if not set(a["os"]) & set(b["os"]) or not set(a["compiler"]) & set(b["compiler"]):
                continue
            valid.append((abs(gap - 10), a["id"], b["id"]))
        winners = set(min(valid)[1:]) if valid else set()
        for r in choices:
            if r["id"] in winners:
                available.append(r)
            else:
                omissions.append({"id": r["id"], "reason": "alternate nomination" if valid else "no eligible opposite endpoint"})
    owners = defaultdict(set)
    for r in available:
        for k in ("project", "lineage"):
            owners[(k, r[k].strip().casefold())].add(r["author"])
    quarantine = {a for people in owners.values() if len(people) > 1 for a in people}
    selected = []
    for r in available:
        if r["author"] in quarantine:
            omissions.append({"id": r["id"], "reason": "positive pairing includes project/lineage shared by different authors"})
        else:
            selected.append(r)
    return sorted(selected, key=lambda r: r["id"]), sorted(omissions, key=lambda r: r["id"])


def run(cache, offline):
    rows = load_registry()
    prepare_sources(rows, cache, offline)
    signatures = {r["id"]: project_features(r, cache / "src") for r in rows}
    panel, omissions = nominations(rows, signatures)
    save(cache / "panel.json", panel)
    save(cache / "fingerprints.json", {"projects": {r["id"]: signatures[r["id"]] for r in panel}})
    # Portable neutral event counts, opportunity totals and source-coordinate witnesses.
    # Explicit GzipFile options avoid insertion of a file name, wall time or platform byte.
    dossier = STUDY / "results/control-fingerprints.json.gz"
    dossier.parent.mkdir(parents=True, exist_ok=True)
    with dossier.open("wb") as out, gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as stream:
        stream.write((cache / "fingerprints.json").read_bytes())
    inventory = {r["id"]: {"author": r["author"], "domain": r["domain"], "year": r["year"], "language": r["language"],
                         "artifact_sha256": r["sha256"], "coverage": signatures[r["id"]]["coverage"],
                         "opportunities": signatures[r["id"]]["opportunities"],
                         "files": [{k: v for k, v in f.items() if k != "examples"} for f in signatures[r["id"]]["files"]]}
                 for r in rows}
    save(STUDY / "results/panel.json", {"acquisition_utc_date": "2026-12-07", "selected": [r["id"] for r in panel], "omissions": omissions,
                                         "inventory": inventory, "control_signature_sha256": digest(cache / "fingerprints.json")})
    print(f"Selected {len(panel)} of {len(rows)} control endpoints")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=CACHE)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    run(args.cache, args.offline)
