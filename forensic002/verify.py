"""Verify published FORENSIC-002 custody, folds, reported results and the original baseline."""
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from forensic002.study import load_registry
from forensic002.validate import opaque

BASE = "bb444761fcd8fea0410730a5f6db153d1ce13ddc"
STUDY = ROOT / "forensic002"


def read(path):
    return json.loads((STUDY / path).read_text())


def require(value, message):
    if not value:
        raise ValueError(message)


def main():
    for artifact, expected in read("checksums.json").items():
        require(hashlib.sha256((ROOT / artifact).read_bytes()).hexdigest() == expected, artifact)
    original_paths = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", BASE], cwd=ROOT).decode().splitlines()
    differences = subprocess.check_output(["git", "diff", "--name-only", BASE, "--",
                                          *[p for p in original_paths if p != "README.md"]], cwd=ROOT)
    require(not differences, "FORENSIC-001 baseline changed: " + differences.decode())
    original_readme = subprocess.check_output(["git", "show", BASE + ":README.md"], cwd=ROOT)
    require((ROOT / "README.md").read_bytes().startswith(original_readme), "FORENSIC-001 readme section changed")
    dataset = {r["id"]: r for r in load_registry()}
    panel = read("results/panel.json")
    packed = gzip.decompress((STUDY / "results/control-fingerprints.json.gz").read_bytes())
    require(hashlib.sha256(packed).hexdigest() == panel["control_signature_sha256"], "event custody")
    require(set(json.loads(packed)["projects"]) == set(panel["selected"]), "cohort mismatch")
    v = read("results/validation.json")
    require(v["draws"] == 1999 and v["gate"]["passes"] == all(v["gate"]["criteria"].values()), "gate definition")
    require(set(v["control_key"].values()) == set(panel["selected"]), "unreported unused control")
    for row in v["rows"]:
        authors = {opaque("author", dataset[v["control_key"][p]]["author"]) for p in row["ids"]}
        train_authors = {opaque("author", dataset[v["control_key"][p]]["author"]) for p in row["train_ids"]}
        require(authors.isdisjoint(train_authors) and authors == set(row["authors"]), "author leakage")
        require(row["same"] == (len(authors) == 1), "incorrect reference label")
    for key, same in (("sensitivity", True), ("fpr", False)):
        outcomes = [r["predict"]["primary"] for r in v["rows"] if r["same"] == same and r["predict"]["primary"] is not None]
        rate = v["rates"]["primary"][key]
        require((sum(outcomes), len(outcomes)) == (rate["numerator"], rate["denominator"]), "count mismatch")
    ledger = read("results/findings.json")
    require(len({r["id"] for r in ledger}) == len(ledger) and all(r["sources"] and r["reproduce"] for r in ledger), "ledger")
    for row in ledger:
        for source in row["sources"]:
            require((ROOT / source["file"]).is_file(), source["file"])
            require(hashlib.sha256((ROOT / source["file"]).read_bytes()).hexdigest() == source["sha256"], source["file"])
    require(v["gate"]["passes"] or not (STUDY / "results/target.json").exists(), "failed gate with target measurement")
    print(f"Verified cohort custody, {len(v['rows'])} held-out folds, {len(ledger)} findings and the FORENSIC-001 baseline.")


if __name__ == "__main__":
    main()
