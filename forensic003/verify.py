"""Check the study ledger, control stopping rule, historical baseline and published file digests."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0,str(ROOT))
from forensic003.build_ledger import consolidate, read

BASE = "6d1eb23d51464aac45384c3fdcdf9ce5539753ac"


def require(value,message):
    if not value:
        raise ValueError(message)


def verify_baseline():
    files = subprocess.check_output(["git","ls-tree","-r","--name-only",BASE],cwd=ROOT).decode().splitlines()
    paths = [p for p in files if p!="README.md"]
    diff = subprocess.check_output(["git","diff","--name-only",BASE,"--",*paths],cwd=ROOT)
    require(not diff, "FORENSIC-001/002 changed: "+diff.decode())
    original = subprocess.check_output(["git","show",BASE+":README.md"],cwd=ROOT)
    require((ROOT/"README.md").read_bytes().startswith(original),"prior README changed")


def verify():
    require(read(HERE/"ledger.json")==consolidate(),"combined ledger disagrees with sources or channel findings")
    for name, expected in read(HERE/"checksums.json").items():
        p=ROOT/name
        require(re.fullmatch(r"[0-9a-f]{64}",expected) and p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==expected,name)
    for entry in consolidate()["source_index"].values():
        require(bool(re.fullmatch('[0-9a-f]{64}',entry["sha256"])),"bad historical digest")
    v = read(HERE/"linguistics/validation.json")
    require(v["gate_passed"] == all(v["checks"].values()),"inconsistent language gate")
    require(not (HERE/"linguistics/target_scores.json").exists(), "unexpected target style scoring")
    verify_baseline()
    print("Verified the consolidated evidence ledger, control gate, study checksums and both historical baselines.")


if __name__ == "__main__":
    verify()
