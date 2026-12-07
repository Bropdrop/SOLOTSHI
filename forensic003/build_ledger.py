"""Consolidate historical findings and their exact source references without combining strength."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIRECT = ("correspondence", "knowledge", "poker", "alias", "timeline", "release")
CLASSES = {"primary evidence", "secondary reporting", "hearsay", "inference", "speculation"}


def read(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def consolidate():
    catalog = {}
    findings = []
    seen = set()
    segments = [(channel, "") for channel in DIRECT] + [("correspondence", "supplement-")]
    for channel, prefix in segments:
        sourcefile = HERE / channel / (prefix + "sources.json")
        rows = read(sourcefile)
        for source in rows:
            key = source["id"]
            if key in catalog:
                raise ValueError("duplicate source " + key)
            catalog[key] = {"channel": channel, "register": f"{channel}/{sourcefile.name}",
                            **{k:source[k] for k in ("url", "sha256", "origin", "representation", "canonical_sha256", "optional_discovery") if k in source}}
        ledger = HERE / channel / (prefix + "findings.json")
        for entry in read(ledger):
            if entry["id"] in seen or entry["class"] not in CLASSES:
                raise ValueError("invalid finding " + entry["id"])
            seen.add(entry["id"])
            if not entry["sources"] or any(s not in catalog for s in entry["sources"]):
                raise ValueError("source absent in " + entry["id"])
            if not (entry.get("alternatives") or entry.get("limitations")) or not entry.get("locator"):
                raise ValueError("missing evidence boundary " + entry["id"])
            findings.append({"channel":channel, **entry})
    linguistics = HERE / "linguistics"
    for record in read(linguistics/"sources.json"):
        key = record["id"]
        if key in catalog:
            raise ValueError("duplicate linguistic source " + key)
        catalog[key] = {"channel":"linguistics", "register":"linguistics/sources.json", "url":record["url"],
                        "sha256":record["download_sha256"], "payload_sha256":record["payload_sha256"],
                        "canonical_sha256":record["canonical_sha256"], "origin":record["list"] + " " + record["kind"]}
    files = ["PROTOCOL.md", "sources.json", "corpus.json", "validation.json", "folds.jsonl"]
    for filename in files:
        path = linguistics / filename
        catalog["language-"+filename] = {"channel":"linguistics", "file":"linguistics/"+filename,
            "sha256":sha(path),"origin":"Preregistered control experiment; see pinned downloaded, decompressed and canonical digests in linguistics/sources.json."}
    for entry in read(linguistics/"findings.json"):
        if (entry["id"] in seen or entry["class"] not in CLASSES or not entry["sources"]
                or any(s not in catalog for s in entry["sources"])):
            raise ValueError("invalid linguistic finding " + entry["id"])
        seen.add(entry["id"])
        findings.append({"channel":"linguistics",**entry,
                         "control_artifacts":["language-"+f for f in files]})
    by_hash = {}
    for k,r in catalog.items():
        by_hash.setdefault(r["sha256"],[]).append(k)
    return {"study":"FORENSIC-003","determination":"Evidence is insufficient to distinguish the hypotheses.",
            "target_style_scored": False, "baseline":"6d1eb23d51464aac45384c3fdcdf9ce5539753ac",
            "source_index":catalog, "identical_input_bytes":[ids for ids in by_hash.values() if len(ids)>1],
            "shared_origins_and_dependencies":read(HERE/"dependencies.json"), "findings":findings}


def main():
    result=consolidate()
    (HERE/"ledger.json").write_text(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+"\n")
    print(f"Consolidated {len(result['findings'])} classified findings across five evidence channels and release custody.")


if __name__=="__main__":
    main()
