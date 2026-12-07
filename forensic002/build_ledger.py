"""Render the longitudinal evidence ledger from published control and custody measurements."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "forensic002"


def read(path):
    return json.loads((BASE / path).read_text())


def main():
    rows = []
    v = read("results/validation.json")
    p = read("results/panel.json")
    audit = read("results/source_audit.json")
    custody = read("corroboration/results.json")
    records = read("corroboration/manifest.json")
    summary = read("results/confounds.json")["matched_summary"]
    def add(kind, finding, refs, command, strength, alternative, measurements):
        sources = []
        for name, location in refs:
            data = (BASE / name).read_bytes()
            sources.append({"file": "forensic002/" + name, "sha256": hashlib.sha256(data).hexdigest(), "location": location})
        rows.append({"id": f"F002-{len(rows)+1:03d}", "classification": kind, "observation": finding,
                     "measurements": measurements, "sources": sources, "reproduce": command,
                     "strength": strength, "alternative_or_limit": alternative})
    primary = v["rates"]["primary"]
    add("validation", "Held-out error rates determine whether the instrument may be applied to historical targets.",
        [("results/validation.json", "rates.primary, estimates.operating/primary/*, gate")],
        "python forensic002/validate.py --replay-recorded", "direct validation on the admitted cohort",
        "Conditional error rates concern this purposive panel and these already fitted folds.", {"rates":primary, "gate":v["gate"],
        "intervals": {k:v["estimates"]["operating/primary/"+k] for k in ("sensitivity","fpr")}})
    add("coverage", "The archived cohort supports independent positive cases across languages, periods and domains.",
        [("results/panel.json", "inventory, selected, omissions"), ("results/confounds.json", "selected_endpoint_size, matched_summary")],
        "python forensic002/study.py && python forensic002/confounds.py", "source and custody records",
        "Registered authors and single-file credits can be much easier to establish in some projects than in others.",
        {"nominated_programs":len(p["inventory"]), "selected_programs":len(p["selected"]), "matched": summary})
    add("persistence", "Drift in each normalized behavioral family was measured against unrelated programmers.",
        [("results/validation.json", "estimates.drift/*")], "python forensic002/validate.py --replay-recorded",
        "descriptive author-cluster estimates", "Domain, toolchain and exposure change together with language and time.",
        {k:x for k,x in v["estimates"].items() if k.startswith("drift/") and k.endswith("/negative_minus_positive")})
    add("ablation", "Matched component and conjunction models were evaluated on the same outer comparisons.",
        [("results/validation.json", "rates.primary, rates.isolated, estimates.paired/*")],
        "python forensic002/validate.py --replay-recorded", "paired held-out comparison",
        "Rare syntax can reflect a small project sample or a common library.", {k:x for k,x in v["estimates"].items() if k.startswith("paired/")})
    rare = read("results/rare_witnesses.json")
    add("rare structural witnesses", "Each of the four same-author pairs with a shared eligible conjunction had exactly one such conjunction.",
        [("results/rare_witnesses.json","positive_matches[*].matches[*].sources, training author counts and unrelated_pair_support_by_event")],
        "python forensic002/rare_witnesses.py", "localized observations with external control frequencies",
        "Two observations may derive from the same statement. Small archives and training frequencies influence apparent rarity.",
        {"positive_matches":rare["positive_matches"], "unrelated_pair_support_by_event":rare["unrelated_pair_support_by_event"]})
    add("contamination check", "Exact member and body matches were counted across registered endpoints before scoring.",
        [("results/source_audit.json","counts, coverage, identical_raw_members, exact_nontrivial_bodies, exact_short_bodies")],
        "python forensic002/audit.py", "exact equality under declared tokenization", "Renamed, edited, partial or externally inherited material can escape this screen.",
        {"counts":audit["counts"],"coverage":audit["coverage"]})
    add("descriptive style", "Surface-style changes were measured on the same bodies as the normalized model.",
        [("results/raw_style.json","definitions, drift")], "python forensic002/style.py", "exploratory medians",
        "Indentation, names and comments reflect project guidelines and sample length.", read("results/raw_style.json")["drift"])
    add("documented implementation decisions", "One developer recorded a change to comply with project style; his early image-row and later paused-input corrections concern different behaviors.",
        [("docs/multimedia.md","Direct evidence of changed conventions and implementation corrections"),
         ("corpus/multimedia.json","sharpen1999, source member sharpen.c lines 64–66 and 92–95; blocks2008")],
        "python forensic002/study.py --offline; git show 8bec5ff1e087a869812fd20aba205ba1835ec5a1 --stat (in upstream FLTK checkout)",
        "dated examples, no validated recurring defect", "The identity of a person fixing an issue may differ from its originator.",
        {"control_frequency":"one specifically documented dyad; prevalence and comparable errata coverage across all authors unestimated"})
    def historical(ids):
        return {r["id"]:r["sha256"] for r in records if r["id"] in ids}
    add("corroboration", "The public search located no individually authenticated new Le Roux source in 2003–09.",
        [("corroboration/REPORT.md","Le Roux and possible later code"), ("corroboration/results.json","signed_e4m_utc, drive40_zip_members, byte_identical_tc_to_e4m202"),
         ("corroboration/searches.json","bounded public queries and outcomes")], "python forensic002/corroboration/verify.py",
        "strong custody of located bytes; a bounded negative search", "Unpublished, inaccessible or pseudonymous software could escape discovery.",
        {"new_individual_files":custody["le_roux_2003_2009_verified_new_individual_source_files"], "e4m_signatures":custody["signed_e4m_utc"],
         "identical_truecrypt_members":len(custody["byte_identical_tc_to_e4m202"]),"control_frequency":"not applicable",
         "artifact_sha256":historical(["e4m202","e4m202a","drive40","tc100"])})
    add("disputed artifact", "The COFF timestamp in the nominal 0.1.0 build is later than the public release announcement.",
        [("corroboration/results.json","pe.btc010-rar, coff_seconds_after_announcement, reported_011_rar_bytes"),
         ("corroboration/REPORT.md","Recovered Bitcoin versions; COFF offset 136, Finney correspondence pp. 3–4")],
        "python forensic002/corroboration/verify.py", "direct byte observation; patch identity unresolved",
        "A wrong clock, rewritten metadata or later repackaging can explain the discrepancy.",
        {"pe":custody["pe"]["btc010-rar"],"seconds_after":custody["coff_seconds_after_announcement"],
         "artifact_sha256":historical(["btc010-rar","finney-correspondence","btc-release-email"]), "control_frequency":"not applicable"})
    if not v["gate"]["passes"]:
        add("inconclusive", "The stopping rule bars a new E4M–Bitcoin comparison. Target-relative ranks, intervals, rare fingerprints and contradictions remain unestimated.",
            [("METHODOLOGY.md","Measurement and stopping rule"),("results/validation.json","gate, target_evaluated")],
            "python forensic002/verify.py", "binding outcome of preregistered decision rule",
            "Failure on known authors neither supports nor refutes common authorship for the target.",
            {"target_evaluated":False,"failed_criteria":[k for k,passed in v["gate"]["criteria"].items() if not passed]})
    (BASE / "results/findings.json").write_text(json.dumps(rows, sort_keys=True, ensure_ascii=False, indent=2)+"\n")


if __name__ == "__main__":
    main()
