#!/usr/bin/env python3
"""Assemble ranked documentary observations and reproducible aggregate findings."""
from collections import Counter
from pathlib import Path
from stats_common import read_json, write_json


def main():
    registrations = {a["id"]: a for a in read_json("evidence/manifest.json")["artifacts"]}
    valid = read_json("reports/control_validation.json")
    comps = read_json("reports/comparisons.json")
    desc = read_json("reports/descriptive.json")
    cov = read_json("reports/confounding.json")["results"]
    screen = comps["primary_pattern_screen"]
    prim = next(p for p in comps["target_pairs"] if p["artifacts"] == comps["primary_artifacts"])
    r = prim["comparisons"]["primary_score"]
    e = valid["scores"]["primary"]["errors"]
    p = valid["scores"]["primary"]
    archive_refs = []
    style = desc["primary"]
    for x in style["behavior"]["guard.return_statement"]["examples"]:
        archive_refs.append(dict(x, artifact_sha256=registrations[x["artifact"]]["sha256"]))
    rows = []

    def finding(ident, cls, strength, observation, frequency, alternatives, reports, command, sources=None):
        rows.append({"id": ident, "classification": cls, "strength": strength,
                     "observation": observation, "control_frequency": frequency,
                     "alternative_explanations": alternatives, "reproduce": command,
                     "sources": archive_refs if sources is None else sources, "derived_inputs": reports,
                     "source_scope": "For aggregate results the listed source lines are examples. All admitted source files, original hashes, masks and lines are covered by evidence/source-inventory.json and the cited measured reports."})

    a = valid["author_count"]
    control_examples = []
    inventory = read_json("evidence/source-inventory.json")["files"]
    for art in ("bsdiff", "scrypt", "qmail", "djbdns"):
        rec = next(f for f in inventory if f["artifact"] == art and f["include"])
        control_examples.append({"artifact": art, "artifact_sha256": registrations[art]["sha256"],
                                 "path": rec["path"], "file_sha256": rec["sha256"],
                                 "lines": [1, rec["coverage"]["lines"]]})
    finding("VAL-001", "inconclusive", "decisive limit on identity inference",
            f"The frozen control gate returned {valid['gate']['passes']}. AUC {p['auc']:.6f}; Holm-adjusted p {p['permutation']['holm_p']:.3f}.",
            f"{e['fp']}/{e['negative_denominator']} different-author pairs classified same; {e['fn']}/{e['positive_denominator']} same-author pairs classified different. {a} control authors.",
            ["Project purpose, file selection and language covary with author; five positive pairs provide limited precision."],
            ["reports/control_validation.json"], "python scripts/validate_controls.py", control_examples)
    finding("SIM-001", "inconclusive", "descriptive normalized comparison",
            f"Mean of four cosine similarities {prim['score']:.9f}. Rank {r['all_negative']['rank_descending']}/{r['all_negative']['rank_denominator']} pooled, {r['nearest_five']['rank_descending']}/{r['nearest_five']['rank_denominator']} against nearest controls. {len(prim['strict_pairs'])} strict matches.",
            f"Median of {r['all_negative']['negative_pairs']} different-author pairs {r['all_negative']['median']:.6f}.",
            ["Language, compiler, domain and module mix can produce these distributions.", "The control classifier did not meet its operating requirements."],
            ["reports/comparisons.json"], "python scripts/compare_authors.py")
    c = cov["all"]["negative_strata"]["C/C++"]
    finding("SIM-002", "inconclusive", "weak directional observation; exploratory stratum",
            f"Target ranks {c['rank_including_target']}/{c['n']+1} among language-matched C/C++ comparisons. Restricting both sides to implementation files yields primary score {cov['implementation_files_only']['target_score']:.6f}.",
            f"{c['n']} cross-language negative pairs; all five cross-project positive pairs are C/C.",
            ["Scope changes control rank. The cross-language positive distribution is unknown."],
            ["reports/confounding.json", "reports/comparisons.json"], "python scripts/confounding.py")
    finding("STR-001", "inconclusive", "shared local structures with individually reviewed candidates",
            f"{screen['counts']['distinct_shared']} distinct normalized features shared. {screen['counts']['two_files_and_unseen']} meet the two-file and unseen-in-controls screen.",
            f"Candidate filter requires 0/{a} control authors. Overlapping token windows, expressions and subtrees are dependent.",
            ["Repeated templates, platform idioms and ordinary expression fragments can be absent from a small panel."],
            ["reports/comparisons.json", "docs/rare-review.md"], "python scripts/compare_authors.py")
    dep = next(iter(style["dependence"].values()))
    finding("STR-002", "shared historical programming convention", "weak local dependence agreement",
            f"Shared straight-line expression-statement to expression-statement def-use motif occurs {dep['counts']['e4m201']} and {dep['counts']['btc010']} times. {len(style['clone'])} exact normalized whole-body shape digests in common.",
            f"Motif in {len(dep['control_authors_with_feature'])}/{a} control authors.", ["Coarse statement labels omit identifiers and data types; equivalent behavior may have different source trees."],
            ["reports/descriptive.json"], "python scripts/describe_corpus.py",
            [dict(x, artifact_sha256=registrations[x["artifact"]]["sha256"]) for x in dep["examples"]])
    goto = style["behavior"]["syntax.goto_statement"]
    catch = style["behavior"]["syntax.catch_clause"]
    finding("DIF-001", "contradicting common authorship", "weak and conditional on stable preferences across languages",
            f"Eligible E4M bodies contain {goto['counts']['e4m201']} goto statements, Bitcoin {goto['counts']['btc010']}; catch clauses run {catch['counts']['e4m201']} versus {catch['counts']['btc010']}.",
            f"{len(goto['control_authors_with_feature'])}/{a} with parsed gotos, {len(catch['control_authors_with_feature'])}/{a} with parsed catches.",
            ["C lacks C++ exceptions. E4M and Bitcoin allocate resources and handle errors under different APIs; individual stability was not established."],
            ["reports/descriptive.json"], "python scripts/describe_corpus.py",
            [dict(x, artifact_sha256=registrations[x["artifact"]]["sha256"]) for x in goto["examples"]+catch["examples"]])
    idioms = read_json("reports/idioms.json")
    finding("NEG-001", "inconclusive", "bounded negative result",
            f"{len(idioms['review_candidates'])} shared review leads from recurring five-word comment windows, duplicate function words or binary tests with identical bare operands. The published text supports no confirmed repeated shared mistake in this screen.",
            f"The primary targets have no shared candidate to test against the {a} control authors; per-project event counts are preserved.",
            ["Short comments, masked material, lexical variants and other kinds of implementation mistakes escape these screens."],
            ["reports/idioms.json"], "python scripts/check_idioms.py")
    sem = read_json("reports/semantic.json")
    finding("SEM-001", "inconclusive", "no coverage for the exact whole-function predicate test",
            f"Across all release snapshots and controls, {sum(x['eligible_functions'] for x in sem['projects'].values())} of {sum(x['candidate_functions'] for x in sem['projects'].values())} candidate definitions met the pure-predicate eligibility conditions.",
            "No eligible primary-target pair; absence of semantic clones is untested outside the supported domain.",
            ["Expression, parameter, control-flow and type restrictions remove real functions."],
            ["reports/semantic.json"], "python scripts/semantic_clones.py")

    fragments = read_json("reports/semantic_fragments.json")
    witnesses = []
    for sig in fragments["shared_signatures"]["e4m201/btc010"]:
        for art in ("e4m201", "btc010"):
            src = fragments["witnesses_by_signature_and_project"][sig][art][0]
            witnesses.append({"artifact": art, "artifact_sha256": registrations[art]["sha256"],
                              "file_sha256": src["sha256"], "path": src["path"], "lines": src["lines"]})
    finding("SEM-002", "shared historical programming convention", "exact conditional agreement on a narrow supported domain",
            "After the zero-coverage whole-function test, seven candidate functions per target supplied eligible fragments. Two shared predicate truth tables test zero and nonzero. One Bitcoin constant leaf has no target counterpart.",
            f"Zero-test signature in {len(fragments['control_authors_with_signature']['guard:1:10'])}/{a} control authors; nonzero test in {len(fragments['control_authors_with_signature']['guard:1:01'])}/{a}.",
            ["The associated actions and meanings of the parameters differ; zero checks are routine control flow."],
            ["reports/semantic_fragments.json"], "python scripts/semantic_fragments.py", witnesses)

    groups = {k: read_json("evidence/" + k + ".json")["findings"]
              for k in ("provenance-findings", "poker", "replication-findings", "rare-findings")}
    # Rank by reliability and bearing on the determination, never by an identity likelihood.
    ranked = [rows[0], *groups["provenance-findings"], *groups["poker"], *rows[1:4],
              *groups["replication-findings"], *rows[4:], *groups["rare-findings"]]
    for rank, item in enumerate(ranked, 1):
        item["rank"] = rank
    write_json("evidence/findings.json", {
        "ordering": "Validation limit, authenticated corpus and exclusions, primary and matched comparisons, published replications, structural observations and individually reviewed exploratory leads. Rank expresses audit priority and interpretive weight, not statistical independence.",
        "classification_counts": Counter(x["classification"] for x in ranked), "findings": ranked})


if __name__ == "__main__":
    main()
