from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import compare_authors as comp
import stats_common as core
import validate_controls as vc


def row(ident, who, year):
    return {"id": ident, "author": who, "project": ident, "year": year, "attribution_level": "confirmed",
            "domain": "utilities", "os": ["windows"], "compiler": ["gcc"], "corpus": True}


def file(ident, who, which):
    return {"artifact": ident, "path": f"{which}.c", "sha256": str(which), "language": "c",
            "features": {f: {"common": 1, "sig" + who: 6} for f in core.FAMILIES},
            "coverage": {"bytes": 40, "eligible_bytes": 30, "lines": 4, "functions": 1},
            "examples": {f: {"sig" + who: [1, 3], "common": [2, 3]} for f in core.FAMILIES}}


def toy():
    descriptors = [row(who + str(n), who, 1998 + n) for who in "abcd" for n in range(2)]
    files = [file(d["id"], d["author"], i) for d in descriptors for i in range(2)]
    return descriptors, files


class StatisticsTests(unittest.TestCase):
    def test_ties_auc_and_training_threshold(self):
        pairs = [{"positive": b, "score": s, "authors": ("a",)} for b, s in
                 [(True, .5), (False, .5), (True, 1.), (False, 0.)]]
        self.assertAlmostEqual(vc.area(pairs), .875)
        self.assertEqual(vc.choose_threshold(pairs), 1.)
        self.assertIsNone(vc.choose_threshold([]))

    def test_holdout_excludes_entire_authors(self):
        meta, files = toy()
        with patch.object(vc, "DRAWS", 29):
            val = vc.validate(files, meta)
        primary = val["scores"]["primary"]
        self.assertEqual(primary["auc"], 1.)
        err = primary["errors"]
        self.assertEqual((err["positive_denominator"], err["negative_denominator"]), (4, 24))
        self.assertEqual((err["fp"], err["fn"]), (0, 0))
        for pair in primary["held_out"]:
            self.assertTrue(set(pair["authors"]).isdisjoint(i[0] for i in pair["training_ids"]))
        self.assertFalse(val["gate"]["passes"])
        self.assertEqual(val["projects"]["a0"]["bytes"], 60)
        self.assertEqual(val["projects"]["a0"]["original_bytes"], 80)

    def test_no_pseudoreplication(self):
        meta = [row("a1", "a", 2000), {**row("a2", "a", 2002), "project": "a1"},
                row("a3", "a", 2000), {**row("bad", "b", 2005), "attribution_level": "probable"}]
        selected, dropped = core.select_controls(meta)
        self.assertEqual(set(selected), {"a1", "a3"})
        self.assertEqual(set(dropped), {"a2", "bad"})
        with patch.object(vc, "DRAWS", 9):
            val = vc.validate([file(p, "a", 0) for p in selected], meta)
        self.assertIsNone(val["scores"]["primary"]["auc"])
        self.assertEqual(val["scores"]["primary"]["held_out"], [])
        self.assertFalse(val["gate"]["passes"])

    def test_holm_clustering_and_tied_ranks(self):
        self.assertEqual(vc.holm({"a": .01, "b": .02, "c": .2}), {"a": .03, "b": .04, "c": .2})
        self.assertEqual(vc.weight({"authors": ("a", "b")}, {"a": 3, "b": 2}), 6)
        self.assertEqual(vc.weight({"authors": ("a",)}, {"a": 3}), 3)
        self.assertEqual(comp.empirical_rank(.6, [.6, .7, .51])["rank_descending"], 3)
        self.assertIsNone(comp.empirical_rank(.6, [])["rank_descending"])

    def test_supplementary_scores_skip_exposures_and_empty_families(self):
        meta, files = toy()
        targets = [row(ident, "x", 1999 + n) for n, ident in enumerate(comp.PRIMARY)]
        all_files = files + [file(m["id"], "x", 1) for m in targets]
        for f in all_files:
            f["features"]["raw"] = {"name.occurrence": 100, "comment.period_end": 1}
        result = comp.exploratory_scores(all_files, {r["id"] for r in meta + targets}, meta)
        self.assertEqual(result["comparison"]["raw"]["target_pairs"][0]["cosine"], 1.)
        self.assertEqual(result["comparison"]["behavior"]["target_pairs"], [])

    def test_permutation_seed_and_label_multiplicities(self):
        meta, files = toy()
        with patch.object(vc, "DRAWS", 15):
            first = vc.validate(files, meta)
            second = vc.validate(files[::-1], meta[::-1])
        self.assertEqual(first, second)
        self.assertEqual(first["scores"]["primary"]["permutation"]["valid_draws"], 15)
        draws = first["scores"]["primary"]["bootstrap"]["auc"]
        self.assertEqual(draws["valid_draws"] + draws["undefined_draws"], 15)

    def test_compare_guard_and_rare_feature_unit(self):
        meta, files = toy()
        with patch.object(vc, "DRAWS", 11):
            val = vc.validate(files, meta)
        targets = [row(ident, "x", 1999 + n) for n, ident in enumerate(comp.PRIMARY)]
        target_files = [file(m["id"], "x", i) for m in targets for i in range(2)]
        result = comp.compare(files + target_files, meta, targets, val)
        self.assertEqual(len(result["target_pairs"]), 1)
        comparison = result["target_pairs"][0]
        self.assertEqual(len(comparison["strict_pairs"]), 24)
        self.assertEqual(len(comparison["nearest_five"]), 5)
        screen = result["primary_pattern_screen"]
        self.assertEqual(screen["control_authors"], 4)
        self.assertEqual(screen["counts"]["two_files_and_unseen"], 4)
        for r in screen["two_file_unseen_candidates"]:
            self.assertEqual(r["target_file_counts"], [2, 2])
            self.assertEqual(r["control_authors_present"], 0)
        with self.assertRaises(ValueError):
            comp.compare(files[1:] + target_files, meta, targets, val)
        for target in targets:
            target["compiler"] = []
        result = comp.compare(files + target_files, meta, targets, val)
        self.assertEqual(result["target_pairs"][0]["strict_pairs"], [])


if __name__ == "__main__":
    unittest.main()
