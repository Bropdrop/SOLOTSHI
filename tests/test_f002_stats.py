import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensic002 import validate as v
from forensic002.audit_statistics import audit


def panel(n):
    registry = []
    fps = {}
    for idx in range(n):
        for step in (0, 1):
            ident = f"e{idx}-{step}"
            registry.append({"id": ident, "project": ident, "lineage": ident, "author": f"a{idx}",
                             "language": ("c", "cpp")[step], "year": (1998, 2008)[step],
                             "os": ["unix"], "compiler": ["gcc"], "domain": ("net", "storage")[step]})
            features = {f: {str(idx): 3} for f in v.FAMILIES}
            features["component"] = {str(idx): 5}
            features["conjunction"] = {str(idx): 6}
            fps[ident] = {"features": features}
    return registry, fps


class Forensic002Statistics(unittest.TestCase):
    def test_jaccard_and_zero_exposure(self):
        self.assertEqual(v.jaccard({"a": 3}, {"a": 9}), 1)
        self.assertAlmostEqual(v.jaccard({"a": 2, "b": 2}, {"a": 2, "c": 2}), 1/3)
        self.assertEqual(v.jaccard({"a": 3}, {}), 0)
        self.assertEqual(v.jaccard({"a": 3}, {"a": 9}, set()), 0)

    def test_threshold_controls_fpr_and_ties(self):
        self.assertIsNone(v.threshold([(False,.3)] * 50))
        self.assertIsNone(v.threshold([(False,.3)] * 19 + [(True,.7)]))
        self.assertEqual(v.threshold([(False,.3)]*19 + [(False,.7), (True,.7), (True,.8)]), .7)
        self.assertEqual(v.threshold([(False,.7)]*2 + [(False,.3)]*18 + [(True,.7)]), 2.)
        self.assertEqual(v.threshold([(False,.3)]*20 + [(True,.9)]), .9)

    def test_sparse_panel_describes_without_fitting(self):
        reg, fps = panel(2)
        result = v.evaluate(reg, fps, draws=19)
        self.assertFalse(result["gate"]["passes"])
        self.assertEqual(result["pair_counts"]["positive"], 2)
        self.assertEqual(result["pair_counts"]["negative"], 2)
        self.assertEqual(result["pair_counts"]["positive_author_project_lineage_disjoint"], 2)
        self.assertEqual(result["rates"]["primary"]["sensitivity"]["denominator"], 0)
        self.assertIsNone(result["rates"]["primary"]["sensitivity"]["rate"])
        self.assertEqual(result["estimates"]["drift/guard/positive"]["value"], 0)
        self.assertEqual(result["estimates"]["drift/guard/negative"]["value"], 1)
        self.assertEqual(result["estimates"]["drift/guard/negative_minus_positive"]["value"], 1)

    def test_no_target_or_unregistered_fingerprints(self):
        reg, fps = panel(1)
        reg[0]["author"] = "Satoshi Nakamoto"
        with self.assertRaises(ValueError):
            v.evaluate(reg, fps, draws=1)
        reg, fps = panel(1)
        fps["extraneous"] = {}
        with self.assertRaises(ValueError):
            v.evaluate(reg, fps, draws=1)

    def test_eligibility_and_duplicate_lineage(self):
        reg, fps = panel(3)
        reg[1]["year"] = 2011
        reg[2]["lineage"] = reg[4]["lineage"]
        reg[5]["os"] = []
        result = v.evaluate(reg, fps, draws=9)
        self.assertEqual(len(result["exclusions"]), 3)
        self.assertEqual(result["pair_counts"]["positive"], 0)
        self.assertEqual(result["pair_counts"]["negative"], 1)
        self.assertEqual(result["estimates"]["drift/guard/positive"]["valid_draws"], 0)

    def test_outer_authors_quarantined_and_unique_count_gate(self):
        reg, fps = panel(8)
        result = v.evaluate(reg, fps, draws=11)
        key = result["control_key"]
        auth = {m["id"]:m["author"] for m in reg}
        for row in result["rows"]:
            held = {auth[key[i]] for i in row["ids"]}
            self.assertTrue(held.isdisjoint(auth[key[i]] for i in row["train_ids"]))
            self.assertIsNotNone(row["predict"]["primary"])
            self.assertEqual(row["vocabulary_sizes"]["conjunction"], 0)
        self.assertEqual(result["rates"]["primary"]["sensitivity"]["rate"], 1)
        self.assertEqual(result["rates"]["primary"]["fpr"]["rate"], 0)
        self.assertFalse(result["gate"]["criteria"]["twenty_positive_authors"])
        self.assertFalse(result["gate"]["passes"])

    def test_rarity_learned_only_from_training_authors(self):
        reg, fps = panel(12)
        # This conjunction appears in both endpoints for author 0, but just
        # one outside author. The second conjunction has two outside authors.
        for author in (0, 1, 2):
            for step in (0, 1):
                h = fps[f"e{author}-{step}"]["features"]["conjunction"]
                h["retained"] = 1
                if author != 2:
                    h["excluded"] = 1
        pairs, auth, feats, key, _ = v.eligible_panel(reg, fps)
        target = next(r for r in v.score_controls(pairs, auth, feats)
                      if [key[k] for k in r["ids"]] == ["e0-0", "e0-1"])
        self.assertEqual(target["vocabulary_sizes"]["conjunction"], 1)
        self.assertEqual(target["rare_features_present_per_endpoint"]["conjunction"], [1, 1])
        self.assertEqual(target["fitted"]["conjunction_only"], 1)

    def test_independent_audit_detects_corrupt_fold_and_interval(self):
        reg, features = panel(8)
        result = v.evaluate(reg, features, draws=17)
        audit(reg, features, result)
        first = result["rows"][0]
        saved = first["thresholds"]["primary"]
        first["thresholds"]["primary"] = 9.
        with self.assertRaisesRegex(ValueError, "threshold"):
            audit(reg, features, result)
        first["thresholds"]["primary"] = saved
        result["estimates"]["drift/guard/positive"]["ci95"][0] = .7
        with self.assertRaisesRegex(ValueError, "interval"):
            audit(reg, features, result)

    def test_weighted_median_and_finite_sample_uncertainty(self):
        self.assertEqual(v.median_weighted([(.1,2), (.5,1), (.7,1)]), .3)
        self.assertIsNone(v.median_weighted([(.1,0)]))
        self.assertGreater(v.wilson(0,5)[1], .4)
        self.assertEqual(v.wilson(0,0), [None, None])


if __name__ == "__main__":
    unittest.main()
