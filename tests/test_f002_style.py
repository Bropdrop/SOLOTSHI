from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forensic002.style import MEASURES, raw_project, summarize


class RawStyleTests(unittest.TestCase):
    def test_body_admission_exact_rates(self):
        data = b"/*outside*/ int f(int a) {\n\tint lowCamel = a; // One two.\n\n  return lowCamel; \n}\nint omitted(){ return some_name; }\n"
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "p").mkdir()
            (root / "p/f.c").write_bytes(data)
            m = {"path": "f.c", "sha256": sha256(data).hexdigest(), "include_lines": [[1, 5]]}
            row = {"id": "p", "language": "c", "files": [m]}
            report = raw_project(row, root)
        self.assertEqual(report["admitted_functions"], 1)
        rates = report["rates"]
        self.assertEqual(rates["indent_starts_tab"]["rate"], .5)
        self.assertEqual(rates["trailing_horizontal_space"]["rate"], .5)
        self.assertEqual(rates["blank_interior_lines"]["rate"], 1/3)
        self.assertEqual(rates["mean_words_per_comment"]["rate"], 2)
        self.assertEqual(rates["identifiers_containing_underscore"]["numerator"], 0)
        self.assertEqual(rates["identifiers_lower_camel"]["numerator"], 2)
        self.assertEqual(rates["line_comment_share"]["denominator"], 1)
        self.assertEqual(rates["comment_ends_sentence_punctuation"]["rate"], 1)
        self.assertEqual(rates["mean_words_per_comment"]["first_positive_numerator_example"]["lines"], [2,2])

    def test_null_rates_excluded_from_median(self):
        projects = {i: {"rates": {m: {"rate":v} for m in MEASURES}} for i,v in (("a",0),("b",.25),("c",None))}
        out = summarize([("a","b"),("a","c")], {"a":"one","b":"one","c":"two"},
                        {i:i for i in projects}, projects)
        row = out["indent_starts_tab"]
        self.assertEqual(row["same_author"]["median_absolute_rate_difference"], .25)
        self.assertEqual(row["different_author"]["missing_pairs"], 1)
        self.assertIsNone(row["different_author"]["median_absolute_rate_difference"])
