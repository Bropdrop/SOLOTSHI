import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from replicate_research import census_mato, census_takeover, region_mask


class ReplicationCounters(unittest.TestCase):
    def test_causal_markers_and_declaration_occurrences(self):
        sample = b'bool fReady;\nbool fReady;\nconst char *s = "// because";\n/* so that\n   callers see the value */\n'
        result = census_takeover({"a.cpp":sample})
        self.assertEqual(result["comment_proxies"]["reason_markers"], 1)
        self.assertEqual(result["counts"]["bool_f"], 2)
        self.assertEqual(result["counts"]["block"], 1)
        self.assertEqual(result["counts"]["line"], 0)

    def test_mato_counts_occurrences_including_macros(self):
        sample = b"#define CFLAG 3\nint A;\n    CFLAG; // x\n"
        result = census_mato({"a.c":sample}, ["A"])
        self.assertEqual(result["hungarian_C_tokens"], 2)
        self.assertEqual(result["line_comments"], 1)
        self.assertEqual(result["space_ratio"], 1)

    def test_strict_region_mask_preserves_line_count(self):
        buf = b"one\r\n\ttwo\r\nthree\r\n"
        self.assertEqual(region_mask(buf, [(2,2)]), b"one\r\n    \r\nthree\r\n")
        with self.assertRaises(ValueError):
            region_mask(buf, [(2,4)])
