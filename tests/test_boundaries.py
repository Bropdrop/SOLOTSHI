import tempfile
import unittest
from pathlib import Path

from scripts.build_boundaries import build, classify


class BoundaryTests(unittest.TestCase):
    def test_known_mixed_modules_rejected_despite_owner_notice(self):
        for name in ["windriver/E4m9x.c", "common/Random.c", "crypto/Sha.c", "voltest/getopt.h"]:
            result = classify({"id": "e4m201"}, "e4m201/" + name, b"Paul Le Roux\n", Path("."))
            self.assertFalse(result["include"])

    def test_generated_bitcoin_base_rejected(self):
        result = classify({"id": "btc010"}, "bitcoin/src/uibase.cpp", b"Satoshi Nakamoto", Path("."))
        self.assertEqual(result["authorship"], "generated")

    def test_changed_release_does_not_inherit_earlier_attribution(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder)
            old = src / "btc010/bitcoin/src/ui.cpp"
            old.parent.mkdir(parents=True)
            old.write_bytes(b"// Satoshi Nakamoto\n// two\n// three\noriginal\n")
            meta = {"id": "btc013"}
            self.assertTrue(classify(meta, "src/ui.cpp", old.read_bytes().replace(b"\n", b"\r\n"), src)["include"])
            self.assertFalse(classify(meta, "src/ui.cpp", old.read_bytes() + b"addition\n", src)["include"])

    def test_masks_keep_original_line_numbers(self):
        data = b"// Satoshi Nakamoto\n" + b"\n" * 2180
        result = classify({"id": "btc010"}, "bitcoin/src/main.cpp", data, Path("."))
        self.assertEqual(result["exclude_lines"], [[1, 3], [2138, 2180]])

    def test_unmatched_control_selection_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder)
            root = src / "control"
            root.mkdir()
            (root / "wanted.c").write_text("int f(void) { return 1; }")
            with self.assertRaises(ValueError):
                build([{"id": "control", "corpus": True, "include_globs": ["wanted.c", "missing.c"]}], src)
