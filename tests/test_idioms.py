import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_idioms import observations


class IdiomTests(unittest.TestCase):
    def test_narrow_redundancy(self):
        data = b"// the the pointer in this loop\nint f(int i){return i == i;}"
        results = [(family, key) for family, key, _ in observations(data, "c")]
        self.assertIn(("repeated_comment_word", "the"), results)
        self.assertIn(("same_identifier_both_operands", "=="), results)
        self.assertEqual(sum(f == "comment_five_words" for f, _ in results), 2)
