from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_targets import check_signature, compare, forumblocks, historical_key, mpi


class ArchiveTests(unittest.TestCase):
    def test_partial_witness_is_not_identical(self):
        self.assertEqual(compare({"p": b"aaa", "q": b"b"}, {"p": b"aa"}), {
            "identical_members": 0, "different_members": ["p"], "left_only": ["q"], "right_only": []})

    def test_forum_html_recovers_cpp_template_punctuation(self):
        markup = b'<div class="code">T&lt;X&gt;&nbsp;a;<br />x &amp; y</div>'
        self.assertEqual(forumblocks(markup), ["T<X> a;\nx & y"])

    def test_rejects_noncanonical_mpi(self):
        with self.assertRaisesRegex(ValueError, "MPI"):
            mpi(b"\x00\x0a\x00\x01", 0)

    def test_legacy_signature_rejects_modified_payload(self):
        cache = Path(__file__).resolve().parents[1] / ".cache" / "artifacts"
        if not all((cache / name).exists() for name in ["e4m-key-page", "e4m201-sig", "e4m201"]):
            self.skipTest("requires pinned E4M witnesses")
        key = historical_key((cache / "e4m-key-page").read_bytes())
        sig = (cache / "e4m201-sig").read_bytes()
        archive = (cache / "e4m201").read_bytes()
        self.assertEqual(check_signature(key, sig, archive), "1999-09-19T10:59:53+00:00")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            check_signature(key, sig, archive + b".")
