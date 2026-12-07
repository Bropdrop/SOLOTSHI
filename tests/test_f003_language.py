"""Leakage, custody parsing and holdout behaviour of linguistic controls."""

from email import message_from_bytes
import unittest

from forensic003.linguistics import acquire, prepare as prep, validate as val


class LanguageControls(unittest.TestCase):
    def test_mbox_boundary_has_date_and_an_english_dow(self):
        payload = b"From foo Mon Jan  4 00:00:00 1999\nFrom: Alice\n\nFrom someone who wrote before\nFrom bar Tue Jan  5 00:00:00 1999\nFrom: Bob\n"
        a, b = prep.envelope_parts(payload)
        self.assertIn(b"From someone who wrote before", a)
        self.assertEqual(b, b"From: Bob\n")

    def test_regenerated_mime_boundaries_only(self):
        a = b'Content-Type: multipart/mixed; boundary="===============123456789=="\n\n--===============123456789==\nBody tokens unchanged.\n--===============123456789==--'
        b = a.replace(b"123456789", b"998877665")
        kind = {"kind": "mbox", "list": "python-dev"}
        self.assertEqual(acquire.canonical(kind, a), acquire.canonical(kind, b))
        self.assertNotEqual(
            acquire.canonical(kind, a.replace(b"unchanged", b"changed")),
            acquire.canonical(kind, b),
        )
        self.assertEqual(acquire.canonical({"kind": "mbox", "list": "gcc"}, a), a)

    def test_attached_message_must_not_be_treated_as_authored_text(self):
        msg = message_from_bytes(
            b"Content-Type: message/rfc822\n\nFrom: Other\nContent-Type: text/plain\n\nTheir text"
        )
        self.assertEqual(prep.plain(msg), "")

    def test_text_limiting_and_quoted_followup(self):
        words = (
            "I do think that it is possible for the new version to be used in this way. "
            * 4
        )
        text = "> a borrowed line\n" + words + "\nSome Person wrote:\nborrowed " * 20
        clean, tokens = prep.sample(text, "real person")
        self.assertEqual(50, len(tokens))
        self.assertNotIn("borrowed", clean)
        self.assertEqual(sum(prep.hist(clean, tokens)["function"].values()), 50)
        self.assertIsNone(
            prep.sample("On Monday, Another Person wrote:\n" + words, "real person")
        )

    def test_interleaved_answer_survives_explicit_quote_attribution(self):
        own = (
            "I do think that it is possible for the new version to be used in this way. "
            * 4
        )
        text = "Jane Smith wrote:\n> unrelated source language to remove.\n" + own
        output = prep.sample(text, "real person")
        self.assertIsNotNone(output)
        self.assertNotIn("unrelated", output[0])

    def test_thread_union_is_transitive(self):
        threads = prep.Threads()
        for a, b in (("a", "b"), ("c", "d"), ("b", "c")):
            threads.join(a, b)
        self.assertEqual(threads.root("a"), threads.root("d"))

    def test_rarity_not_fitted_and_ties_obey_cap(self):
        self.assertAlmostEqual(val.affinity({"a": 4, "b": 4}, {"a": 1, "b": 1}), 1.0)
        self.assertEqual(val.affinity({}, {"a": 2}), 0)
        self.assertIsNone(val.cutoff([1], [0] * 19))
        self.assertEqual(val.cutoff([0.8, 0.9], [0.8] * 2 + [0.1] * 18), 0.9)
        self.assertGreater(val.cutoff([0.1], [0.1] * 20), 0.1)

    def test_holdout_excludes_both_authors_and_entire_other_list(self):
        ends = []
        for board, count in (("one", 8), ("two", 2)):
            for n in range(count):
                for era in (0, 1):
                    ends.append(
                        {
                            "id": f"{board}_{n}_{era}",
                            "author": f"{board}_{n}",
                            "list": board,
                            "era": era,
                            "median_ordinal": 1000 + 3652 * era,
                            "features": {k: {"a": 1, "b": 1 + n} for k in val.FAMILIES},
                        }
                    )
        rows = val.heldout(ends)
        positive = next(r for r in rows if r["list"] == "one" and r["same"])
        negative = next(r for r in rows if r["list"] == "one" and not r["same"])
        self.assertEqual(
            (7, 42), (positive["train_positives"], positive["train_negatives"])
        )
        self.assertEqual(
            (6, 30), (negative["train_positives"], negative["train_negatives"])
        )
        self.assertTrue(
            all(r["predict"]["primary"] is None for r in rows if r["list"] == "two")
        )


if __name__ == "__main__":
    unittest.main()
