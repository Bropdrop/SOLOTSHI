from io import BytesIO
from unittest import TestCase

from forensic003.correspondence.representation import projection
from forensic003.correspondence.verify import mailbox


class HistoricalCorrespondenceTests(TestCase):
    def test_body_from_and_url_are_not_mailbox_boundaries(self):
        original = b"From: Author\n\nFrom something\nhttp://example.org\n"
        stream = BytesIO(b"From 12345\n" + original + b"From -8\nFrom: Other\n\nreply\n")
        self.assertEqual(list(mailbox(stream)), [original, b"From: Other\n\nreply\n"])

    def test_index_preserves_sender_but_ignores_mask_key_and_footer(self):
        def encoded(key, text, footer):
            hexdata = bytes([key] + [byte ^ key for byte in text.encode()]).hex()
            return (f'<li>\n<span class="date">1999/01/02</span>\n'
                    f'<span class="subject"><a name="1" href="msg1.html">Topic</a></span>\n'
                    f'<span class="sender"><span data-cfemail="{hexdata}">[email protected]</span></span>\n'
                    f'<footer>{footer}</footer>').encode()
        canonical = lambda raw: projection("c2-dated-index-v1", raw)
        one = canonical(encoded(37, "A", "one"))
        self.assertEqual(one, canonical(encoded(14, "A", "two")))
        self.assertNotEqual(one, canonical(encoded(37, "B", "one")))
        self.assertNotEqual(one, canonical(encoded(37, "A", "one").replace(b"Topic", b"Correction")))
