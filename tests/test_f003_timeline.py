import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from forensic003.timeline.verify import block,compact,der_integer,take,written_address


class TimelineChecks(unittest.TestCase):
    def test_truncated_data_and_unexpected_header(self):
        with self.assertRaises(ValueError):
            take(io.BytesIO(b"abc"),4)
        with TemporaryDirectory() as folder:
            path=Path(folder)/"block"
            path.write_bytes(b"test")
            with self.assertRaises(ValueError):
                block(path,"0"*64)

    def test_lengths_and_integer_encodings(self):
        self.assertEqual(compact(io.BytesIO(bytes.fromhex("fd0401"))),260)
        self.assertEqual(der_integer(b"\0\x81"),bytes.fromhex("02020081"))
        with self.assertRaises(ValueError):
            written_address(b"not a public key")
