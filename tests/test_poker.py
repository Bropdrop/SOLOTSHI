import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.inspect_poker import QUERIES, locate, verify


class PokerInspectionTests(unittest.TestCase):
    def test_table_reference_is_distinct_from_a_type_definition(self):
        sources = {"net.cpp": "use(MSG_TABLE);\nclass CTable;\nmap<id, CTable> mapTables;\n"}
        self.assertEqual(locate(sources, QUERIES["table_type_definition"]), {})
        self.assertEqual(locate(sources, QUERIES["table_protocol_or_events"]), {"net.cpp": [1, 2, 3]})
        sources["game.h"] = "struct CTable\n{ int value; };"
        self.assertEqual(locate(sources, QUERIES["table_type_definition"]), {"game.h": [1]})

    def test_member_bytes_and_line_limits_checked(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            container = cache / "artifacts" / "program"
            container.parent.mkdir()
            container.write_bytes(b"sample container")
            file = cache / "src" / "program" / "app.c"
            file.parent.mkdir(parents=True)
            file.write_bytes(b"line 1\r\nline 2\r\n")
            anchor = {"artifact": "program", "path": "app.c", "lines": [1, 2],
                      "artifact_sha256": hashlib.sha256(container.read_bytes()).hexdigest(),
                      "file_sha256": hashlib.sha256(file.read_bytes()).hexdigest()}
            ledger = cache / "review.json"
            findings = {"findings": [{"id": "TEST", "sources": [anchor]}]}
            ledger.write_text(json.dumps(findings))
            verify(cache, ledger)
            anchor["lines"] = [1, 3]
            ledger.write_text(json.dumps(findings))
            with self.assertRaisesRegex(ValueError, "Invalid lines"):
                verify(cache, ledger)
            anchor["lines"] = [1, 2]
            ledger.write_text(json.dumps(findings))
            file.write_bytes(b"line 1\nline 2\n")
            with self.assertRaisesRegex(ValueError, "Member hash mismatch"):
                verify(cache, ledger)
