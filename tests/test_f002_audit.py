from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forensic002.audit import audit, intervals


class ContaminationTests(unittest.TestCase):
    def test_tokens_exposure_and_paths(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            raw = b"int f(int a){\nif(a>0) return a+1;\nreturn a*3+2;\n}"
            data = [raw, raw.replace(b"f(int", b"g(int").replace(b"return a*3", b"/*hello*/ return a * 3"),
                    raw.replace(b"a*3", b"a*4"), raw]
            rows = []
            for i, src in enumerate(data):
                ident = str(i)
                directory = root / ident
                directory.mkdir()
                (directory / "demo.c").write_bytes(src)
                member = {"path": "demo.c", "sha256": sha256(src).hexdigest()}
                if i == 3:
                    member["include_lines"] = [[1, 1]]
                rows.append({"id": ident, "files": [member], "author": ident, "project": ident,
                             "lineage": ident, "language": "c", "year": 2000, "sha256": ident})
            result = audit(rows, root)
            self.assertEqual(result["counts"]["cross_endpoint_raw_groups"], 1)
            match, = result["exact_nontrivial_bodies"]
            self.assertEqual([h["endpoint"] for h in match["occurrences"]], ["0", "1"])
            self.assertEqual(result["coverage"]["admitted_functions"], 3)
            self.assertEqual(result["coverage"]["outside_admission"], 1)

    def test_union_and_subtraction(self):
        self.assertEqual(intervals({"include_lines": [[1, 3], [4, 5], [8, 10]], "exclude_lines": [[2, 8]]}, 10),
                         [[1, 1], [9, 10]])
