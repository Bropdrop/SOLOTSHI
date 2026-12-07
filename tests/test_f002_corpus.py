import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from forensic002.study import nominations, selected_members
from forensic002.validate import verify_control_registry


class CorpusTests(unittest.TestCase):
    def test_only_pinned_ordinary_members(self):
        data = b"fixture"
        with tempfile.TemporaryDirectory() as tmp:
            name = Path(tmp) / "archive"
            with tarfile.open(name, "w") as ar:
                for path in ("x/test.c", "old.exe"):
                    item = tarfile.TarInfo(path)
                    item.size = len(data)
                    ar.addfile(item, io.BytesIO(data))
            rec = {"id":"test","format":"tar","files":[{"path":"x/test.c","sha256":hashlib.sha256(data).hexdigest()}]}
            self.assertEqual(selected_members(name, rec), {"x/test.c":data})
            rec["files"][0]["sha256"]="0"*64
            with self.assertRaises(ValueError):
                selected_members(name,rec)

    def test_one_pair_and_shared_lineage_quarantine(self):
        def r(i,a,y,lang,project):
            return {"id":i,"author":a,"year":y,"language":lang,"domain":lang,
                    "project":project,"lineage":project,"os":["posix"],"compiler":["gcc"]}
        rows = [r("a","u",1997,"c","one"),r("b","u",2007,"cpp","two"),r("c","u",2008,"cpp","three")]
        sig = {x:{"coverage":{"functions":2}} for x in "abcde"}
        selected,omissions=nominations(rows,sig)
        self.assertEqual([x["id"] for x in selected],["a","b"])
        self.assertEqual(omissions[0]["id"],"c")
        rows.extend([r("d","v",1997,"c","four"),r("e","v",2007,"cpp","Two")])
        selected,_=nominations(rows,sig)
        self.assertEqual(selected,[])

    def test_target_cannot_enter(self):
        with self.assertRaises(ValueError):
            verify_control_registry([{"id":"e4m201","role":"target"}])
