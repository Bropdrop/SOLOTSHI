import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.extract_fingerprints import extract


class FingerprintTests(unittest.TestCase):
    def test_rename_literals_comments_and_layout(self):
        a = extract(b"int f(int x){if(x>3)return x+8;return 0;}", "c")
        b = extract(b"int g(int y){ // colour.  Check.\n if (y > 9) return y + 7; return 1;}", "c")
        for family in ("ast", "expr", "token", "flow", "clone", "dependence"):
            self.assertEqual(a["features"][family], b["features"][family], family)
        self.assertEqual(1, b["features"]["raw"]["comment.word.colour"])
        self.assertNotEqual(a["features"]["raw"], b["features"]["raw"])

    def test_singleton_braces_and_parentheses(self):
        a = extract(b"int f(int x){if(x)return x+3;return 0;}", "cpp")
        b = extract(b"int f(int x){if((x)){return (x+3);}return 0;}", "cpp")
        for f in ("ast", "expr", "clone", "flow"):
            self.assertEqual(a["features"][f], b["features"][f], f)
        self.assertNotEqual(a["features"]["token"], b["features"]["token"])

    def test_operator_changes_survive_normalization(self):
        a = extract(b"int f(int a,int b){return a+b;}", "c")
        b = extract(b"int f(int a,int b){return a-b;}", "c")
        for family in ("expr", "ast", "clone", "token"):
            self.assertNotEqual(a["features"][family], b["features"][family], family)

    def test_skip_recovery_and_directives(self):
        a = extract(b"void f(){\n#ifdef DOS\ng();\n#endif\n}\nint x(){return (3 + );}", "c")
        self.assertEqual(a["coverage"]["skipped_directive_functions"], 1)
        self.assertEqual(a["coverage"]["functions"], 0)
        self.assertGreater(a["coverage"]["missing_nodes"] + a["coverage"]["error_nodes"], 0)

    def test_masks_and_line_addresses(self):
        a = extract(b"// color.\nint f(){\n int nValue=8;\n return nValue;\n}\n", "cpp", [(1, 1)])
        self.assertNotIn("comment.word.color", a["features"]["raw"])
        self.assertEqual(a["examples"]["raw"]["name.prefix.n"], [3, 3])
        self.assertEqual(a["examples"]["dependence"]["declaration->return_statement"], [3, 4])
        with self.assertRaises(ValueError):
            extract(b"int i;", "c", [(0, 1)])

    def test_control_flow_edges(self):
        x = extract(b"int f(int n){begin:while(n){if(n<0) return 2; if(n==3) goto begin; --n; continue;}return n;}", "c")
        edges = x["features"]["flow"]
        self.assertEqual(x["coverage"]["flow_functions"], 1)
        for key in ("branch/true/return", "loop/false/return", "continue/jump/loop", "jump/jump/loop"):
            self.assertIn(key, edges)

    def test_switch_and_try(self):
        a = extract(b"void f(int n){switch(n){case 1:++n; case 2:break; default: g();}}", "c")
        self.assertEqual(a["coverage"]["flow_functions"], 1)
        self.assertIn("switch/case/break", a["features"]["flow"])
        b = extract(b"int f(){try{return g();}catch(...){return 0;}}", "cpp")
        self.assertEqual(b["coverage"]["functions"], 1)
        self.assertEqual(b["coverage"]["flow_functions"], 0)
        self.assertEqual(b["features"]["flow"], {})

    def test_file_admission_hash_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "p").mkdir()
            (root / "p/x.c").write_bytes(b"int f(){return 42;}")
            sheet = root / "inventory.json"
            out = root / "data.json"
            rows = [{"artifact": "skip", "path": "absent.c", "include": False},
                    {"artifact": "p", "path": "x.c", "language": "c", "include": True}]
            sheet.write_text(json.dumps({"files": rows}))
            cmd = [sys.executable, "scripts/extract_fingerprints.py", "--inventory", str(sheet),
                   "--source-root", d, "--output", str(out)]
            subprocess.run(cmd, check=True, capture_output=True)
            record, = json.loads(out.read_text())["files"]
            clone, = record["features"]["clone"]
            response = subprocess.run(cmd + ["--explain", "clone", clone], check=True, capture_output=True)
            self.assertEqual(json.loads(response.stdout)["matches"][0]["lines"], [1, 1])
            rows[1]["sha256"] = "0" * 64
            sheet.write_text(json.dumps({"files": rows}))
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
