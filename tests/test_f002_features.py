import hashlib
from pathlib import Path
import tempfile
import unittest

from forensic002.features import FAMILIES, extract_project, project_features


def features(src, lang="c", **extra):
    return extract_project([{"path": "example.c", "language": lang, "source": src, **extra}])


class Features002Tests(unittest.TestCase):
    def test_names_layout_and_components(self):
        a = features(b"int f(int x){if(x<1)return 0;return x;}")
        b = features(b"int f(int Alpha){\n if(Alpha<1){/* hi */return 0;}\n return Alpha;}")
        self.assertEqual(a["features"], b["features"])
        self.assertIn("return.zero.if.nonterminal", a["features"]["exit"])
        self.assertIn("if.lt.name.one.return", a["features"]["guard"])
        self.assertIn("return.name.top.terminal", a["features"]["exit"])
        self.assertEqual(a["opportunities"]["resource"], {"functions": 0, "events": 0})
        for k in a["features"]["conjunction"]:
            left, right = k.split("&&")
            self.assertIn(left, a["features"]["component"])
            self.assertIn(right, a["features"]["component"])

    def test_negative_return_literal(self):
        a = features(b"int f(void){return -1;}")
        self.assertIn("return.negative_literal.top.terminal", a["features"]["exit"])

    def test_resource_order(self):
        a = features(b"void f(void){void *p=malloc(12); free(p); return;}")
        self.assertIn("pair.heap.acquire.heap.release", a["features"]["resource"])
        self.assertIn("next.exit", a["features"]["resource"])
        self.assertIn("call.bare.1", a["features"]["decomposition"])
        self.assertEqual([1, 1], a["files"][0]["examples"]["resource"]["next.exit"])

    def test_cpp_casts_and_buffer(self):
        a = features(b"int f(int *p,int i){memcpy(p,p,3U);return static_cast<int>(p[i+1]);}", "cpp")
        terms = a["features"]["conversion_buffer"]
        self.assertIn("static_cast.integer.index", terms)
        self.assertIn("index.name.plus", terms)
        self.assertIn("buffer.copy.name.name.number", terms)
        self.assertIn("int.unsigned.argument_list", terms)

    def test_switch_nearest(self):
        src = b'int f(int a){switch(a){case 1:switch(a){case 2: break;} break;default:return 0;}return a;}'
        a = features(src)["features"]["decomposition"]
        self.assertEqual(a["switch.2"], 1)
        self.assertEqual(a["switch.1"], 1)
        self.assertEqual(a["arm.break"], 2)
        self.assertEqual(a["arm.return"], 1)

    def test_exclusions_whole_original_functions(self):
        src = b"int f(){\n return 1;\n}\nint g(){return 0;}\n"
        a = features(src, exclude_lines=[[3, 3]])
        self.assertEqual(a["coverage"]["excluded_overlap"], 1)
        self.assertEqual(a["coverage"]["functions"], 1)
        self.assertNotIn("return.one.top.terminal", a["features"]["exit"])
        self.assertNotIn("conjunction", FAMILIES)

    def test_project_adapter(self):
        src = b"int f(){return 1;}\nint g(){return 0;}"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"xyz"/"a.c"
            p.parent.mkdir()
            p.write_bytes(src)
            m = {"path": "a.c", "sha256": hashlib.sha256(src).hexdigest(), "include_lines": [[2, 2]]}
            row = {"id": "xyz", "language": "c", "files": [m]}
            out = project_features(row, d)
            self.assertEqual(out["coverage"]["functions"], 1)
            self.assertIn("return.zero.top.terminal", out["features"]["exit"])
            m["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                project_features(row, d)
