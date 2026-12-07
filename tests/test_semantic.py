import unittest

from scripts.extract_fingerprints import parser
from scripts.semantic_clones import Unsupported, signature


def check(source, lang="cpp"):
    tree = parser(lang).parse(source).root_node
    return signature(tree.named_children[0], lang)


class SemanticTests(unittest.TestCase):
    def test_truth_table_control_rewrite(self):
        a = check(b"int f(int a, int b){return !a || b;}")
        b = check(b"bool g(unsigned x, int y){ if(x && !y) return false; return true;}")
        self.assertEqual(a, "arity2:1101")
        self.assertEqual(b, a)

    def test_boolean_equality_and_zero(self):
        self.assertEqual(check(b"int f(bool a, bool b){return a==b;}"), "arity2:1001")
        self.assertEqual(check(b"int f(int a){return 0!=a;}", "c"), "arity1:01")

    def test_exclusions(self):
        for source in (
            b"int f(int a, int b){return a==b;}", b"int f(int a){return a;}",
            b"bool f(int *a){return !a;}", b"bool f(volatile bool a){return a;}",
            b"bool f(int a){return g(a);}", b"bool f(int a){if(a)return true;}",
            b"bool f(T a){return !a;}", b"int f(int a){return a==1;}",
        ):
            with self.subTest(source=source), self.assertRaises(Unsupported):
                check(source)


if __name__ == "__main__":
    unittest.main()
