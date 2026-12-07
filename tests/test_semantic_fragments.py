import unittest

from scripts.extract_fingerprints import parser
from scripts.semantic_fragments import signatures


def scored(src, lang="cpp"):
    return [s for s, _ in signatures(parser(lang).parse(src).root_node.named_children[0], lang)]


class SemanticFragmentsTests(unittest.TestCase):
    def test_constant_and_identity(self):
        self.assertEqual(scored(b"int f(void){return (unsigned char)1;}", "c"), ["constant:signed int:1"])
        self.assertEqual(scored(b"bool f(int *p){return 42;}"), ["constant:bool:1"])
        self.assertEqual(scored(b"int f(unsigned x,int v){return v;}"), ["identity:1:signed int"])
        self.assertEqual(scored(b"int f(T x){return 1;}"), [])
        self.assertEqual(scored(b"int f(int a){return a+0;}"), [])

    def test_guards(self):
        a = scored(b"void f(int a, int b){if(!a || b) g(a);}")
        b = scored(b"void f(int x, int *unused, int z){while(!(x && !z)) g();}")
        self.assertEqual(a, ["guard:2:1101"])
        self.assertEqual(a, b)
        self.assertEqual(scored(b"void f(int x){if(x==17) g(x);}"), [])
        self.assertEqual(scored(b"void f(int x){{int x=3;if(x) g();}}"), [])
