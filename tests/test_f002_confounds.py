import unittest

from forensic002.confounds import describe


class ConfoundDescriptionTests(unittest.TestCase):
    def test_shared_libraries_and_crossed_metadata(self):
        rows = []
        inventory = {}
        for key, author, lang, year, domain, os, libs, n in [
                ("alpha-c", "Alpha", "c", 1999, "sound", "posix", ["GLib", "GTK+"], 10),
                ("alpha-cpp", "Alpha", "cpp", 2008, "image", "posix", ["glib", "gtk", "cairo"], 3),
                ("beta-cpp", "Beta", "cpp", 2009, "image", "windows", [], 5)]:
            rows.append(dict(id=key, author=author, language=lang, year=year, domain=domain, project=key,
                             lineage=key, sha256="ab", os=[os], compiler=["gcc"], libraries=libs,
                             date_evidence="archive", environment_evidence="configure"))
            inventory[key] = dict(author=author, language=lang, year=year, artifact_sha256="ab",
                                  coverage={"functions": n, "body_bytes": 40})
        published = {"selected": [r["id"] for r in rows], "inventory": inventory}
        result = describe(rows, published)
        first, second = result["crossed_pairs"]
        self.assertTrue(first["satisfies_design_metadata"])
        self.assertEqual(first["shared_labels"]["libraries"], ["glib"])
        self.assertEqual(first["shared_labels"]["library_families"], ["glib", "gtk"])
        self.assertEqual(first["publication_year_gap"], 9)
        self.assertFalse(second["satisfies_design_metadata"])
        self.assertEqual(result["selected_endpoint_size"]["cpp"]["functions"]["median"], 4)
        published["selected"].pop()
        with self.assertRaises(ValueError):
            describe(rows, published)
