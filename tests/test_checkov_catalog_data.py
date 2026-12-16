"""The packaged Checkov catalogue (issue #141) matches the pinned engine and holds only safe values."""
import json
import re
import unittest
from importlib import resources

import checkov_catalog
from crab_risk_scan import adapters, checkov_wheel
from crab_risk_scan.engines import load_lock
from crab_risk_scan.evidence import http_uri, text, token


class CheckovCatalogDataTests(unittest.TestCase):
    def setUp(self):
        self.raw = resources.files("crab_risk_scan").joinpath("engines/checkov-checks.json").read_bytes()
        self.data = json.loads(self.raw)

    def test_catalogue_is_package_data_for_the_pinned_release(self):
        adapters._checkov_catalog.cache_clear()
        self.addCleanup(adapters._checkov_catalog.cache_clear)
        version, frameworks = adapters._checkov_catalog()
        self.assertEqual((version, frameworks), (self.data["checkov"], self.data["frameworks"]))
        # A Checkov bump fails here until the catalogue is regenerated with tests/checkov_catalog.py.
        self.assertEqual(version, load_lock()["engines"]["checkov"]["version"].split("+")[0])
        self.assertEqual(version, checkov_wheel.VERSION.split("+")[0])
        self.assertEqual(self.data["version"], 1)
        self.assertEqual(self.data["source"], f"https://github.com/bridgecrewio/checkov/tree/{version}")
        self.assertEqual(self.data["notice"], checkov_catalog.notice(version))
        self.assertEqual(set(self.data["frameworks"]), set(checkov_catalog.FRAMEWORKS))
        self.assertNotIn("secrets", self.data["frameworks"])
        self.assertGreater(sum(map(len, frameworks.values())), 1500)

    def test_entries_are_bounded_and_links_are_valid(self):
        path = re.compile(r"checkov/[A-Za-z0-9_./-]+\.(py|json|yaml)")
        for framework, checks in self.data["frameworks"].items():
            for check, entries in checks.items():
                with self.subTest(framework=framework, check=check):
                    token(check)
                    self.assertTrue(entries)
                    self.assertEqual(entries, sorted(entries))
                    for name, source in entries:
                        text(name, 256)
                        self.assertRegex(source, path)
                        self.assertNotIn("..", source.split("/"))
                        self.assertIsNotNone(http_uri(
                            f"https://github.com/bridgecrewio/checkov/blob/{self.data['checkov']}/{source}"))
                        self.assertIsNotNone(adapters.checkov_check(framework, check, name))
        self.assertEqual(len(self.data["frameworks"]["terraform"]["CKV_NCP_22"]), 2)

    def test_file_is_deterministic(self):
        self.assertEqual(checkov_catalog.render(self.data).encode("ascii"), self.raw)


if __name__ == "__main__":
    unittest.main()
