import json
import re
import tempfile
import unittest

from pathlib import Path

from crab_risk_scan import engines
from crab_risk_scan.pipeline import scan
from crab_risk_scan.policy import exit_status
from crab_risk_scan.reporting import collect, missing_lockfiles
from test_reports import validate


class MissingLockfiles(unittest.TestCase):
    def test_unreported_live_lockfile_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "trivy.json"
            source.write_text(json.dumps({"SchemaVersion": 2, "ArtifactType": "filesystem", "Results": []}))
            meta = {"origin": "engine", "status": "complete", "expected_lockfiles": ["uv.lock"]}
            result = validate(collect(scan(root), root=root, inputs=[("trivy", source, meta)]))
            self.assertEqual(exit_status(result), 2)
            self.assertEqual(result["imports"][0]["status"], "partial")
            self.assertEqual([e["path"] for e in result["errors"]], ["uv.lock"])

    def test_unsafe_inventory_names_keep_the_failure_without_emitting_a_path(self):
        meta = {"origin": "engine", "status": "failed", "reason": "lockfile_not_reported",
                "expected_lockfiles": ["bad\n/uv.lock", "bad\udcff/uv.lock", "a" * 4096 + "/uv.lock"]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = validate(collect(scan(root), root=root, inputs=[("osv", None, meta)]))
            self.assertEqual(exit_status(result), 2)
            self.assertEqual(result["errors"], [{"input": 1, "producer": "osv",
                                                 "reason": "lockfile_not_reported"}] * 3)

    def test_retains_unreported_nested_lockfile(self):
        for name, doc in (("trivy", {"Results": [{"Target": "uv.lock"}]}),
                          ("osv", {"results": [{"source": {"type": "lockfile", "path": "uv.lock"}}]})):
            self.assertEqual(missing_lockfiles(name, doc, Path.cwd(), ["uv.lock", "sub/uv.lock"]), ["sub/uv.lock"])

    def test_retains_unreported_nested_lockfiles_of_other_ecosystems(self):
        doc = {"Results": [{"Target": "web/yarn.lock"}]}
        self.assertEqual(missing_lockfiles("trivy", doc, Path.cwd(), ["web/yarn.lock", "api/Cargo.lock"]),
                         ["api/Cargo.lock"])


class ReportedLockfiles(unittest.TestCase):
    def test_reconciled_names_are_known_lockfiles(self):
        self.assertEqual(set(engines.REPORTED_LOCKFILES), {"trivy", "osv-scanner"})
        for engine, names in engines.REPORTED_LOCKFILES.items():
            with self.subTest(engine=engine):
                self.assertTrue(names)
                self.assertLessEqual(names, engines.LOCKFILES.keys())
                # Manifests stay informational (unevaluated_manifests); they never fail coverage.
                self.assertFalse({n for n in names if re.fullmatch(r"requirements.*\.txt", n)
                                  or n.endswith(".deps.json") or n in {"go.mod", "pom.xml"}})

    def test_inventory_excludes_installed_packages(self):
        files = engines.Files(root=Path.cwd())
        files.paths = ["uv.lock", "web/yarn.lock", "node_modules/pkg/yarn.lock", "a/node_modules/b/Cargo.lock",
                       "requirements.txt", "web/package.json", "node_modules.lock/poetry.lock"]
        self.assertEqual(engines.reported_lockfiles("trivy", files),
                         ["uv.lock", "web/yarn.lock", "node_modules.lock/poetry.lock"])
        self.assertEqual(engines.reported_lockfiles("bandit", files), [])
