"""Run the pinned infrastructure, secrets, dependency and SBOM engines through `scan` in CI.

Requires CRAB_ENGINE_DIR (from `engines install`), pwsh with the installed PSScriptAnalyzer module, and for
the dependency test a CRAB_CACHE_DIR prepared with `crab-risk-scan db update`.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan.engines import REPORTED_LOCKFILES, load_lock
from crab_risk_scan.evidence import relative_path
from test_live_engines import engine_run
from test_reports import cli

TOKEN = "ghp_" + "SYNTHETICCANARY0001" + "k7Qz2RmX9vLb4TfNw"  # synthetic, 36 characters after the prefix
LOCKFILE_FIXTURES = Path(__file__).resolve().parent / "fixtures/lockfiles"
LOCKFILE_CANARY = "CRAB_SYNTHETIC_CANARY_131"
LOCKFILE_VARIANTS = ("runtime", "dev", "none", "malformed")
# Variants of each fixture that the pinned engine lists as a source (#131). A name belongs in
# engines.REPORTED_LOCKFILES exactly when its runtime and dev variants are reported. Lenient parsers
# report some malformed files; lockfiles without external packages are often omitted.
LOCKFILE_SOURCES = {
    "uv": ("uv.lock", {"trivy": {"runtime", "dev", "none"}, "osv": {"runtime", "dev"}}),
    "npm": ("package-lock.json", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev"}}),
    "npm-shrinkwrap": ("npm-shrinkwrap.json", {"trivy": set(), "osv": {"runtime", "dev"}}),
    "yarn": ("yarn.lock", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev", "malformed"}}),
    "pnpm": ("pnpm-lock.yaml", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev"}}),
    "bun": ("bun.lock", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev"}}),
    "pipenv": ("Pipfile.lock", {"trivy": {"runtime"}, "osv": {"runtime", "dev"}}),
    "poetry": ("poetry.lock", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev"}}),
    "pdm": ("pdm.lock", {"trivy": set(), "osv": {"runtime", "dev"}}),
    "cargo": ("Cargo.lock", {"trivy": {"runtime", "dev", "none"}, "osv": {"runtime", "dev", "none"}}),
    "bundler": ("Gemfile.lock", {"trivy": {"runtime", "dev", "malformed"}, "osv": {"runtime", "dev"}}),
    "composer": ("composer.lock", {"trivy": {"runtime", "dev"}, "osv": {"runtime", "dev"}}),
}


def lockfile_fixture(target, slug, variant):
    """Copy one synthetic fixture; the .fixture suffix keeps dependency tooling away from the repository copy."""
    folder = target / slug / variant
    folder.mkdir(parents=True)
    for source in (LOCKFILE_FIXTURES / slug / variant).iterdir():
        shutil.copyfile(source, folder / source.name.removesuffix(".fixture"))


def dependency_scan(test, target, raw, *statuses):
    """Run the live dependency engines; return the report and the sources each engine listed."""
    run = cli("scan", target, "--engines", "trivy,osv-scanner", "--keep-raw", raw)
    test.assertIn(run.returncode, statuses, run.stderr + run.stdout[:3000])
    test.assertNotIn(LOCKFILE_CANARY, run.stdout + run.stderr)
    report = json.loads(run.stdout)
    sources = {"trivy": set(), "osv": set()}
    for path in raw.glob("*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if path.name.endswith("-trivy.json"):
            sources["trivy"] = {relative_path(r["Target"], target) for r in doc.get("Results") or []}
        elif path.name.endswith("-osv.json"):
            sources["osv"] = {relative_path(r["source"]["path"], target) for r in doc["results"]
                              if r["source"]["type"] == "lockfile"}
    return report, sources


@unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR"), "requires engines installed with `engines install`")
class InfrastructureTests(unittest.TestCase):
    def test_dockerfile_user_evidence(self):
        base = "FROM busybox:1.36\n"
        health = 'HEALTHCHECK CMD ["true"]\n'
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / "build files").mkdir()
            for name, text in {
                "Dockerfile": base + "USER root\n" + health,
                "Dockerfile.numeric": base + "USER 0\n" + health,
                "group.Dockerfile": base + "USER root:root\n" + health,
                "inherited.Dockerfile": base + health,
                "build files/service.Dockerfile": "FROM busybox:latest\nUSER app\nEXPOSE 22\n",
                "Dockerfile.corrected": base + "USER root\n" + base + "USER 1000\n" + health,
            }.items():
                (target / name).write_text(text)
            report = engine_run(self, target, "checkov", 1)
            # The inherited runtime user leaves the scope partial, but is not an error (#108).
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["container_coverage"]["dockerfile"]["reasons"], ["dockerfile_user_inherited"])
            self.assertEqual(report["imports"][0]["producer_version"], load_lock()["engines"]["checkov"]["version"])
            hits = report["findings"]
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CRAB-CTR-001"},
                             {("Dockerfile", 2), ("Dockerfile.numeric", 2), ("group.Dockerfile", 2)})
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CKV_DOCKER_8"},
                             {("Dockerfile", 2)})
            self.assertEqual({h["path"] for h in hits if h["rule"] == "CKV_DOCKER_3"}, {"inherited.Dockerfile"})
            nested = [h for h in hits if h["path"] == "build files/service.Dockerfile"]
            self.assertEqual({(h["rule"], h["resource"]) for h in nested}, {
                ("CKV_DOCKER_7", "/build files/service.Dockerfile.FROM"),
                ("CKV_DOCKER_2", "/build files/service.Dockerfile."),
                ("CKV_DOCKER_1", "/build files/service.Dockerfile.EXPOSE")})
            self.assertNotIn("Dockerfile.corrected", {h["path"] for h in hits})
            # Issue #141: built-in checks are named and linked from CRAB's catalogue of the pinned release.
            base = "https://github.com/bridgecrewio/checkov/blob/3.2.495/checkov/dockerfile/checks/"
            for rule, name, source in (("CKV_DOCKER_8", "Ensure the last USER is not root", "RootUser.py"), (
                    "CKV_DOCKER_2", "Ensure that HEALTHCHECK instructions have been added to container images",
                    "HealthcheckExists.py")):
                with self.subTest(rule=rule):
                    hit = next(h for h in hits if h["rule"] == rule)
                    self.assertEqual(hit["message"], f"Review checkov rule {rule} ({name}) at the reported location.")
                    self.assertEqual((hit["help_uri"], hit["severity"]), (base + source, "unknown"))
            overlapping = [h for h in hits if h["path"] == "Dockerfile" and h["rule"] in {
                "CRAB-CTR-001", "CKV_DOCKER_8"}]
            self.assertEqual({(h["producer"], h["rule"]) for h in overlapping},
                             {("crab", "CRAB-CTR-001"), ("checkov", "CKV_DOCKER_8")})
            singletons = {g["observations"][0] for g in report["groups"] if len(g["observations"]) == 1}
            self.assertTrue(all(h["fingerprint"] in singletons for h in overlapping))

    def test_dockerfile_name_variants(self):
        # Issue #143: Containerfile gets the native check only; pinned Checkov reads lowercase *.dockerfile.
        text = 'FROM busybox:1.36\nUSER root\nHEALTHCHECK CMD ["true"]\n'
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for name in ("Containerfile", "lower.dockerfile"):
                (target / name).write_text(text)
            report = engine_run(self, target, "checkov", 1)
            hits = report["findings"]
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CRAB-CTR-001"},
                             {("Containerfile", 2), ("lower.dockerfile", 2)})
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CKV_DOCKER_8"},
                             {("lower.dockerfile", 2)})
            rows = {row["framework"]: row for row in report["imports"][0]["frameworks"]}
            self.assertEqual(rows["dockerfile"]["status"], "complete")

    def test_terraform_powershell_and_redacted_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            target.mkdir()
            tf = '''resource "aws_security_group" "demo" {
  description = "fixture"
  ingress {
    description = "fixture"
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["NETWORK"]
  }
}
'''
            (target / "exposed.tf").write_text(tf.replace("NETWORK", "0.0.0.0/0"))
            (target / "restricted.tf").write_text(tf.replace('"demo"', '"internal"').replace("NETWORK", "10.0.0.0/24"))
            (target / "plain.ps1").write_text("param([string] $Password)\n")
            (target / "secure.ps1").write_text("param([SecureString] $Password)\n")
            (target / "demo.env").write_text(f"GITHUB_TOKEN={TOKEN}\n")
            # Target-controlled configuration that would hide the results above.
            (target / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n')
            (target / "PSScriptAnalyzerSettings.psd1").write_text("@{ ExcludeRules = @('*') }\n")
            (target / ".checkov.yaml").write_text("skip-check:\n  - CKV_AWS_24\n  - CKV_AWS_23\n")
            report = engine_run(self, target, "checkov,psscriptanalyzer,gitleaks", 1)
            run_text = json.dumps(report)
            self.assertNotIn(TOKEN, run_text)
            self.assertNotIn("SYNTHETICCANARY", run_text)
            hits = report["findings"]
            self.assertIn(("checkov", "exposed.tf"), {(f["producer"], f["path"]) for f in hits})
            self.assertNotIn(("checkov", "restricted.tf", "CKV_AWS_24"),
                             {(f["producer"], f["path"], f["rule"]) for f in hits})
            self.assertEqual({f["path"] for f in hits if f["producer"] == "psscriptanalyzer"}, {"plain.ps1"})
            self.assertEqual({f["path"] for f in hits if f["producer"] == "gitleaks"}, {"demo.env"})

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_unparseable_uv_lock_is_named_even_without_an_osv_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / "tools").mkdir()
            (target / "tools/uv.lock").write_text("version = 1\n[[package\nname = broken\n")
            run = cli("scan", target, "--engines", "trivy,osv-scanner", "--fail-on", "none")
            self.assertEqual(run.returncode, 2, run.stderr)
            errors = json.loads(run.stdout)["errors"]
            self.assertEqual([(e["producer"], e.get("path"), e["reason"]) for e in errors],
                             [(name, "tools/uv.lock", "lockfile_not_reported") for name in ("trivy", "osv")])

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_offline_dependency_engines(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            target.mkdir()
            (target / "requirements.txt").write_text("requests==2.19.0\n")
            (target / "tools").mkdir()
            (target / "tools/requirements-dev.txt").write_text("crab-synthetic-unpinned\n")
            report = engine_run(self, target, "trivy,osv-scanner", 1)
            osv = next(row for row in report["imports"] if row["producer"] == "osv")
            self.assertEqual(osv["targets"], 1)
            self.assertEqual(osv["unevaluated_manifests"], ["tools/requirements-dev.txt"])
            producers = {f["producer"] for f in report["findings"]}
            self.assertEqual(producers, {"trivy", "osv"})
            self.assertTrue(all(f["package"]["name"] == "requests" for f in report["findings"]))
            self.assertTrue(report["imports"][0]["rule_pack"].startswith("trivy-db-v2"))

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_ignored_dev_lockfile_and_clean_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = shutil.copytree(Path(__file__).resolve().parents[1] / "examples/inventory", Path(tmp) / "src")
            tools = target / "tools"
            tools.mkdir()
            (target / ".gitignore").write_text("tools/package-lock.json\n")
            manifest = {"name": "demo-tools", "version": "1.0.0", "devDependencies": {"lodash": "4.17.10"}}
            (tools / "package.json").write_text(json.dumps(manifest))
            packages = {"": manifest, "node_modules/lodash": {"version": "4.17.10", "dev": True}}
            (tools / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
            report = engine_run(self, target, "trivy,osv-scanner", 1)
            self.assertEqual({(f["producer"], f["path"], f["package"]["name"]) for f in report["findings"]},
                             {("trivy", "tools/package-lock.json", "lodash"),
                              ("osv", "tools/package-lock.json", "lodash")})
            osv = next(row for row in report["imports"] if row["producer"] == "osv")
            self.assertEqual((osv["targets"], osv["rule_pack"]), (2, "osv-offline-v2"))

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_reconciled_lockfiles_match_engine_sources(self):
        engines = {"trivy": "trivy", "osv": "osv-scanner"}
        self.assertEqual(sorted(p.name for p in LOCKFILE_FIXTURES.iterdir() if p.is_dir()), sorted(LOCKFILE_SOURCES))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            for slug in LOCKFILE_SOURCES:
                for variant in LOCKFILE_VARIANTS:
                    lockfile_fixture(target, slug, variant)
            report, sources = dependency_scan(self, target, Path(tmp) / "raw", 2)
            for producer, engine in engines.items():
                reconciled = REPORTED_LOCKFILES[engine]
                with self.subTest(producer=producer):
                    entry = next(row for row in report["imports"] if row["producer"] == producer)
                    self.assertEqual((entry["origin"], entry["status"], entry["reason"]),
                                     ("engine", "partial", "lockfile_not_reported"))
                    omitted = set()
                    for slug, (name, reported) in LOCKFILE_SOURCES.items():
                        self.assertEqual(name in reconciled, {"runtime", "dev"} <= reported[producer], name)
                        for variant in LOCKFILE_VARIANTS:
                            path = f"{slug}/{variant}/{name}"
                            self.assertEqual(path in sources[producer], variant in reported[producer], path)
                            if name in reconciled and variant not in reported[producer]:
                                omitted.add(path)
                    self.assertEqual({e["path"] for e in report["errors"] if e.get("producer") == producer}, omitted)
                    self.assertEqual({e["reason"] for e in report["errors"] if e.get("producer") == producer},
                                     {"lockfile_not_reported"})

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_unparsed_only_lockfile_fails_osv(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            lockfile_fixture(target, "poetry", "malformed")
            report, sources = dependency_scan(self, target, Path(tmp) / "raw", 2)
            self.assertEqual(sources, {"trivy": set(), "osv": set()})
            self.assertEqual([(row["producer"], row["status"], row["reason"]) for row in report["imports"]],
                             [("trivy", "partial", "lockfile_not_reported"),
                              ("osv", "failed", "lockfile_not_reported")])
            self.assertEqual([(e["producer"], e.get("path"), e["reason"]) for e in report["errors"]],
                             [("trivy", "poetry/malformed/poetry.lock", "lockfile_not_reported"),
                              ("osv", "poetry/malformed/poetry.lock", "lockfile_not_reported")])

    def test_sbom_formats_from_one_run(self):
        root = Path(__file__).resolve().parents[1] / "examples/inventory"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run = cli("scan", root, "--engines", "none", "--sbom", "--output", out / "report.json",
                      "--output", out / "bom.spdx.json", "--output-dir", out / "dir")
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            names = {(c["name"], c["version"]) for c in report["inventory"]["components"]}
            self.assertIn(("crab-demo-leaf", "1.0.0"), names)
            spdx = json.loads((out / "bom.spdx.json").read_text(encoding="utf-8"))
            self.assertTrue(spdx["spdxVersion"].startswith("SPDX-"))
            cdx = json.loads((out / "dir" / "sbom.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            serialized = json.dumps(cdx) + json.dumps(spdx)
            for form in {str(root.parent), root.parent.as_posix(), json.dumps(str(root.parent))[1:-1]}:
                self.assertNotIn(form, serialized)
