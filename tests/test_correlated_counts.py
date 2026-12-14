"""One advisory reported by Trivy and OSV-Scanner counts once in gates, summaries and VEX (#132).

The reports are synthetic and built in the test: Trivy lists CVE-2099-0101 and GHSA-crab-demo-0101 for the same
package, which OSV links through its alias, and CVE-2099-0102, which OSV reports as GHSA-crab-demo-0102.
"""
import copy
import csv
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import jsonschema

from crab_risk_scan import reports
from crab_risk_scan.policy import reevaluate

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/report-v3.schema.json").read_text(encoding="utf-8"))
CANARY = "SYNTHETIC_CANARY"
HAS_DOCX = importlib.util.find_spec("docx") is not None
REPOSITORY = "https://git.example.com/demo/pair"
OLD_CSV_COLUMNS = ("severity", "category", "kind", "producer", "rule", "title", "path", "line", "end_line",
                   "package", "version", "fixed_version", "cwe", "cvss", "epss", "kev", "status",
                   "exception_status", "new", "fingerprint")


def cli(*args):
    env = {name: value for name, value in os.environ.items() if name != "CRAB_CREDENTIAL_KEY"}
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def trivy_doc(rows=(("CVE-2099-0101", "HIGH"), ("GHSA-crab-demo-0101", "HIGH"), ("CVE-2099-0102", "MEDIUM"))):
    return {"SchemaVersion": 2, "ArtifactType": "filesystem", "Trivy": {"Version": "0.72.0"},
            "Results": [{"Class": "lang-pkgs", "Type": "npm", "Target": "package-lock.json", "Vulnerabilities": [
                {"VulnerabilityID": advisory, "PkgName": "crab-demo-pair", "InstalledVersion": "1.2.3",
                 "PkgIdentifier": {"PURL": "pkg:npm/crab-demo-pair@1.2.3"}, "Severity": level,
                 "FixedVersion": "1.2.4", "Title": CANARY, "Description": CANARY} for advisory, level in rows]}]}


def osv_doc(advisories=None):
    if advisories is None:
        advisories = [{"id": "GHSA-crab-demo-0101", "aliases": ["CVE-2099-0101"], "summary": CANARY,
                       "details": CANARY, "database_specific": {"severity": "HIGH"}},
                      {"id": "GHSA-crab-demo-0102", "aliases": ["CVE-2099-0102"], "summary": CANARY}]
    return {"results": [{"source": {"path": "package-lock.json", "type": "lockfile"}, "packages": [
        {"package": {"name": "crab-demo-pair", "version": "1.2.3", "ecosystem": "npm",
                     "purl": "pkg:npm/crab-demo-pair@1.2.3?source=PUBLIC_REGISTRY"},
         "vulnerabilities": advisories}]}]}


def validate(report):
    jsonschema.Draft202012Validator(SCHEMA).validate(report)
    return report


def by_rule(report, producer, rule):
    found = [f for f in report["findings"] if (f["producer"], f["rule"]) == (producer, rule)]
    assert len(found) == 1, (producer, rule)
    return found[0]


def table_rows(text):
    rows = []
    for line in text.splitlines():
        if line.startswith("|") and line.endswith("|") and not re.fullmatch(r"\|[\s|:-]+\|", line):
            rows.append(line)
    return rows[1:]  # Without the header row.


def section(markdown, heading):
    start = markdown.index(f"## {heading}\n")
    end = markdown.find("\n## ", start + 1)
    return markdown[start:end if end != -1 else None]


class CorrelatedCountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = work = Path(temp.name)
        (work / "app").mkdir()
        cls.trivy = cls.save("trivy.json", trivy_doc())
        cls.osv = cls.save("osv.json", osv_doc())
        cls.scan_run, cls.report = cls.scan("--trivy", cls.trivy, "--osv", cls.osv)

    @classmethod
    def save(cls, name, doc):
        path = cls.work / name
        path.write_text(json.dumps(doc) if not isinstance(doc, str) else doc, encoding="utf-8")
        return path

    @classmethod
    def scan(cls, *args, root=None):
        run = cli("scan", root or cls.work / "app", "--engines", "none", *args)
        if CANARY in run.stdout + run.stderr:
            raise AssertionError("producer text reached the scan output")
        return run, json.loads(run.stdout)

    def gate(self, report, *args):
        path = self.save("saved.json", report)
        run = cli("gate", path, *args)
        self.assertNotIn(CANARY, run.stdout + run.stderr)
        return run, json.loads(run.stdout)

    def exceptions(self, *fingerprints, name="exceptions.json"):
        return self.save(name, {"version": 2, "exceptions": [
            {"fingerprint": value, "status": "accepted", "reason": "Synthetic example: accepted for the test.",
             "reviewer": "security-team", "expires": "2099-12-31"} for value in fingerprints]})

    def group_of(self, rule):
        fingerprint = by_rule(self.report, "trivy", rule)["fingerprint"]
        return next(g for g in self.report["groups"] if fingerprint in g["observations"])

    def test_policy_counts_each_group_once(self):
        report = validate(self.report)
        self.assertEqual(self.scan_run.returncode, 1, self.scan_run.stderr)
        self.assertEqual(len(report["findings"]), 5)
        self.assertEqual(sorted(len(g["observations"]) for g in report["groups"]), [2, 3])
        self.assertEqual(report["policy"]["actionable"], 2)
        self.assertEqual(report["policy"]["suppressed"], 0)
        self.assertEqual(report["policy"]["violations"], [{"gate": "severity", "count": 2}])
        # Correlation changes counts, not identities: the fingerprints equal those of single-producer runs.
        _, trivy_only = self.scan("--trivy", self.trivy)
        _, osv_only = self.scan("--osv", self.osv)
        self.assertEqual(trivy_only["policy"]["actionable"], 3)  # Trivy alone does not link CVE and GHSA IDs.
        self.assertEqual(sorted(f["fingerprint"] for f in report["findings"]),
                         sorted(f["fingerprint"] for f in trivy_only["findings"] + osv_only["findings"]))

    def test_count_gates_use_groups(self):
        kev = self.save("kev.json", {"vulnerabilities": [{"cveID": "CVE-2099-0101"}]})
        epss = self.save("epss.csv", "cve,epss,percentile\nCVE-2099-0101,0.50,0.90\n")
        policy = self.save("policy.json", {"version": 1, "gates": {"max": {"high": 1, "medium": 0}, "epss": 0.1}})
        run, report = self.scan("--trivy", self.trivy, "--osv", self.osv, "--kev", kev, "--epss", epss,
                                "--policy", policy)
        validate(report)
        self.assertEqual(run.returncode, 1, run.stderr)
        # Trivy's CVE-2099-0101 and OSV's GHSA-crab-demo-0101 (alias CVE-2099-0101) both match KEV and EPSS.
        self.assertEqual(sum(f.get("kev") is True for f in report["findings"]), 2)
        violations = {v["gate"]: v for v in report["policy"]["violations"]}
        self.assertEqual(violations["kev"]["count"], 1)
        self.assertEqual(violations["epss"]["count"], 1)
        self.assertNotIn("max:high", violations)
        self.assertEqual(violations["max:medium"], {"gate": "max:medium", "count": 1, "limit": 0})
        # The OSV member without a severity belongs to a medium group, so no group is unscored.
        run, report = self.scan("--trivy", self.trivy, "--osv", self.osv, "--fail-on", "high")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(report["policy"]["actionable"], 1)
        self.assertNotIn("unknown_below_threshold", report["policy"])
        _, osv_only = self.scan("--osv", self.osv, "--fail-on", "high")
        self.assertEqual(osv_only["policy"]["unknown_below_threshold"], 1)

    def test_max_level_uses_most_severe_member(self):
        trivy = self.save("trivy-0201.json", trivy_doc([("CVE-2099-0201", "HIGH")]))
        osv = self.save("osv-0201.json", osv_doc([{"id": "GHSA-crab-demo-0201", "aliases": ["CVE-2099-0201"],
                                                   "database_specific": {"severity": "MODERATE"}}]))
        policy = self.save("policy-0201.json", {"version": 1, "fail_on": "none",
                                                "gates": {"max": {"high": 0, "medium": 0}}})
        run, report = self.scan("--trivy", trivy, "--osv", osv, "--policy", policy)
        validate(report)
        self.assertEqual(sorted(f["severity"] for f in report["findings"]), ["high", "medium"])
        self.assertEqual(len(report["groups"]), 1)
        self.assertEqual(report["policy"]["violations"], [{"gate": "max:high", "count": 1, "limit": 0}])
        self.assertEqual(run.returncode, 1, run.stderr)

    def test_summary_severity_matches_policy_when_lead_is_less_severe(self):
        from crab_risk_scan.reports import summary
        trivy = self.save("trivy-0301.json", trivy_doc([("CVE-2099-0301", "HIGH")]))
        osv = self.save("osv-0301.json", osv_doc([{"id": "GHSA-crab-demo-0301", "aliases": ["CVE-2099-0301"],
                                                   "database_specific": {"severity": "MODERATE"}}]))
        _, report = self.scan("--trivy", trivy, "--osv", osv)
        self.assertEqual(len(report["groups"]), 1)
        # Only the medium member carries KEV, so it leads the group in the risk order.
        medium = next(f for f in report["findings"] if f["severity"] == "medium")
        medium["kev"] = True
        self.assertIs(summary.top_risks(report)[0], medium)
        run, policy = self.gate(report, "--fail-on", "high")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(policy["actionable"], 1)
        counts = summary.counts(report)
        self.assertEqual((counts["severity"]["high"], counts["severity"]["medium"], counts["total"]), (1, 0, 1))
        self.assertEqual(counts["matrix"]["sca"]["high"], 1)

    def test_partial_exception_keeps_group_open(self):
        first = by_rule(self.report, "trivy", "CVE-2099-0101")["fingerprint"]
        run, policy = self.gate(self.report, "--exceptions", self.exceptions(first, name="one.json"))
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual((policy["actionable"], policy["suppressed"]), (2, 0))
        members = self.group_of("CVE-2099-0101")["observations"]
        run, policy = self.gate(self.report, "--exceptions", self.exceptions(*members, name="all.json"))
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual((policy["actionable"], policy["suppressed"]), (1, 1))
        self.assertEqual(policy["violations"], [{"gate": "severity", "count": 1}])

    def test_new_only_counts_group_with_any_new_member(self):
        identity = ("--repository", REPOSITORY)
        run, base = self.scan("--trivy", self.trivy, *identity, "--revision", "r1")
        self.assertEqual(run.returncode, 1, run.stderr)
        base_path = self.save("base.json", base)
        policy = self.save("policy-new.json", {"version": 1, "new_only": True})
        run, head = self.scan("--trivy", self.trivy, "--osv", self.osv, *identity, "--revision", "r2",
                              "--new-since", base_path, "--policy", policy)
        validate(head)
        self.assertEqual(run.returncode, 1, run.stderr)
        # Only the OSV observations are new, and each sits in a different group.
        self.assertEqual((head["comparison"]["new"], head["comparison"]["unchanged"]), (2, 3))
        self.assertEqual(head["policy"]["actionable"], 2)
        self.assertEqual(head["policy"]["violations"], [{"gate": "severity", "count": 2}])

    def test_gate_reevaluates_saved_report(self):
        run, policy = self.gate(self.report)
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(policy, self.report["policy"])

    def test_markdown_lists_one_priority_row_per_group(self):
        markdown = reports.render(copy.deepcopy(self.report), "markdown").decode("utf-8")
        rows = table_rows(section(markdown, "Prioritized findings"))
        self.assertEqual(len(rows), 2)
        self.assertIn("CVE-2099-0101 in crab-demo-pair 1.2.3", rows[0])
        self.assertIn("also GHSA-crab-demo-0101", rows[0])
        self.assertIn("also GHSA-crab-demo-0102", rows[1])
        details = table_rows(section(markdown, "Findings by category"))
        self.assertEqual(len(details), 5)
        self.assertTrue(all("Correlated with" in row for row in details))
        summary_rows = dict(row.strip("|").split("|")[:2] for row in table_rows(section(markdown, "Summary"))[:8])
        self.assertEqual({key.strip(): value.strip() for key, value in summary_rows.items()}["**Total open**"],
                         "**2**")

    def test_csv_keeps_observation_rows_with_group_columns(self):
        rows = list(csv.reader(io.StringIO(reports.render(copy.deepcopy(self.report), "csv").decode("utf-8"))))
        self.assertEqual(tuple(rows[0]), OLD_CSV_COLUMNS + ("group", "group_primary"))
        records = [dict(zip(rows[0], row)) for row in rows[1:]]
        self.assertEqual(len(records), 5)
        self.assertEqual(sum(record["group_primary"] == "true" for record in records), 2)
        self.assertEqual({record["group"] for record in records}, {g["id"] for g in self.report["groups"]})
        primaries = sorted(record["rule"] for record in records if record["group_primary"] == "true")
        self.assertEqual(primaries, ["CVE-2099-0101", "CVE-2099-0102"])

    def test_vex_has_one_vulnerability_per_group(self):
        document = json.loads(reports.render(copy.deepcopy(self.report), "vex"))
        self.assertEqual(document, json.loads(reports.render(copy.deepcopy(self.report), "vex")))
        self.assertEqual(len(document["components"]), 1)
        self.assertEqual(document["components"][0]["purl"], "pkg:npm/crab-demo-pair@1.2.3")
        vulnerabilities = {v["id"]: v for v in document["vulnerabilities"]}
        self.assertEqual(sorted(vulnerabilities), ["CVE-2099-0101", "CVE-2099-0102"])
        first = vulnerabilities["CVE-2099-0101"]
        self.assertEqual([r["id"] for r in first["references"]], ["GHSA-crab-demo-0101"])
        self.assertEqual(first["bom-ref"], "crab-" + by_rule(self.report, "trivy", "CVE-2099-0101")["fingerprint"])
        properties = {p["name"]: p["value"] for p in first["properties"]}
        group = self.group_of("CVE-2099-0101")
        self.assertEqual(properties["crab:group"], group["id"])
        self.assertEqual(properties["crab:observations"], ",".join(group["observations"]))
        self.assertEqual(first["affects"], [{"ref": "pkg:npm/crab-demo-pair@1.2.3",
                                             "versions": [{"version": "1.2.3", "status": "affected"}]}])
        self.assertEqual(first["recommendation"], "Upgrade crab-demo-pair to 1.2.4.")
        self.assertEqual([r["id"] for r in vulnerabilities["CVE-2099-0102"]["references"]], ["GHSA-crab-demo-0102"])

    def test_vex_analysis_needs_every_member(self):
        members = self.group_of("CVE-2099-0101")["observations"]
        lead = "crab-" + by_rule(self.report, "trivy", "CVE-2099-0101")["fingerprint"]
        self.assertIn(lead.removeprefix("crab-"), members[:1])  # The partial case excepts the lead itself.
        for excepted, expected in ((members[:1], {"state": "in_triage"}),
                                   (members, {"state": "exploitable", "response": ["will_not_fix"],
                                              "detail": "Synthetic example: accepted for the test."})):
            with self.subTest(members=len(excepted)):
                path = self.exceptions(*excepted, name=f"vex-{len(excepted)}.json")
                document = json.loads(reports.render(reevaluate(self.report, exceptions=path), "vex"))
                vulnerability = next(v for v in document["vulnerabilities"] if v["id"] == "CVE-2099-0101")
                # Exceptions change the analysis, never which observation names the vulnerability.
                self.assertEqual(vulnerability["bom-ref"], lead)
                self.assertEqual(vulnerability["analysis"], expected)

    def test_vex_components_merge_only_qualifier_spellings(self):
        for qualifier, components in (("?source=PUBLIC_REGISTRY&vcs_url=git", 1), ("?arch=arm64", 2)):
            with self.subTest(qualifier=qualifier):
                report = copy.deepcopy(self.report)
                for finding in report["findings"]:
                    if finding["producer"] == "osv":
                        finding["package"]["purl"] = "pkg:npm/crab-demo-pair@1.2.3" + qualifier
                document = json.loads(reports.render(report, "vex"))
                self.assertEqual(len(document["components"]), components)
                self.assertEqual(len(document["vulnerabilities"]), 2)
                refs = {c["bom-ref"] for c in document["components"]}
                for vulnerability in document["vulnerabilities"]:
                    self.assertEqual(len(vulnerability["affects"]), components)
                    self.assertLessEqual({a["ref"] for a in vulnerability["affects"]}, refs)

    def test_sarif_and_code_quality_stay_per_observation(self):
        sarif = json.loads(reports.render(copy.deepcopy(self.report), "sarif"))
        self.assertEqual(sum(len(run["results"]) for run in sarif["runs"]), 5)
        quality = json.loads(reports.render(copy.deepcopy(self.report), "codequality"))
        self.assertEqual(len(quality), 5)

    def test_html_lists_group_leads_and_every_observation(self):
        page = reports.render(copy.deepcopy(self.report), "html").decode("utf-8")
        data = json.loads(re.search(r'<script type="application/json" id="crab-data">(.*?)</script>', page, re.S)[1])
        self.assertEqual(len(data["findings"]), 5)
        self.assertEqual(len(data["top"]), 2)
        self.assertEqual([data["findings"][i]["rule"] for i in data["top"]],
                         ["trivy/CVE-2099-0101", "trivy/CVE-2099-0102"])
        self.assertTrue(all(any(d.startswith("Correlated with: ") for d in view["details"])
                            for view in data["findings"]))
        self.assertEqual(data["counts"]["total"], 2)

    @unittest.skipUnless(HAS_DOCX, "python-docx is not installed")
    def test_docx_lists_group_leads_and_every_observation(self):
        import docx
        document = docx.Document(io.BytesIO(reports.render(copy.deepcopy(self.report), "docx")))
        top = next(t for t in document.tables if [c.text for c in t.rows[0].cells] == ["#", "Severity", "Risk",
                                                                                         "Area", "Signals"])
        self.assertEqual(len(top.rows) - 1, 2)
        details = [p for p in document.paragraphs if p.style.name == "Heading 3"]
        self.assertEqual(len(details), 5)
        cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
        self.assertEqual(sum(text == "Correlated with" for text in cells), 5)

    def test_canary_absent_from_every_format(self):
        path = self.save("report.json", self.report)
        outputs = [self.work / name for name in ("out.md", "out.html", "out.csv", "out.sarif", "out.vex.json",
                                                 "gl-code-quality-report.json", "out.json")]
        if HAS_DOCX:
            outputs.append(self.work / "out.docx")
        for template in ("technical", "executive"):
            with self.subTest(template=template):
                selected = [p for p in outputs if template == "technical" or p.suffix in (".md", ".html", ".docx")]
                run = cli("report", path, "--template", template, *[a for p in selected for a in ("--output", p)])
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertNotIn(CANARY, run.stdout + run.stderr)
                for output in selected:
                    data = output.read_bytes()
                    if output.suffix == ".docx":
                        with zipfile.ZipFile(io.BytesIO(data)) as archive:
                            data = b"".join(archive.read(name) for name in archive.namelist())
                    self.assertNotIn(CANARY.encode(), data, output.name)
        self.assertNotIn(CANARY, json.dumps(self.report))
        self.assertNotIn(CANARY, self.scan_run.stderr)


if __name__ == "__main__":
    unittest.main()
