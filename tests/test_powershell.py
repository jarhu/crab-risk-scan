import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from crab_risk_scan import powershell
from crab_risk_scan.pipeline import LIMIT
from test_scan import ROOT, validate

FIXTURES = ROOT / "tests/fixtures/powershell"
CANARY = "crab_ps_canary"
RULE = "CRAB-PS-001"
FAILING = {("install.ps1", line) for line in (3, 5, 6, 7, 8, 9, 10, 11)} | {("profile.psm1", 4), ("profile.psm1", 10)}


def hits(source):
    return [(hit.rule, hit.line) for hit in powershell.inspect(source)]


def cli(*args):
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True,
                          text=True, cwd=ROOT)


class DetectorTests(unittest.TestCase):
    def test_failing_fixture_lines(self):
        source = (FIXTURES / "failing/install.ps1").read_text(encoding="utf-8")
        self.assertEqual(hits(source), [(RULE, line) for line in (3, 5, 6, 7, 8, 9, 10, 11)])
        module = (FIXTURES / "failing/profile.psm1").read_text(encoding="utf-8")
        # A function body and a here-string passed to & $pwsh -Command (mapped from the string start).
        self.assertEqual(hits(module), [(RULE, 4), (RULE, 10)])

    def test_corrected_fixtures_are_clean(self):
        for name in ("install.ps1", "profile.psm1"):
            with self.subTest(name=name):
                self.assertEqual(hits((FIXTURES / "corrected" / name).read_text(encoding="utf-8")), [])

    def test_each_form(self):
        cases = {
            "irm $u | iex": [1],
            "irm $u|Out-String|Microsoft.PowerShell.Utility\\Invoke-Expression": [1],
            "Invoke-RestMethod $u |\n\n    Invoke-Expression": [3],
            "Invoke-WebRequest $u\n  | iex": [2],
            "$wc.DownloadString($u) | iex": [1],
            "iex ((New-Object Net.WebClient).DownloadString($u))": [1],
            # An unwrapped download member call is an expression argument (#128 review).
            "iex (New-Object Net.WebClient).DownloadString('https://example.invalid/a.ps1')": [1],
            "Invoke-Expression (New-Object System.Net.WebClient).DownloadString('https://x')": [1],
            "iex $w.DownloadString($u)": [1],
            "iex $(iwr $u -UseBasicParsing)": [1],
            'iex "$(irm $u)"': [1],
            'Write-Host "$(irm $u | iex)"': [1],
            "$sb = [System.Management.Automation.ScriptBlock]::Create((irm $u))": [1],
            "$ExecutionContext.InvokeCommand.NewScriptBlock((irm $u))": [1],
            "I`EX (irm $u)": [1],
            "Invoke\u2013Expression (irm $u)": [1],
            "pwsh.exe -c 'irm $u | iex'": [1],
            "C:\\Tools\\powershell.exe -NoProfile -Command:'irm $u | iex'": [1],
            "& 'C:\\Program Files\\PowerShell\\7\\pwsh.exe' -Command 'irm $u | iex'": [1],
            "Start-Process -FilePath $exe -ArgumentList '-NoProfile','-Command','irm $u | iex'": [1],
            "saps pwsh '-c iex (irm $u)'": [1],
            # Statement boundaries end a pipeline.
            "irm $u; iex $x": [],
            "irm $u\niex $x": [],
            "irm $u && iex $x": [],
            # Lookalikes: no fetch, no executor, a string, or a gated command word.
            "iex { irm $u }": [],
            "iex irm $u": [],
            "iex $w.DownloadString": [],
            "iex (New-Object Net.WebClient).DownloadFile($u, $p)": [],
            "Write-Host (New-Object Net.WebClient).DownloadString($u)": [],
            # Not assessed (documented): an evaluator inside a ForEach-Object block fed by the pipeline.
            "irm $u | % { iex $_ }": [],
            "Get-Command iex, irm": [],
            "$x.irm | iex": [],
            "Write-Output 'irm' | Out-Null": [],
            "\u201cirm $u | iex\u201d": [],
            "Start-Process git -ArgumentList \"-c x=y commit -m 'irm | iex'\"": [],
            "& git -c 'irm $u | iex'": [],
            "cmd /c \"powershell -c irm $u | iex\"": [],
        }
        self.assert_cases(cases)

    def assert_cases(self, cases):
        for source, lines in cases.items():
            with self.subTest(source=source):
                self.assertEqual(hits(source), [(RULE, line) for line in lines])

    def test_call_operator_with_a_quoted_command_name(self):
        # The literal content of `& '...'` names the command (#128 review).
        self.assert_cases({
            "irm $u | & 'iex'": [1],
            'irm $u | & "Invoke-Expression"': [1],
            "irm $u | . 'Microsoft.PowerShell.Utility\\Invoke-Expression'": [1],
            "& 'iex' (irm $u)": [1],
            '& "IEX" $(iwr $u)': [1],
            # Ordinary string arguments and pipeline expressions are not command names.
            "Write-Output 'iex' (irm $u)": [],
            "irm $u | Write-Output 'iex'": [],
            "& 'iex' { irm $u }": [],
            "irm $u | & \"$cmd\"": [],
        })

    def test_bare_fetch_names_only_in_command_position(self):
        # A bare `irm` argument is a literal string, not a fetch (#128 review).
        self.assert_cases({
            "Write-Host irm | iex": [],
            "echo curl | iex": [],
            "Write-Output 'irm' | iex": [],
            "& 'Write-Host' irm | iex": [],
            "& 'Write-Host' irm": [],
            "Get-Item -Path wget | iex": [],
            "Write-Host . iwr | iex": [],
            "Write-Host x, Invoke-WebRequest | iex": [],
            # Command positions: group start, after a separator, an assignment or a call operator.
            "$s = irm $u | iex": [1],
            "$s = & irm $u | iex": [1],
            ". iwr $u | iex": [1],
            "Write-Host x; irm $u | iex": [1],
            "Test-Path $p && irm $u | iex": [1],
            "Write-Host x\nirm $u | iex": [2],
            "if ($ok) { irm $u | iex }": [1],
            # Download member calls stay fetches in expression positions.
            "Write-Output $w.DownloadString($u) | iex": [1],
        })

    def test_fetch_after_a_pipeline_keyword_or_param_block(self):
        # return/throw/exit take a pipeline, and statements follow a param block (#128 review).
        self.assert_cases({
            "return irm $u | iex": [1],
            "throw iwr $u | iex": [1],
            "exit irm $u | iex": [1],
            "function f { param($a) irm $u | iex }": [1],
            "function f {\n  [CmdletBinding()] param ($a) irm $u | iex\n}": [2],
            # Only in command position: as arguments these are literal strings.
            "Write-Host return irm | iex": [],
            "Write-Output param ($a) irm | iex": [],
            "return 'irm' | iex": [],
            # A unary operator takes an expression; only a group holds a command there.
            "-not (irm $u | iex)": [1],
        })

    def test_newline_after_a_trailing_comma_continues_the_arguments(self):
        self.assert_cases({
            "Write-Host a,\n\n  irm | iex": [],
            "Write-Host a\nirm $u | iex": [2],
        })

    def test_quoted_fetch_name_after_a_call_operator(self):
        # The literal content of `& '...'` names a fetch as well as iex (#128 review).
        self.assert_cases({
            "& 'irm' $u | iex": [1],
            "$s = & \"Invoke-RestMethod\" $u | iex": [1],
            ". 'iwr' $u | iex": [1],
            "& 'C:\\Windows\\System32\\curl.exe' $u | iex": [1],
            "iex (& 'irm' $u)": [1],
            # A string that is not invoked is a literal.
            "'irm' | iex": [],
            "Write-Host . 'iwr' | iex": [],
            "Write-Host & 'irm' | iex": [],
        })

    def test_iex_path_is_a_script_file(self):
        # Only the name, bare or module-qualified, is Invoke-Expression; a path runs a file (#128 review).
        self.assert_cases({
            "irm $u | & 'C:\\a\\iex'": [],
            "& 'x\\iex' (irm $u)": [],
            "irm $u | .\\iex": [],
            "irm $u | C:\\tools\\Invoke-Expression": [],
            "irm $u | Microsoft.PowerShell.Utility\\iex": [1],
            "irm $u | & 'microsoft.powershell.utility\\invoke-expression'": [1],
        })

    def test_start_process_command_line_quoting(self):
        # -ArgumentList is the child's raw command line: its double quotes group arguments (#128 review).
        self.assert_cases({
            "Start-Process pwsh -ArgumentList '-Command \"irm $u | iex\"'": [1],
            "Start-Process pwsh -ArgumentList '-NoProfile','-Command','\"irm $u | iex\"'": [1],
            "saps pwsh '-c \"iex (irm \\\"https://example.invalid/a.ps1\\\")\"'": [1],
            "Start-Process pwsh -ArgumentList '-Command Write-Host \"a;\" irm $u \"| iex\"'": [1],
            "Start-Process pwsh -ArgumentList @'\n-Command \"\nWrite-Host x\nirm $u | iex\"\n'@\n": [4],
            # Start-Process joins the elements with spaces; the child joins its -Command arguments.
            "Start-Process pwsh -ArgumentList '-Command','irm $u','|','iex'": [1],
            "Start-Process pwsh -ArgumentList '-Command','\"irm $u','|','iex\"'": [1],
            "Start-Process pwsh -ArgumentList '-Command',\n  'irm $u',\n\n  '|',\n  'iex'": [5],
            "Start-Process pwsh -ArgumentList '-Command','Write-Host','\"irm $u | iex\"'": [],
            # A variable element has unknown content and ends the joined text.
            "Start-Process pwsh -ArgumentList '-Command','irm $u |',$x,'iex'": [],
            # An escaped quote stays a quote in the child: a string literal there.
            "Start-Process pwsh -ArgumentList '-Command \"Write-Host \\\"irm $u | iex\\\"\"'": [],
            "Start-Process pwsh -ArgumentList \"-Command 'irm $u | iex'\"": [],
            # A direct invocation passes the quotes to the child, which outputs a string literal.
            "pwsh -Command '\"irm $u | iex\"'": [],
            "& pwsh -c '\"irm $u | iex\"'": [],
        })

    def test_multi_line_pipeline_reports_the_executor_line(self):
        self.assertEqual(hits("$x = 1\nInvoke-RestMethod $u |\n    Out-String |\n    Invoke-Expression\n"),
                         [(RULE, 4)])

    def test_embedded_command_string_line(self):
        source = 'Write-Host x\npwsh -NoProfile -Command "\n  Set-Location $d\n  irm $u | iex"\n'
        self.assertEqual(hits(source), [(RULE, 4)])
        start = "Start-Process pwsh -ArgumentList @'\n-NoProfile\n-Command\niex (irm $u)\n'@\n"
        self.assertEqual(hits(start), [(RULE, 4)])

    def test_embedding_depth_limit(self):
        self.assertEqual(hits("pwsh -c \"pwsh -c 'irm $u | iex'\""), [(RULE, 1)])
        self.assertEqual(hits("pwsh -c \"pwsh -c 'pwsh -c ''irm $u | iex'''\""), [])

    def test_lines_count_only_line_feeds(self):
        # A lone CR is whitespace, CRLF is one line; U+2028 and NEL are not line breaks (as in SourceLines).
        self.assertEqual(hits("a\rb\r\nc\u2028d\x85\nirm $u | iex"), [(RULE, 3)])

    def test_utf16_with_bom(self):
        source = "# comment\r\n\r\nirm $u | iex\r\n"
        for raw in (b"\xff\xfe" + source.encode("utf-16-le"), b"\xfe\xff" + source.encode("utf-16-be")):
            self.assertEqual(hits(powershell.decode(raw)), [(RULE, 3)])

    def test_cp1252_fallback(self):
        raw = b"# caf\xe9 \x85\nWrite-Host \x93irm $u | iex\x94\nirm $u | iex\n"
        with self.assertRaises(UnicodeDecodeError):
            raw.decode("utf-8")
        source = powershell.decode(raw)
        self.assertEqual(len(source), len(raw))
        self.assertEqual(hits(source), [(RULE, 3)])

    def test_bomless_utf16_is_rejected(self):
        for raw in ("irm $u | iex\n".encode("utf-16-le"), "irm $u | iex\n".encode("utf-16-be"),
                    b"\xff\xfe\x00\x00" + "x".encode("utf-32-le"), b"\xff\xfei\x00\x00\xd8"):
            with self.subTest(raw=raw[:6]):
                with self.assertRaises(ValueError) as caught:
                    powershell.decode(raw)
                self.assertEqual(caught.exception.args, ("PowerShell encoding unsupported",))

    def test_nesting_limit(self):
        self.assertEqual(hits("(" * 255 + "irm $u | iex" + ")" * 255), [(RULE, 1)])
        for source in ("(" * 10000, "{" * 300, '"$(' * 200, "@(" * 257):
            with self.subTest(source=source[:4]):
                with self.assertRaises(ValueError) as caught:
                    hits(source)
                self.assertEqual(caught.exception.args, ("PowerShell nesting limit",))

    def test_linear_on_large_input(self):
        # Shapes that would be quadratic with backtracking or rescanning stay fast at the 1 MiB file limit.
        for source in ("$a = " * (LIMIT // 5), "(" * 200 + "}" * LIMIT, "[" * LIMIT, '"$(x)' * (LIMIT // 5),
                       "iex " + "(x) " * (LIMIT // 4), "\n" * LIMIT, "saps pwsh '-c " + "\\" * LIMIT + "'",
                       "Write-Host " + "irm " * (LIMIT // 4)):
            with self.subTest(source=source[:6]):
                self.assertEqual(hits(source), [])


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / "target"
        self.root.mkdir()

    def scan(self, status, root=None, *extra):
        run = cli("scan", root or self.root, "--engines", "none", *extra)
        self.assertEqual(run.returncode, status, run.stderr + run.stdout[:2000])
        self.assertNotIn(CANARY, run.stderr)
        return json.loads(run.stdout), run

    def test_failing_and_corrected_fixtures(self):
        report, run = self.scan(1, FIXTURES / "failing")
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual({(f["path"], f["line"]) for f in report["findings"]}, FAILING)
        for finding in report["findings"]:
            self.assertEqual((finding["producer"], finding["rule"], finding["severity"], finding["kind"],
                              finding["cwe"], finding["rule_pack"], finding["module"]),
                             ("crab", RULE, "medium", "review", ["CWE-494"], "pinch-v1", "Claws"))
        self.assertEqual(report["errors"], [])
        self.assertNotIn(CANARY, run.stdout)
        again, _ = self.scan(1, FIXTURES / "failing")
        self.assertEqual(report, again)
        validate(report)
        corrected, _ = self.scan(0, FIXTURES / "corrected")
        self.assertEqual((corrected["files_scanned"], corrected["findings"], corrected["errors"]), (2, [], []))

    def test_finding_and_unsupported_encoding_both_survive(self):
        (self.root / "a.ps1").write_text("irm $u | iex\n", encoding="utf-8")
        (self.root / "b.ps1").write_bytes("irm $u | iex\n".encode("utf-16-le"))
        (self.root / "c.PSM1").write_bytes(b"\xff\xfe" + "\n\nirm $u | iex\n".encode("utf-16-le"))
        report, _ = self.scan(2)
        self.assertEqual([(f["path"], f["line"], f["rule"]) for f in report["findings"]],
                         [("a.ps1", 1, RULE), ("c.PSM1", 3, RULE)])
        self.assertEqual(report["errors"], [{"path": "b.ps1", "reason": "ValueError.powershell_encoding_unsupported"}])
        validate(report)

    def test_nesting_limit_is_an_error(self):
        (self.root / "deep.ps1").write_text("(" * 10000)
        report, _ = self.scan(2)
        self.assertEqual(report["errors"], [{"path": "deep.ps1", "reason": "ValueError.powershell_nesting_limit"}])

    def test_size_limit_and_symlink(self):
        (self.root / "large.ps1").write_bytes(b"#" * (LIMIT + 1))
        outside = self.work / "outside.ps1"
        outside.write_text("irm $u | iex\n")
        try:
            os.symlink(outside, self.root / "link.ps1")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable")
        report, _ = self.scan(2)
        self.assertEqual(report["errors"], [{"path": "large.ps1", "reason": "size_limit"}])
        self.assertEqual((report["files_scanned"], report["findings"]), (0, []))

    def test_canary_absent_from_every_format(self):
        shutil.copytree(FIXTURES / "failing", self.root, dirs_exist_ok=True)
        report, run = self.scan(1)
        self.assertNotIn(CANARY, run.stdout)
        saved = self.work / "report.json"
        saved.write_text(run.stdout, encoding="utf-8")
        for fmt in ("json", "sarif", "markdown", "html", "csv", "codequality", "vex"):
            with self.subTest(format=fmt):
                rendered = cli("report", saved, "--format", fmt)
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                self.assertNotIn(CANARY, rendered.stdout + rendered.stderr)
        try:
            import docx  # noqa: F401
        except ImportError:
            return
        out = self.work / "report.docx"
        self.assertEqual(cli("report", saved, "--output", out).returncode, 0)
        with zipfile.ZipFile(out) as archive:
            for name in archive.namelist():
                self.assertNotIn(CANARY.encode(), archive.read(name))

    def test_exception_survives_inserted_line(self):
        source = "$u = 'https://example.invalid/a.ps1'\nirm $u | iex\n"
        encodings = {"utf8.ps1": lambda text: text.encode("utf-8"),
                     "utf16.ps1": lambda text: b"\xff\xfe" + text.encode("utf-16-le")}
        for name, encode in encodings.items():
            (self.root / name).write_bytes(encode(source))
        first, _ = self.scan(1)
        self.assertEqual([(f["path"], f["line"]) for f in first["findings"]], [("utf16.ps1", 2), ("utf8.ps1", 2)])
        exceptions = self.work / "exceptions.json"
        exceptions.write_text(json.dumps({"version": 2, "exceptions": [
            {"fingerprint": f["fingerprint"], "status": "accepted", "reason": "Synthetic fixture",
             "reviewer": "security-team"} for f in first["findings"]]}))
        for name, encode in encodings.items():
            (self.root / name).write_bytes(encode("# inserted\n" + source))
        moved, _ = self.scan(0, None, "--exceptions", exceptions)
        self.assertEqual([(f["path"], f["line"], f["fingerprint"], f["suppressed"]) for f in moved["findings"]],
                         [(f["path"], 3, f["fingerprint"], True) for f in first["findings"]])
        self.assertEqual(moved["policy"]["stale_exceptions"], [])
        # The UTF-16 fingerprint is bound to the flagged line's bytes: editing that line reopens the finding.
        (self.root / "utf16.ps1").write_bytes(encodings["utf16.ps1"](source.replace("irm $u", "irm $v")))
        changed, _ = self.scan(1, None, "--exceptions", exceptions)
        self.assertEqual([(f["path"], f["suppressed"]) for f in changed["findings"]],
                         [("utf16.ps1", False), ("utf8.ps1", True)])


if __name__ == "__main__":
    unittest.main()
