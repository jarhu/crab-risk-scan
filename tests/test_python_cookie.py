import re
import unittest
import tempfile
from pathlib import Path

from crab_risk_scan.pipeline import scan


class PythonEncoding(unittest.TestCase):
    def test_invalid_cookie_is_partial_without_source(self):
        # Issue #142: an unknown declaration is partial coverage, and an error only when strict.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_bytes(b"# coding: SYNTHETIC_CANARY\n")
            result = scan(root)
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["parser_coverage"]["python"],
                             {"status": "partial", "targets": 1, "findings": 0, "reasons": ["SyntaxError"]})
            self.assertNotIn("SYNTHETIC_CANARY", str(result))
            strict = scan(root, strict=True)
            self.assertEqual(len(strict["errors"]), 1)
            self.assertEqual(strict["errors"][0]["path"], "app.py")
            self.assertRegex(strict["errors"][0]["reason"], re.compile(r"^SyntaxError(\.line-\d+)?$"))
            self.assertNotIn("SYNTHETIC_CANARY", str(strict))

    def test_latin1_cookie(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_bytes(b"# coding: latin-1\n# caf\xe9\nssl._create_unverified_context()")
            result = scan(root)
            self.assertEqual(result["errors"], [])
            self.assertEqual([hit["line"] for hit in result["findings"]], [3])
            self.assertNotIn("python", result["parser_coverage"])
