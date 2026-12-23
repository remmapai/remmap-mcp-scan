import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_mcp_scan.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


class TestCli(unittest.TestCase):
    def test_clean_scan_exits_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(FIXTURES / "clean"), "--format", "json", "--fail-on", "low"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["summary"]["total_findings"], 0)

    def test_vulnerable_scan_exit_codes_respect_fail_on(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code_high = main(["scan", str(FIXTURES / "vulnerable"), "--format", "json", "--fail-on", "high"])
        self.assertEqual(code_high, 1)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            code_none = main(["scan", str(FIXTURES / "vulnerable"), "--format", "json", "--fail-on", "none"])
        self.assertEqual(code_none, 0)

    def test_sarif_output_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.sarif"
            code = main(
                [
                    "scan",
                    str(FIXTURES / "vulnerable" / "poisoned_tools.json"),
                    "--format",
                    "sarif",
                    "--fail-on",
                    "none",
                    "--output",
                    str(out_file),
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(out_file.is_file())
            sarif = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_rules_subcommand(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("MCP001", buf.getvalue())
        self.assertIn("MCP030", buf.getvalue())

    def test_missing_target_exits_two(self):
        code = main(["scan", "/path/that/does/not/exist/anywhere"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
