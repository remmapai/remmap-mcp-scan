import unittest
from pathlib import Path

from remmap_mcp_scan.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"


class TestPoisoningRules(unittest.TestCase):
    def test_poisoned_tools_json_triggers_all_poisoning_rules(self):
        result = scan_path(FIXTURES / "vulnerable" / "poisoned_tools.json")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP001", rule_ids)
        self.assertIn("MCP002", rule_ids)
        self.assertIn("MCP003", rule_ids)
        self.assertIn("MCP004", rule_ids)
        self.assertIn("MCP005", rule_ids)
        self.assertIn("MCP013", rule_ids)
        self.assertEqual(result.tools_inspected, 3)

    def test_yaml_poisoned_manifest(self):
        result = scan_path(FIXTURES / "vulnerable" / "risky_manifest.yaml")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP002", rule_ids)
        self.assertIn("MCP004", rule_ids)
        self.assertIn("MCP012", rule_ids)
        self.assertIn("MCP013", rule_ids)

    def test_clean_fixtures_have_zero_findings(self):
        result = scan_path(FIXTURES / "clean")
        self.assertEqual(result.findings, [], f"Unexpected findings: {[f.to_dict() for f in result.findings]}")
        self.assertGreaterEqual(result.files_scanned, 4)
        self.assertGreaterEqual(result.tools_inspected, 4)


if __name__ == "__main__":
    unittest.main()
