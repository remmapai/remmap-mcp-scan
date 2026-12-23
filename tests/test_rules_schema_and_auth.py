import unittest
from pathlib import Path

from remmap_mcp_scan.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"


class TestSchemaAndAuthRules(unittest.TestCase):
    def test_risky_schema_json(self):
        result = scan_path(FIXTURES / "vulnerable" / "risky_schema.json")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP010", rule_ids)
        self.assertIn("MCP011", rule_ids)
        self.assertIn("MCP012", rule_ids)
        self.assertIn("MCP013", rule_ids)
        self.assertIn("MCP014", rule_ids)

    def test_insecure_mcp_json(self):
        result = scan_path(FIXTURES / "vulnerable" / "insecure_mcp.json")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP020", rule_ids)
        self.assertIn("MCP021", rule_ids)
        self.assertIn("MCP013", rule_ids)

    def test_insecure_python_server(self):
        result = scan_path(FIXTURES / "vulnerable" / "insecure_server.py")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP002", rule_ids)
        self.assertIn("MCP003", rule_ids)
        self.assertIn("MCP010", rule_ids)
        self.assertIn("MCP020", rule_ids)
        self.assertIn("MCP021", rule_ids)
        self.assertIn("MCP022", rule_ids)
        self.assertIn("MCP023", rule_ids)

    def test_insecure_typescript_server(self):
        result = scan_path(FIXTURES / "vulnerable" / "insecure_server.ts")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertIn("MCP002", rule_ids)
        self.assertIn("MCP003", rule_ids)
        self.assertIn("MCP010", rule_ids)
        self.assertIn("MCP021", rule_ids)
        self.assertIn("MCP022", rule_ids)
        self.assertIn("MCP023", rule_ids)


if __name__ == "__main__":
    unittest.main()
