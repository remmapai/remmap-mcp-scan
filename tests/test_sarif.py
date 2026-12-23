import json
import unittest
from pathlib import Path

from remmap_mcp_scan.rules import RULES
from remmap_mcp_scan.sarif import SARIF_SCHEMA, SARIF_VERSION, to_sarif
from remmap_mcp_scan.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"


class TestSarifOutput(unittest.TestCase):
    def test_sarif_v210_structure_and_rules(self):
        result = scan_path(FIXTURES / "vulnerable")
        sarif = to_sarif(result)

        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], SARIF_VERSION)
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "remmap-mcp-scan")
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(rule_ids, set(RULES.keys()))

        results = run["results"]
        self.assertGreater(len(results), 0)
        for item in results:
            self.assertIn(item["ruleId"], rule_ids)
            self.assertIn(item["level"], ("error", "warning", "note"))
            self.assertTrue(item["message"]["text"])
            loc = item["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertTrue(item["partialFingerprints"]["primaryLocationLineHash"])

        # Verify JSON serializable
        encoded = json.dumps(sarif)
        self.assertIn("2.1.0", encoded)


if __name__ == "__main__":
    unittest.main()
