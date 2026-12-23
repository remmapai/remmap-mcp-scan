import unittest
from pathlib import Path

from remmap_mcp_scan.models import Severity
from remmap_mcp_scan.scanner import scan_path
from remmap_mcp_scan.threat_feed import load_threat_feed

FIXTURES = Path(__file__).parent / "fixtures"


class TestThreatFeed(unittest.TestCase):
    def test_offline_threat_feed_matches_vulnerable_package(self):
        feed_path = str(FIXTURES / "threat_feed_sample.json")
        result = scan_path(FIXTURES / "vulnerable" / "insecure_mcp.json", threat_feed=feed_path)
        self.assertEqual(result.threat_feed_advisories, 1)
        tf_findings = [f for f in result.findings if f.rule_id == "MCP030"]
        self.assertEqual(len(tf_findings), 1)
        self.assertEqual(tf_findings[0].severity, Severity.CRITICAL)
        self.assertEqual(tf_findings[0].metadata.get("advisory_id"), "CVE-2026-99999")

    def test_offline_threat_feed_clean_package_no_match(self):
        feed_path = str(FIXTURES / "threat_feed_sample.json")
        result = scan_path(FIXTURES / "clean" / "clean_mcp.json", threat_feed=feed_path)
        tf_findings = [f for f in result.findings if f.rule_id == "MCP030"]
        self.assertEqual(tf_findings, [])

    def test_ssrf_guard_blocks_http_and_private_ips(self):
        for bad_url in (
            "http://remmap.com/threats.json",
            "https://127.0.0.1/threats.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/threats.json",
            "https://localhost/threats.json",
        ):
            advisories, warning = load_threat_feed(bad_url)
            self.assertEqual(advisories, [])
            self.assertIsNotNone(warning)
            self.assertIn("SSRF guard", warning)

    def test_missing_local_feed_falls_back_cleanly(self):
        advisories, warning = load_threat_feed("/nonexistent/path/threats.json")
        self.assertEqual(advisories, [])
        self.assertIsNotNone(warning)
        self.assertIn("not found", warning)


if __name__ == "__main__":
    unittest.main()
