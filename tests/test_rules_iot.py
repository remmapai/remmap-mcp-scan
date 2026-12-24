import unittest
from pathlib import Path

from remmap_mcp_scan.iot_rules import is_physical_actuation, is_read_only_named
from remmap_mcp_scan.models import Severity
from remmap_mcp_scan.parsers import ExtractedTool, parse_file
from remmap_mcp_scan.rules import RULES
from remmap_mcp_scan.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"
IOT = FIXTURES / "iot"


def _by_tool(result):
    out = {}
    for f in result.findings:
        out.setdefault(f.tool_name, set()).add(f.rule_id)
    return out


class TestIotRuleRegistry(unittest.TestCase):
    def test_iot_rules_registered(self):
        for rid in ("MCP040", "MCP041", "MCP042"):
            self.assertIn(rid, RULES)
            self.assertEqual(RULES[rid].category, "iot-safety")


class TestVulnerableIotFixtures(unittest.TestCase):
    def setUp(self):
        self.result = scan_path(IOT / "vulnerable_iot_tools.json")
        self.tools = _by_tool(self.result)

    def test_home_assistant_unlock_missing_annotations_confirmation_and_scope(self):
        self.assertEqual(self.tools["ha_unlock_lock"], {"MCP040", "MCP041", "MCP042"})

    def test_false_read_only_hint_on_garage_door_is_high(self):
        hits = [f for f in self.result.findings if f.tool_name == "ha_open_garage_door" and f.rule_id == "MCP040"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, Severity.HIGH)
        self.assertIn("readOnlyHint=true", hits[0].message)
        self.assertIn("MCP042", self.tools["ha_open_garage_door"])

    def test_thermostat_unbounded_setpoint_and_missing_confirmation(self):
        hits = [f for f in self.result.findings if f.tool_name == "ha_set_thermostat_temperature"]
        self.assertEqual({f.rule_id for f in hits}, {"MCP041"})
        checks = {f.metadata.get("check") for f in hits}
        self.assertEqual(checks, {"missing_confirmation", "unbounded_setpoint"})

    def test_mqtt_publish_and_wildcard_subscription(self):
        self.assertEqual(self.tools["mqtt_publish"], {"MCP040", "MCP041", "MCP042"})
        self.assertEqual(self.tools["mqtt_subscribe"], {"MCP042"})

    def test_modbus_and_opcua_writes(self):
        self.assertIn("MCP042", self.tools["modbus_write_coil"])
        self.assertIn("MCP041", self.tools["modbus_write_coil"])
        self.assertNotIn("MCP040", self.tools["modbus_write_coil"])
        self.assertEqual(self.tools["opcua_write_node"], {"MCP040", "MCP041", "MCP042"})

    def test_home_assistant_call_service_and_relay_scope(self):
        self.assertEqual(self.tools["ha_call_service"], {"MCP040", "MCP041", "MCP042"})
        self.assertIn("MCP042", self.tools["relay_switch"])

    def test_yaml_manifest_valve_and_bounded_motor(self):
        tools = _by_tool(scan_path(IOT / "vulnerable_iot_manifest.yaml"))
        self.assertEqual(tools["open_valve"], {"MCP040", "MCP041"})
        self.assertNotIn("set_motor_speed", tools)

    def test_python_source_iot_tools(self):
        artifact = parse_file(IOT / "iot_server.py")
        heater = next(t for t in artifact.tools if t.name == "set_heater_temperature")
        self.assertEqual(heater.annotations, {"readOnlyHint": False, "destructiveHint": True})
        tools = _by_tool(scan_path(IOT / "iot_server.py"))
        self.assertEqual(tools["unlock_front_door"], {"MCP040", "MCP041"})
        self.assertNotIn("set_heater_temperature", tools)
        self.assertNotIn("get_thermostat_status", tools)


class TestCleanIotFixtures(unittest.TestCase):
    def test_clean_iot_tools_have_zero_findings(self):
        result = scan_path(IOT / "clean_iot_tools.json")
        self.assertEqual(result.tools_inspected, 8)
        self.assertEqual(result.findings, [], [f.to_dict() for f in result.findings])

    def test_existing_clean_fixtures_still_zero(self):
        result = scan_path(FIXTURES / "clean")
        self.assertEqual(result.findings, [])

    def test_read_only_iot_names_are_not_actuation(self):
        for name in ("ha_get_lock_state", "list_garage_doors", "read_thermostat", "mqtt_subscribe"):
            tool = ExtractedTool(name=name, description="Reads device state.")
            self.assertTrue(is_read_only_named(tool), name)
            self.assertFalse(is_physical_actuation(tool), name)

    def test_non_iot_tools_are_ignored(self):
        tool = ExtractedTool(name="set_timezone", description="Set the timezone for reports.")
        self.assertFalse(is_physical_actuation(tool))

    def test_unknown_schema_source_tools_skip_schema_checks(self):
        tool = ExtractedTool(
            name="unlock_door",
            description="Unlock the door.",
            source_kind="typescript",
            schema_known=False,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
        from remmap_mcp_scan.iot_rules import scan_iot_tool
        from remmap_mcp_scan.scanner import _make_finding

        self.assertEqual(scan_iot_tool(tool, "x.ts", _make_finding), [])


if __name__ == "__main__":
    unittest.main()
