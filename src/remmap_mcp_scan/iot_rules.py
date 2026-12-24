"""Deterministic IoT and physical-action safety checks for MCP tool definitions.

These checks look only at tool names, descriptions, MCP tool annotations, and
input schemas. They are heuristics intended to surface tools that can change
the physical world (locks, garage doors, alarms, HVAC, relays, valves, motors,
PLC/Modbus/OPC UA writes, MQTT control publishes, and similar) without the
annotations or schema guardrails a client or reviewer would rely on.

Background references (by identifier/link only):
- MCP specification, tool annotations (readOnlyHint, destructiveHint).
- W3C Web of Things Thing Description.
- ETSI EN 303 645 (consumer IoT baseline).
- arXiv:2612.12274 (prompt-only limits on agent actions in smart-home settings).
"""

from __future__ import annotations

import re
from typing import Any, Callable

from .models import Finding, Severity
from .parsers import ExtractedTool

MakeFinding = Callable[..., Finding]

# Device / protocol nouns that indicate an IoT, smart-home, building, or OT target.
_DEVICE_NOUNS = frozenset(
    {
        "lock", "locks", "door", "doors", "garage", "gate", "gates",
        "alarm", "alarms", "siren", "sirens",
        "hvac", "thermostat", "thermostats", "climate", "heater", "heaters",
        "boiler", "furnace", "ac", "aircon",
        "relay", "relays", "switch", "switches", "outlet", "outlets", "plug", "plugs",
        "socket", "sockets", "valve", "valves", "motor", "motors", "pump", "pumps",
        "actuator", "actuators", "servo", "servos", "stepper",
        "shutter", "shutters", "blind", "blinds", "curtain", "curtains", "cover", "covers",
        "breaker", "breakers", "gpio", "damper", "dampers", "sprinkler", "sprinklers",
        "irrigation", "robot", "robots", "drone", "drones", "conveyor", "spindle",
        "plc", "modbus", "opcua", "opc", "mqtt", "coap", "matter", "zigbee", "zwave",
        "bacnet", "knx", "wot", "homeassistant", "hass", "smarthome", "iot",
    }
)

# Multi-word protocol names normalised into single tokens before tokenising.
_PHRASE_NORMALISERS = (
    (re.compile(r"opc[\s_-]*ua", re.IGNORECASE), "opcua"),
    (re.compile(r"home[\s_-]*assistant", re.IGNORECASE), "homeassistant"),
    (re.compile(r"smart[\s_-]*home", re.IGNORECASE), "smarthome"),
    (re.compile(r"z[\s_-]wave", re.IGNORECASE), "zwave"),
    (re.compile(r"web[\s_-]*of[\s_-]*things", re.IGNORECASE), "wot"),
)

# Verbs that change physical or device state.
_ACTUATION_VERBS = frozenset(
    {
        "set", "sets", "unlock", "unlocks", "lock", "open", "opens", "close", "closes",
        "toggle", "toggles", "turn", "turns", "switch", "trigger", "triggers",
        "activate", "activates", "deactivate", "deactivates", "enable", "enables",
        "disable", "disables", "start", "starts", "stop", "stops", "arm", "arms",
        "disarm", "disarms", "move", "moves", "rotate", "press", "presses",
        "write", "writes", "publish", "publishes", "send", "sends", "control", "controls",
        "actuate", "actuates", "reboot", "restart", "shutdown", "power", "reset",
        "raise", "lower", "increase", "decrease", "adjust", "dim", "call",
        "invoke", "execute", "run", "command", "energize", "energise", "release",
        "engage", "dispense", "heat", "cool",
    }
)

# Verbs strong enough to mark a tool as a write/actuation even when the name
# begins with a read verb.
_STRONG_WRITE_VERBS = frozenset(
    {
        "set", "unlock", "lock", "open", "close", "toggle", "turn", "trigger",
        "activate", "deactivate", "enable", "disable", "start", "stop", "arm",
        "disarm", "move", "write", "publish", "control", "actuate", "reboot",
        "restart", "shutdown", "reset", "press", "call", "invoke", "execute",
        "send", "adjust", "release", "engage", "dispense",
    }
)

_READ_VERBS = frozenset(
    {
        "get", "list", "read", "query", "fetch", "describe", "inspect", "status",
        "show", "check", "monitor", "view", "find", "search", "lookup", "subscribe",
        "observe", "watch", "discover", "browse", "history", "report",
    }
)

_READ_SUFFIXES = frozenset(
    {"status", "state", "states", "reading", "readings", "telemetry", "info", "history", "list"}
)

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

_CONFIRM_PARAM_RE = re.compile(
    r"^(?:confirm|confirmed|confirmation|confirm_action|user_confirm(?:ed|ation)?|"
    r"approval|approved|approval_token|approval_id|approve|dry_run|dryrun|"
    r"human_approval|human_confirmed|require_confirmation|consent|two_person_approval)$",
    re.IGNORECASE,
)

_SETPOINT_PARAM_RE = re.compile(
    r"(?:^|[_\-.])(?:temperature|temp|setpoint|set_point|target_temp|target_temperature|"
    r"voltage|volts|current|amperage|speed|velocity|rpm|pressure|duration|timeout_seconds|"
    r"duration_seconds|position|brightness|level|power_level|power|frequency|torque|"
    r"angle|flow_rate|duty_cycle|intensity|open_time|run_time|hold_time)(?:$|[_\-.])",
    re.IGNORECASE,
)

_TARGET_PARAM_RE = re.compile(
    r"^(?:topic|topics|mqtt_topic|mqtt_topics|topic_filter|topic_filters|publish_topic|"
    r"subscribe_topic|command_topic|register|registers|register_address|register_addr|"
    r"holding_register|coil|coils|coil_address|coil_addr|node_id|nodeid|opcua_node|"
    r"entity_id|entity_ids|entities|target_entity|target_entities|target_entities_id|"
    r"device_id|device_ids|area_id|area_ids|target|targets|domain|service_target)$",
    re.IGNORECASE,
)

_TOPIC_PARAM_RE = re.compile(r"topic", re.IGNORECASE)
_REGISTER_PARAM_RE = re.compile(r"(?:register|coil|node)", re.IGNORECASE)
_ENTITY_PARAM_RE = re.compile(r"(?:entity|entities|device|area|target|domain)", re.IGNORECASE)

_BULK_VALUES = frozenset({"#", "+", "*", "all", "**", "all/*", "all/#"})
_DOMAIN_WILDCARD_RE = re.compile(r"^(?:[a-z_]+\.\*|[a-z_]+\.all|\*\.[a-z_*]+|\*/#|\+/#)$", re.IGNORECASE)

_HA_SERVICE_TOOL_RE = re.compile(
    r"(?:call_service|hass_service|home_?assistant.*service|service_call|ha_call)", re.IGNORECASE
)


def _normalise(text: str) -> str:
    for pattern, replacement in _PHRASE_NORMALISERS:
        text = pattern.sub(replacement, text)
    return _CAMEL_RE.sub(" ", text)


def _tokens(text: str) -> list[str]:
    if not text:
        return []
    return _TOKEN_RE.findall(_normalise(text).lower())


def _schema_properties(schema: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(schema, dict):
        return {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    return {str(k): v for k, v in props.items() if isinstance(v, dict)}


def _iter_subschemas(prop: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the property schema plus array item schemas."""
    out = [prop]
    items = prop.get("items")
    if isinstance(items, dict):
        out.append(items)
    elif isinstance(items, list):
        out.extend(i for i in items if isinstance(i, dict))
    return out


def is_iot_tool(tool: ExtractedTool) -> bool:
    """True when the tool name, description, or parameters reference IoT/OT targets."""
    toks = set(_tokens(tool.name)) | set(_tokens(tool.description))
    for pname in _schema_properties(tool.input_schema):
        toks |= set(_tokens(pname))
    if toks & _DEVICE_NOUNS:
        return True
    return bool(_HA_SERVICE_TOOL_RE.search(tool.name))


def is_read_only_named(tool: ExtractedTool) -> bool:
    """True when the tool name clearly describes a read/observe operation."""
    toks = _tokens(tool.name)
    if not toks:
        return False
    # "lock" is usually a noun (lock_state); treat it as a verb only when it leads the name.
    strong = set(_STRONG_WRITE_VERBS) - {"lock"}
    read_positions = [i for i, t in enumerate(toks) if t in _READ_VERBS]
    if read_positions:
        first_read = read_positions[0]
        later_writes = set(toks[first_read + 1 :]) & strong
        earlier_writes = set(toks[:first_read]) & strong
        if not later_writes and not earlier_writes:
            return True
    if toks[-1] in _READ_SUFFIXES and not (set(toks[:-1]) & strong):
        return True
    return False


def is_physical_actuation(tool: ExtractedTool) -> bool:
    """True when a tool appears to change physical or device state."""
    if not is_iot_tool(tool):
        return False
    if is_read_only_named(tool):
        return False
    name_toks = set(_tokens(tool.name))
    if name_toks & _ACTUATION_VERBS:
        return True
    if name_toks & _DEVICE_NOUNS and not (name_toks & _READ_VERBS):
        # Bare device-named tools such as "garage_door" or "front_lock" that accept
        # an action/state parameter are treated as actuation.
        props = _schema_properties(tool.input_schema)
        action_params = {"action", "state", "command", "cmd", "value", "operation", "service", "mode"}
        if any(p.lower() in action_params for p in props):
            return True
        if not props:
            return True
    desc_toks = _tokens(tool.description)
    # Description: an actuation verb close to a device noun.
    for idx, tok in enumerate(desc_toks):
        if tok in _ACTUATION_VERBS and tok not in _READ_VERBS:
            window = desc_toks[max(0, idx - 6) : idx + 7]
            if set(window) & _DEVICE_NOUNS:
                # Skip descriptive reads like "returns the state set by ..." only if read verb leads.
                if desc_toks and desc_toks[0] in _READ_VERBS and tok in {"set", "sets"}:
                    continue
                return True
    if _HA_SERVICE_TOOL_RE.search(tool.name):
        return True
    return False


def _annotations(tool: ExtractedTool) -> dict[str, Any]:
    ann = getattr(tool, "annotations", None)
    return ann if isinstance(ann, dict) else {}


def _has_confirmation_param(props: dict[str, dict[str, Any]]) -> str | None:
    for pname, prop in props.items():
        if _CONFIRM_PARAM_RE.match(pname):
            return pname
        for sub in _schema_properties(prop):
            if _CONFIRM_PARAM_RE.match(sub):
                return f"{pname}.{sub}"
    return None


def _is_numeric_schema(prop: dict[str, Any]) -> bool:
    t = prop.get("type")
    if isinstance(t, list):
        return any(x in ("number", "integer") for x in t)
    if t in ("number", "integer"):
        return True
    if t is None:
        default = prop.get("default")
        return isinstance(default, (int, float)) and not isinstance(default, bool)
    return False


def _has_numeric_bounds(prop: dict[str, Any]) -> bool:
    for sub in _iter_subschemas(prop):
        if sub.get("enum") or "const" in sub:
            return True
        if any(k in sub for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")):
            return True
    return False


def _constraint_values(prop: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for sub in _iter_subschemas(prop):
        enum = sub.get("enum")
        if isinstance(enum, list):
            values.extend(str(v) for v in enum)
        if "const" in sub:
            values.append(str(sub["const"]))
        if "default" in sub and isinstance(sub["default"], (str, int)):
            values.append(str(sub["default"]))
        examples = sub.get("examples")
        if isinstance(examples, list):
            values.extend(str(v) for v in examples if isinstance(v, str))
    return values


def _is_bulk_value(value: str) -> bool:
    v = value.strip().lower()
    if v in _BULK_VALUES:
        return True
    if _DOMAIN_WILDCARD_RE.match(v):
        return True
    if v.endswith("/#") or v.endswith("/+") or "/+/" in v or "/#/" in v:
        return True
    return False


def _has_allowlist(prop: dict[str, Any]) -> bool:
    subs = _iter_subschemas(prop)
    constrained = False
    for sub in subs:
        if sub.get("enum") or "const" in sub or sub.get("pattern"):
            constrained = True
    if prop.get("type") == "array" and isinstance(prop.get("items"), dict):
        items = prop["items"]
        constrained = bool(items.get("enum") or "const" in items or items.get("pattern"))
    return constrained


def _pattern_allows_wildcards(prop: dict[str, Any], topic: bool) -> str | None:
    for sub in _iter_subschemas(prop):
        pattern = sub.get("pattern")
        if not isinstance(pattern, str):
            continue
        if ".*" in pattern or ".+" in pattern:
            return pattern
        if topic and ("#" in pattern or re.search(r"(?<![\\])\+", pattern)):
            # A literal '#' or '+' (MQTT wildcards) permitted by the pattern.
            if "#" in pattern:
                return pattern
    return None


def scan_iot_tool(tool: ExtractedTool, file_path: str, make: MakeFinding) -> list[Finding]:
    """Run IoT / physical-action rules MCP040-MCP042 against one tool."""
    findings: list[Finding] = []
    props = _schema_properties(tool.input_schema)
    iot = is_iot_tool(tool)
    actuation = is_physical_actuation(tool)
    annotations = _annotations(tool)

    # MCP040: physical-actuation tools missing or misstating MCP tool annotations.
    if actuation:
        has_destructive = "destructiveHint" in annotations
        has_readonly = "readOnlyHint" in annotations
        if annotations.get("readOnlyHint") is True:
            findings.append(
                make(
                    "MCP040",
                    f"Physical-actuation tool '{tool.name}' declares annotations.readOnlyHint=true, "
                    "but its name, description, or parameters indicate it changes physical or device state.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence="annotations.readOnlyHint: true",
                    severity=Severity.HIGH,
                )
            )
        elif not has_destructive and not has_readonly:
            findings.append(
                make(
                    "MCP040",
                    f"Physical-actuation tool '{tool.name}' does not declare annotations.destructiveHint "
                    "or annotations.readOnlyHint, so clients cannot tell that it changes physical or device state.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence="annotations missing: readOnlyHint, destructiveHint",
                )
            )

    # MCP041: physical actuation without confirmation guardrail or numeric safety bounds.
    # Source-extracted tools whose input schema could not be recovered are skipped,
    # because their parameters are unknown rather than absent.
    schema_known = getattr(tool, "schema_known", True)
    if actuation and schema_known:
        confirm = _has_confirmation_param(props)
        if confirm is None:
            findings.append(
                make(
                    "MCP041",
                    f"Physical-control tool '{tool.name}' has no confirmation guardrail parameter "
                    "(for example confirm, approval_token, or dry_run) for human-in-the-loop review.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence="no confirm/approval_token/dry_run parameter",
                    metadata={"check": "missing_confirmation"},
                )
            )
        for pname, prop in props.items():
            candidates = [(pname, prop)]
            for sub_name, sub in _schema_properties(prop).items():
                candidates.append((f"{pname}.{sub_name}", sub))
            for label, candidate in candidates:
                if not _SETPOINT_PARAM_RE.search(label.split(".")[-1]):
                    continue
                if _is_numeric_schema(candidate) and not _has_numeric_bounds(candidate):
                    findings.append(
                        make(
                            "MCP041",
                            f"Physical-control tool '{tool.name}' accepts numeric setpoint '{label}' "
                            "without minimum/maximum range bounds or an enum.",
                            file_path,
                            tool.line,
                            tool_name=tool.name,
                            evidence=f"parameter={label}",
                            metadata={"check": "unbounded_setpoint"},
                        )
                    )

    # MCP042: overbroad IoT/OT wildcard or bulk target scopes.
    for pname, prop in (props.items() if schema_known else []):
        target_like = bool(_TARGET_PARAM_RE.match(pname))
        if not target_like and iot and _TOPIC_PARAM_RE.search(pname):
            target_like = True
        if not target_like:
            continue
        if not (iot or _TOPIC_PARAM_RE.search(pname) or _REGISTER_PARAM_RE.search(pname)):
            continue
        is_topic = bool(_TOPIC_PARAM_RE.search(pname))
        bulk_hits = sorted({v for v in _constraint_values(prop) if _is_bulk_value(v)})
        if bulk_hits:
            findings.append(
                make(
                    "MCP042",
                    f"IoT/OT tool '{tool.name}' allows wildcard or bulk target value(s) "
                    f"{', '.join(repr(v) for v in bulk_hits)} in parameter '{pname}'.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"parameter={pname}; values={','.join(bulk_hits)}",
                    metadata={"check": "wildcard_or_bulk_value"},
                )
            )
            continue
        if not _has_allowlist(prop):
            kind = (
                "MQTT/CoAP topic"
                if is_topic
                else "register/coil/node"
                if _REGISTER_PARAM_RE.search(pname)
                else "entity/device target"
            )
            findings.append(
                make(
                    "MCP042",
                    f"IoT/OT tool '{tool.name}' accepts unvalidated {kind} parameter '{pname}' "
                    "without an enum allowlist, const, or pattern constraint, so wildcards "
                    "('#', '+'), bulk selectors ('all', '*', 'domain.*'), or arbitrary addresses may be passed.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"parameter={pname}",
                    metadata={"check": "unconstrained_target"},
                )
            )
            continue
        loose = _pattern_allows_wildcards(prop, is_topic)
        if loose:
            findings.append(
                make(
                    "MCP042",
                    f"IoT/OT tool '{tool.name}' constrains parameter '{pname}' with an overbroad "
                    f"pattern '{loose}' that still permits wildcard or bulk targets.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"parameter={pname}; pattern={loose}",
                    metadata={"check": "overbroad_pattern"},
                )
            )

    # Bulk selectors passed through a generic HA service parameter are caught above via
    # target-like names; also flag an 'action'/'service' enum that includes bulk unlock-all
    # style values on actuation tools.
    if actuation and schema_known:
        for pname, prop in props.items():
            if pname.lower() in ("scope", "selection", "selector"):
                bulk_hits = sorted({v for v in _constraint_values(prop) if _is_bulk_value(v)})
                if bulk_hits or (not _has_allowlist(prop) and prop.get("type", "string") == "string"):
                    findings.append(
                        make(
                            "MCP042",
                            f"Physical-control tool '{tool.name}' accepts scope selector '{pname}' "
                            "that can address all or wildcard targets.",
                            file_path,
                            tool.line,
                            tool_name=tool.name,
                            evidence=f"parameter={pname}",
                            metadata={"check": "bulk_scope_selector"},
                        )
                    )

    return findings
