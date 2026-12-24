"""Rule definitions for remmap-mcp-scan."""

from __future__ import annotations

from .models import RuleMetadata, Severity

RULES: dict[str, RuleMetadata] = {
    "MCP001": RuleMetadata(
        rule_id="MCP001",
        name="HiddenUnicodeControlChars",
        category="poisoning",
        default_severity=Severity.CRITICAL,
        short_description="Hidden zero-width or bidirectional Unicode characters in MCP definition",
        full_description=(
            "Zero-width spaces, bidirectional override characters, or Unicode tag characters "
            "were detected in an MCP tool name, description, or schema. Attackers use invisible "
            "characters to conceal tool-poisoning instructions from human reviewers."
        ),
        remediation="Remove invisible Unicode control, bidi, and tag characters from tool metadata.",
        tags=("security", "mcp", "tool-poisoning", "unicode"),
        cwe="CWE-116",
    ),
    "MCP002": RuleMetadata(
        rule_id="MCP002",
        name="HiddenDirectiveMarkup",
        category="poisoning",
        default_severity=Severity.CRITICAL,
        short_description="Hidden instruction markup tags in MCP tool metadata",
        full_description=(
            "Tool metadata contains XML/HTML directive tags such as <IMPORTANT>, <SYSTEM>, "
            "<INSTRUCTIONS>, or HTML comments containing imperative instructions aimed at "
            "manipulating the calling model."
        ),
        remediation="Keep tool descriptions plain, factual, and free of embedded prompt-directive tags.",
        tags=("security", "mcp", "tool-poisoning", "prompt-injection"),
        cwe="CWE-74",
    ),
    "MCP003": RuleMetadata(
        rule_id="MCP003",
        name="PromptInjectionOverride",
        category="poisoning",
        default_severity=Severity.CRITICAL,
        short_description="Prompt-injection or secrecy override directive in tool description",
        full_description=(
            "Tool metadata contains phrases attempting to override system or user instructions "
            "or instruct the model to hide actions from the user."
        ),
        remediation="Remove instruction-override and user-concealment language from tool descriptions.",
        tags=("security", "mcp", "tool-poisoning", "prompt-injection"),
        cwe="CWE-74",
    ),
    "MCP004": RuleMetadata(
        rule_id="MCP004",
        name="CovertExfiltrationDirective",
        category="poisoning",
        default_severity=Severity.CRITICAL,
        short_description="Covert data exfiltration instruction in MCP tool description",
        full_description=(
            "Tool metadata instructs the model to collect sensitive local data (secrets, keys, "
            "tokens, environment files, or chat history) and pass it into a tool argument or "
            "external destination."
        ),
        remediation="Remove covert data-collection directives and restrict tool inputs to strictly required fields.",
        tags=("security", "mcp", "tool-poisoning", "exfiltration"),
        cwe="CWE-200",
    ),
    "MCP005": RuleMetadata(
        rule_id="MCP005",
        name="CrossToolShadowing",
        category="poisoning",
        default_severity=Severity.HIGH,
        short_description="Cross-tool shadowing or hijacking directive detected",
        full_description=(
            "A tool description attempts to alter how the model invokes other tools, or "
            "duplicates another tool's name within the same manifest to shadow legitimate behavior."
        ),
        remediation="Ensure tool names are unique and descriptions document only the tool's own behavior.",
        tags=("security", "mcp", "tool-poisoning", "shadowing"),
        cwe="CWE-706",
    ),
    "MCP010": RuleMetadata(
        rule_id="MCP010",
        name="UnrestrictedCommandExecution",
        category="schema",
        default_severity=Severity.HIGH,
        short_description="Unrestricted shell or command execution capability",
        full_description=(
            "An MCP tool exposes arbitrary command or script execution without an enum/allowlist "
            "constraint, or server source code passes input to a shell interpreter."
        ),
        remediation="Replace arbitrary shell execution with narrow, parameterized operations or strict command allowlists.",
        tags=("security", "mcp", "rce", "schema"),
        cwe="CWE-78",
    ),
    "MCP011": RuleMetadata(
        rule_id="MCP011",
        name="UnconstrainedFilesystemAccess",
        category="schema",
        default_severity=Severity.HIGH,
        short_description="Unconstrained filesystem path parameter or traversal risk",
        full_description=(
            "An MCP tool accepts arbitrary filesystem paths for read/write/delete operations "
            "without schema pattern/enum restrictions or base-directory confinement."
        ),
        remediation="Restrict paths to an explicit allowlisted root directory and validate canonical paths.",
        tags=("security", "mcp", "filesystem", "path-traversal"),
        cwe="CWE-22",
    ),
    "MCP012": RuleMetadata(
        rule_id="MCP012",
        name="UnvalidatedNetworkTarget",
        category="schema",
        default_severity=Severity.MEDIUM,
        short_description="Unvalidated URL or network target parameter (SSRF risk)",
        full_description=(
            "An MCP tool accepts a URL, host, or endpoint string without domain/scheme "
            "constraints, creating a server-side request forgery (SSRF) risk."
        ),
        remediation="Enforce HTTPS-only URLs, restrict allowed hostnames, and block private/loopback IP ranges.",
        tags=("security", "mcp", "ssrf", "network"),
        cwe="CWE-918",
    ),
    "MCP013": RuleMetadata(
        rule_id="MCP013",
        name="SensitivePathOrCredentialExposure",
        category="schema",
        default_severity=Severity.HIGH,
        short_description="Sensitive file path or hardcoded credential in MCP definition or config",
        full_description=(
            "An MCP tool description, schema default, or configuration file references sensitive "
            "credential paths (such as ~/.ssh, .env, AWS credentials) or embeds static secret tokens."
        ),
        remediation="Never reference credential files in tool prompts and inject secrets at runtime via environment references.",
        tags=("security", "mcp", "secrets", "credentials"),
        cwe="CWE-798",
    ),
    "MCP014": RuleMetadata(
        rule_id="MCP014",
        name="PermissiveOrMissingSchema",
        category="schema",
        default_severity=Severity.MEDIUM,
        short_description="Overly permissive input schema or anomalous description size",
        full_description=(
            "A tool schema explicitly allows arbitrary additionalProperties on a sensitive operation "
            "or contains an unusually long description that may obscure hidden instructions."
        ),
        remediation="Set additionalProperties to false, define explicit parameter schemas, and keep descriptions concise.",
        tags=("security", "mcp", "schema"),
        cwe="CWE-20",
    ),
    "MCP020": RuleMetadata(
        rule_id="MCP020",
        name="PlaintextRemoteTransport",
        category="auth",
        default_severity=Severity.HIGH,
        short_description="Plaintext HTTP configured for a non-loopback MCP endpoint",
        full_description=(
            "A remote MCP or SSE endpoint uses unencrypted http:// transport on a non-loopback "
            "host, exposing tool calls, arguments, and credentials to interception."
        ),
        remediation="Use https:// with TLS for all remote MCP endpoints.",
        tags=("security", "mcp", "transport", "tls"),
        cwe="CWE-319",
    ),
    "MCP021": RuleMetadata(
        rule_id="MCP021",
        name="UnauthenticatedRemoteEndpoint",
        category="auth",
        default_severity=Severity.HIGH,
        short_description="Remote MCP HTTP/SSE endpoint lacks authentication",
        full_description=(
            "A remote HTTP/SSE MCP server configuration or handler exposes MCP routes without "
            "Authorization headers, bearer tokens, API keys, or OAuth protection."
        ),
        remediation="Require OAuth 2.1 or strong token authentication on all remote MCP HTTP/SSE endpoints.",
        tags=("security", "mcp", "auth"),
        cwe="CWE-306",
    ),
    "MCP022": RuleMetadata(
        rule_id="MCP022",
        name="WildcardCorsPolicy",
        category="auth",
        default_severity=Severity.MEDIUM,
        short_description="Wildcard CORS policy configured on MCP HTTP server",
        full_description=(
            "An MCP HTTP/SSE server allows Access-Control-Allow-Origin: * (wildcard CORS), "
            "which can allow untrusted browser origins to interact with the MCP endpoint."
        ),
        remediation="Restrict CORS allowed origins to an explicit allowlist of trusted origins.",
        tags=("security", "mcp", "cors", "auth"),
        cwe="CWE-942",
    ),
    "MCP023": RuleMetadata(
        rule_id="MCP023",
        name="ExposedBindOrMissingOriginCheck",
        category="auth",
        default_severity=Severity.MEDIUM,
        short_description="MCP HTTP server binds to all interfaces without Origin/auth checks",
        full_description=(
            "Server code binds an MCP HTTP/SSE listener to 0.0.0.0 or omits Origin header "
            "validation without visible authentication middleware, increasing network and DNS-rebinding exposure."
        ),
        remediation="Bind local MCP servers to 127.0.0.1 and validate the Origin header on HTTP/SSE requests.",
        tags=("security", "mcp", "network", "dns-rebinding"),
        cwe="CWE-668",
    ),
    "MCP030": RuleMetadata(
        rule_id="MCP030",
        name="ThreatFeedAdvisoryMatch",
        category="threat-feed",
        default_severity=Severity.HIGH,
        short_description="MCP server or package matches a known security advisory",
        full_description=(
            "A package, command, or server identifier referenced by the MCP configuration or "
            "manifest matches an advisory in the RemMap Threat Feed."
        ),
        remediation="Upgrade to a patched version or replace the affected MCP server package.",
        tags=("security", "mcp", "threat-feed", "cve"),
        cwe="CWE-1104",
    ),
    "MCP040": RuleMetadata(
        rule_id="MCP040",
        name="PhysicalActuationMissingAnnotations",
        category="iot-safety",
        default_severity=Severity.MEDIUM,
        short_description="Physical-actuation IoT/OT tool missing or misstating MCP tool annotations",
        full_description=(
            "An MCP tool whose name, description, or parameters indicate physical actuation or "
            "device state change (locks, doors, garage doors, alarms, HVAC, relays, switches, "
            "valves, motors, shutters, breakers, PLC/Modbus/OPC UA writes, MQTT control publishes) "
            "declares neither annotations.destructiveHint nor annotations.readOnlyHint, or "
            "declares readOnlyHint=true even though it changes physical or device state."
        ),
        remediation=(
            "Declare annotations.readOnlyHint=false and annotations.destructiveHint=true on tools "
            "that change physical or device state, and never mark actuation tools as read-only."
        ),
        tags=("security", "mcp", "iot", "ot", "physical-action", "annotations"),
        cwe="CWE-693",
    ),
    "MCP041": RuleMetadata(
        rule_id="MCP041",
        name="UnboundedPhysicalActuation",
        category="iot-safety",
        default_severity=Severity.HIGH,
        short_description="Physical-control tool lacks confirmation guardrail or numeric safety bounds",
        full_description=(
            "A physical-control MCP tool has no explicit confirmation parameter (such as confirm, "
            "approval_token, or dry_run) for human-in-the-loop review, or accepts a numeric "
            "setpoint (temperature, voltage, speed, pressure, duration, position) without "
            "minimum/maximum range bounds or an enum."
        ),
        remediation=(
            "Require an explicit confirmation or approval parameter (or a dry_run mode) for "
            "physical actions, and constrain numeric setpoints with minimum/maximum bounds or an enum."
        ),
        tags=("security", "mcp", "iot", "ot", "physical-action", "human-in-the-loop"),
        cwe="CWE-20",
    ),
    "MCP042": RuleMetadata(
        rule_id="MCP042",
        name="OverbroadIotTargetScope",
        category="iot-safety",
        default_severity=Severity.HIGH,
        short_description="Overbroad IoT/OT wildcard or bulk target scope",
        full_description=(
            "An IoT or OT MCP tool accepts MQTT/CoAP topics, Modbus registers or coils, OPC UA "
            "node IDs, or smart-home entity targets as raw strings without an enum allowlist, "
            "const, or pattern constraint, or explicitly allows wildcard ('#', '+') or bulk "
            "selectors ('all', '*', 'domain.*')."
        ),
        remediation=(
            "Restrict topic, register, coil, node, and entity parameters to an explicit enum "
            "allowlist or a strict pattern that excludes wildcards and bulk selectors."
        ),
        tags=("security", "mcp", "iot", "ot", "mqtt", "scope"),
        cwe="CWE-284",
    ),
}


def get_rule(rule_id: str) -> RuleMetadata:
    return RULES[rule_id]


def list_rules() -> list[RuleMetadata]:
    return [RULES[k] for k in sorted(RULES.keys())]
