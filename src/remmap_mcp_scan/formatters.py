"""Output formatters (text, json, sarif) for remmap-mcp-scan."""

from __future__ import annotations

import json

from .models import ScanResult
from .sarif import to_sarif


def format_text(result: ScanResult) -> str:
    """Format a human-readable CLI report."""
    counts = result.counts_by_severity()
    lines = [
        f"remmap-mcp-scan: target={result.target}",
        (
            f"Scanned {result.files_scanned} file(s), inspected {result.tools_inspected} tool(s). "
            f"Findings: {len(result.findings)} "
            f"(critical={counts['critical']}, high={counts['high']}, "
            f"medium={counts['medium']}, low={counts['low']})"
        ),
    ]
    if result.threat_feed_source:
        lines.append(
            f"Threat feed: {result.threat_feed_source} ({result.threat_feed_advisories} advisories loaded)"
        )
    for warning in result.warnings:
        lines.append(f"WARN: {warning}")

    if not result.findings:
        lines.append("PASS: No MCP security issues detected.")
        return "\n".join(lines) + "\n"

    lines.append("")
    for f in result.findings:
        loc = f"{f.file_path}:{f.line}"
        tool_tag = f" [tool={f.tool_name}]" if f.tool_name else ""
        lines.append(f"[{f.severity.value.upper()}] {f.rule_id} {loc}{tool_tag}")
        lines.append(f"  {f.message}")
        if f.evidence:
            lines.append(f"  evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"  fix: {f.remediation}")
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def format_sarif(result: ScanResult) -> str:
    return json.dumps(to_sarif(result), indent=2, ensure_ascii=False) + "\n"


def render_result(result: ScanResult, fmt: str) -> str:
    normalized = (fmt or "text").strip().lower()
    if normalized == "json":
        return format_json(result)
    if normalized == "sarif":
        return format_sarif(result)
    return format_text(result)
