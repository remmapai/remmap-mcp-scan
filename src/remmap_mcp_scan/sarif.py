"""SARIF v2.1.0 emitter for GitHub Code Scanning and CI pipelines."""

from __future__ import annotations

import hashlib
from typing import Any

from . import __version__
from .models import Finding, ScanResult
from .rules import list_rules

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_id}|{finding.file_path}|{finding.line}|{finding.tool_name or ''}|{finding.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def to_sarif(result: ScanResult) -> dict[str, Any]:
    """Convert a ScanResult into a SARIF v2.1.0 compliant dictionary."""
    rules_payload: list[dict[str, Any]] = []
    for rule in list_rules():
        tags = list(rule.tags)
        if rule.cwe:
            tags.append(f"external/cwe/{rule.cwe.lower()}")
        rules_payload.append(
            {
                "id": rule.rule_id,
                "name": rule.name,
                "shortDescription": {"text": rule.short_description},
                "fullDescription": {"text": rule.full_description},
                "help": {
                    "text": f"{rule.full_description} Remediation: {rule.remediation}",
                    "markdown": f"{rule.full_description}\n\n**Remediation:** {rule.remediation}",
                },
                "helpUri": rule.help_uri,
                "defaultConfiguration": {"level": rule.default_severity.sarif_level},
                "properties": {
                    "category": rule.category,
                    "tags": tags,
                    "security-severity": rule.default_severity.security_severity_score,
                },
            }
        )

    results_payload: list[dict[str, Any]] = []
    for finding in result.findings:
        uri = finding.file_path.replace("\\", "/").lstrip("./") or "manifest"
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level,
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {
                            "startLine": max(1, int(finding.line)),
                            "startColumn": max(1, int(finding.column)),
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(finding),
            },
            "properties": {
                "severity": finding.severity.value,
                "category": finding.category,
                "security-severity": finding.severity.security_severity_score,
            },
        }
        if finding.tool_name:
            entry["properties"]["toolName"] = finding.tool_name
        if finding.evidence:
            entry["properties"]["evidence"] = finding.evidence
        if finding.metadata:
            entry["properties"]["metadata"] = finding.metadata
        results_payload.append(entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-mcp-scan",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-mcp-scan",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
