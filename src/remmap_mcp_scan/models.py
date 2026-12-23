"""Core data models for remmap-mcp-scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def security_severity_score(self) -> str:
        return {
            Severity.CRITICAL: "9.5",
            Severity.HIGH: "7.5",
            Severity.MEDIUM: "5.0",
            Severity.LOW: "2.5",
        }[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = (value or "").strip().lower()
        for item in cls:
            if item.value == normalized:
                return item
        return cls.MEDIUM


@dataclass(frozen=True)
class RuleMetadata:
    """Static metadata describing a security rule."""

    rule_id: str
    name: str
    category: str
    default_severity: Severity
    short_description: str
    full_description: str
    remediation: str
    tags: tuple[str, ...] = ()
    cwe: str | None = None

    @property
    def help_uri(self) -> str:
        return f"https://github.com/remmapai/remmap-mcp-scan#rule-{self.rule_id.lower()}"


@dataclass
class Finding:
    """A single security finding emitted by the scanner."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    file_path: str
    line: int = 1
    column: int = 1
    tool_name: str | None = None
    evidence: str | None = None
    remediation: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
        }
        if self.tool_name:
            payload["tool_name"] = self.tool_name
        if self.evidence:
            payload["evidence"] = self.evidence
        if self.remediation:
            payload["remediation"] = self.remediation
        if self.metadata:
            payload["metadata"] = self.metadata
        return payload


@dataclass
class ScanResult:
    """Aggregated result of a scan run."""

    target: str
    files_scanned: int = 0
    tools_inspected: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    threat_feed_source: str | None = None
    threat_feed_advisories: int = 0

    def counts_by_severity(self) -> dict[str, int]:
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    def exceeds_threshold(self, fail_on: str) -> bool:
        threshold = (fail_on or "none").strip().lower()
        if threshold == "none":
            return False
        min_sev = Severity.from_str(threshold)
        return any(f.severity.rank >= min_sev.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": "remmap-mcp-scan",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "tools_inspected": self.tools_inspected,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
            },
            "threat_feed": {
                "source": self.threat_feed_source,
                "advisories_loaded": self.threat_feed_advisories,
            },
            "warnings": list(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }
