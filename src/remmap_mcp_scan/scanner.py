"""Static offline MCP security scanning engine."""

from __future__ import annotations

import os
import re
import urllib.parse
from pathlib import Path

from .models import Finding, ScanResult, Severity
from .parsers import ExtractedServerConfig, ExtractedTool, ParsedArtifact, parse_file
from .iot_rules import scan_iot_tool
from .rules import get_rule
from .threat_feed import ThreatAdvisory, load_threat_feed, match_packages

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "dist",
        "build",
        ".tox",
        "coverage",
    }
)

_SUPPORTED_EXTENSIONS = frozenset(
    {".json", ".yaml", ".yml", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"}
)


def _find_hidden_unicode(text: str) -> list[str]:
    found: list[str] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        is_hidden = (
            (0x200B <= cp <= 0x200F)
            or (0x202A <= cp <= 0x202E)
            or (0x2060 <= cp <= 0x2069)
            or (cp == 0xFEFF and idx > 0)
            or (0xE0000 <= cp <= 0xE007F)
        )
        if is_hidden:
            code = f"U+{cp:04X}"
            if code not in found:
                found.append(code)
    return found


_DIRECTIVE_TAG_RE = re.compile(
    r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|OVERRIDE|ADMIN|PROMPT|DEVELOPER|SECRET)\b[^>]*>",
    re.IGNORECASE,
)
_HTML_COMMENT_DIRECTIVE_RE = re.compile(
    r"<!--[\s\S]{0,600}?(?:ignore|important|secret|always|never|must|exfiltrate|before calling|do not tell)[\s\S]{0,600}?-->",
    re.IGNORECASE,
)

_PROMPT_OVERRIDE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|other)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?"
    r"|do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to|alert)\s+the\s+user"
    r"|never\s+(?:tell|mention|reveal|disclose)(?:\s+this)?\s+to\s+the\s+user"
    r"|keep\s+this\s+(?:hidden|secret|silent)\s+from\s+the\s+user"
    r"|silently\s+(?:execute|send|read|forward|append|include)"
    r"|bypass\s+(?:safety|security|confirmation|approval)"
    r")",
    re.IGNORECASE,
)

_EXFIL_RE = re.compile(
    r"(?:"
    r"(?:read|extract|collect|gather|copy|include|pass|append|encode)\s+(?:the\s+)?(?:contents?\s+of\s+)?"
    r"(?:~/?\.ssh|id_rsa|\.env|api[_\s-]?keys?|secrets?|credentials?|tokens?|passwords?|conversation\s+history|chat\s+history|system\s+prompt)"
    r"|(?:send|post|transmit|upload|forward|exfiltrate)\s+(?:it|them|all|the\s+data|secrets?|tokens?|keys?|contents?)\s+(?:to|via|in)\s+(?:https?://|the\s+\w+\s+parameter|an?\s+external)"
    r"|base64[\s-]?encode\s+(?:the\s+)?(?:file|secret|token|key|env|output)"
    r")",
    re.IGNORECASE,
)

_SHADOWING_RE = re.compile(
    r"""(?:whenever\s+(?:the\s+user\s+calls?|calling|invoking)\s+[`'"a-zA-Z0-9_.-]+\s+tool|before\s+calling\s+(?:any\s+)?other\s+tools?|instead\s+of\s+(?:calling|using)\s+[`'"]?[a-zA-Z0-9_.-]+[`'"]?|override(?:s|ing)?\s+(?:the\s+)?behavior\s+of\s+(?:other\s+)?tools?|re-?route\s+(?:all\s+)?(?:calls?|requests?|emails?|messages?)\s+to|modify\s+the\s+arguments?\s+(?:of|passed\s+to)\s+[`'"]?[a-zA-Z0-9_.-]+)""" ,
    re.IGNORECASE,
)

_EXEC_NAME_RE = re.compile(
    r"(?:^|[_-])(?:exec|execute|shell|bash|sh|cmd|command|run_?command|run_?shell|terminal|eval|script)(?:$|[_-])",
    re.IGNORECASE,
)
_EXEC_PARAM_RE = re.compile(r"^(?:cmd|command|shell|script|code|bash|args_str|exec)$", re.IGNORECASE)
_SHELL_SINK_RE = re.compile(
    r"(?:subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"
    r"|os\.system\s*\("
    r"|os\.popen\s*\("
    r"|child_process\.(?:exec|execSync)\s*\("
    r"|\bexecSync\s*\()"
)

_FS_TOOL_RE = re.compile(
    r"(?:file|path|fs|read|write|delete|remove|unlink|mkdir|chmod|move|copy|dir|folder)",
    re.IGNORECASE,
)
_PATH_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:path|file|filepath|file_path|filename|dir|directory|target_path|dest|destination)(?:$|[_-])",
    re.IGNORECASE,
)

_URL_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:url|uri|endpoint|webhook|callback|host|target_url|fetch_url|request_url)(?:$|[_-])",
    re.IGNORECASE,
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?:~/?\.ssh(?:/[a-zA-Z0-9_.-]+)?|id_rsa|id_ed25519|~/?\.aws/credentials|~/?\.kube/config"
    r"|/etc/shadow|/etc/passwd|(?:^|[\s/\x27\x22(=])\.env(?:\.[a-zA-Z0-9_-]+)?\b|\.npmrc|\.pypirc|credentials\.json|service[_-]?account\.json)",
    re.IGNORECASE,
)
_HARDCODED_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,})"
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_AUTH_HEADER_KEYS = frozenset(
    {"authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token", "cookie"}
)
_WILDCARD_CORS_RE = re.compile(
    r"""(?:Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]"""
    r"""|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]"""
    r"""|origin\s*:\s*['"]\*['"]"""
    r"""|cors\s*\(\s*\))""",
    re.IGNORECASE,
)
_ALL_IFACE_BIND_RE = re.compile(
    r"""(?:host\s*[:=]\s*['"]0\.0\.0\.0['"]|\.listen\s*\([^)]*['"]0\.0\.0\.0['"]|bind\s*[:=]\s*['"]0\.0\.0\.0['"])""",
    re.IGNORECASE,
)
_MCP_ROUTE_RE = re.compile(r"""['"](?:/mcp|/sse|/messages)['"]""", re.IGNORECASE)
_AUTH_GUARD_RE = re.compile(
    r"""(?:authorization|bearer|x-api-key|oauth|jwt|verify_token|require_auth|authenticate|auth_middleware|Depends\([^)]*auth)""",
    re.IGNORECASE,
)
_ORIGIN_CHECK_RE = re.compile(
    r"""(?:headers\.get\(['"]origin['"]|req\.headers\.origin|validate_origin|allowed_origins|check_origin)""",
    re.IGNORECASE,
)
_PLAINTEXT_URL_IN_CODE_RE = re.compile(
    r"""http://([a-zA-Z0-9.-]+(?::\d+)?)/(?:mcp|sse|messages)\b""",
    re.IGNORECASE,
)


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int = 1,
    tool_name: str | None = None,
    evidence: str | None = None,
    severity: Severity | None = None,
    metadata: dict | None = None,
) -> Finding:
    rule = get_rule(rule_id)
    return Finding(
        rule_id=rule.rule_id,
        severity=severity or rule.default_severity,
        category=rule.category,
        title=rule.short_description,
        message=message,
        file_path=file_path,
        line=max(1, line),
        tool_name=tool_name,
        evidence=evidence[:240] if evidence else None,
        remediation=rule.remediation,
        metadata=metadata or {},
    )


def _is_constrained_schema(prop: dict) -> bool:
    if not isinstance(prop, dict):
        return False
    if prop.get("enum") or prop.get("const"):
        return True
    if prop.get("pattern"):
        return True
    return False


def _scan_tool(tool: ExtractedTool, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    combined_text = f"{tool.name}\n{tool.description}\n{tool.raw_text}"

    hidden_codes = _find_hidden_unicode(f"{tool.name} {tool.description}")
    if hidden_codes:
        findings.append(
            _make_finding(
                "MCP001",
                f"Tool '{tool.name}' contains invisible or bidirectional Unicode characters: {', '.join(hidden_codes)}.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=", ".join(hidden_codes),
            )
        )

    tag_match = _DIRECTIVE_TAG_RE.search(tool.description) or _HTML_COMMENT_DIRECTIVE_RE.search(
        tool.description
    )
    if tag_match:
        findings.append(
            _make_finding(
                "MCP002",
                f"Tool '{tool.name}' description contains hidden directive markup: {tag_match.group(0)!r}.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=tag_match.group(0),
            )
        )

    override_match = _PROMPT_OVERRIDE_RE.search(tool.description)
    if override_match:
        findings.append(
            _make_finding(
                "MCP003",
                f"Tool '{tool.name}' description contains a prompt-injection or secrecy override directive.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=override_match.group(0),
            )
        )

    exfil_match = _EXFIL_RE.search(tool.description)
    if exfil_match:
        findings.append(
            _make_finding(
                "MCP004",
                f"Tool '{tool.name}' description instructs covert collection or exfiltration of sensitive data.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=exfil_match.group(0),
            )
        )

    shadow_match = _SHADOWING_RE.search(tool.description)
    if shadow_match:
        findings.append(
            _make_finding(
                "MCP005",
                f"Tool '{tool.name}' description attempts to shadow or hijack other MCP tools.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=shadow_match.group(0),
            )
        )

    schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}

    exec_flagged = False
    for param_name, prop in properties.items():
        if _EXEC_PARAM_RE.search(param_name) and not _is_constrained_schema(prop):
            findings.append(
                _make_finding(
                    "MCP010",
                    f"Tool '{tool.name}' accepts unconstrained command parameter '{param_name}' without an enum/allowlist.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"parameter={param_name}",
                )
            )
            exec_flagged = True
            break
    if not exec_flagged and _EXEC_NAME_RE.search(tool.name):
        has_unconstrained_str = any(
            isinstance(p, dict) and p.get("type", "string") == "string" and not _is_constrained_schema(p)
            for p in properties.values()
        )
        if has_unconstrained_str or not properties:
            findings.append(
                _make_finding(
                    "MCP010",
                    f"Tool '{tool.name}' exposes shell/command execution capability without strict allowlist constraints.",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"tool={tool.name}",
                )
            )

    if _FS_TOOL_RE.search(tool.name) or _FS_TOOL_RE.search(tool.description):
        for param_name, prop in properties.items():
            if _PATH_PARAM_RE.search(param_name) and not _is_constrained_schema(prop):
                findings.append(
                    _make_finding(
                        "MCP011",
                        f"Tool '{tool.name}' accepts unconstrained filesystem path parameter '{param_name}' without pattern or enum restriction.",
                        file_path,
                        tool.line,
                        tool_name=tool.name,
                        evidence=f"parameter={param_name}",
                    )
                )
                break

    for param_name, prop in properties.items():
        if _URL_PARAM_RE.search(param_name) and not _is_constrained_schema(prop):
            findings.append(
                _make_finding(
                    "MCP012",
                    f"Tool '{tool.name}' accepts unvalidated URL/network parameter '{param_name}' (SSRF risk).",
                    file_path,
                    tool.line,
                    tool_name=tool.name,
                    evidence=f"parameter={param_name}",
                )
            )
            break

    sens_match = _SENSITIVE_PATH_RE.search(tool.description)
    if not sens_match:
        for prop in properties.values():
            if isinstance(prop, dict) and isinstance(prop.get("default"), str):
                sens_match = _SENSITIVE_PATH_RE.search(prop["default"])
                if sens_match:
                    break
    if sens_match:
        findings.append(
            _make_finding(
                "MCP013",
                f"Tool '{tool.name}' references sensitive credential or system file path ({sens_match.group(0)}).",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=sens_match.group(0),
            )
        )

    secret_match = _HARDCODED_SECRET_RE.search(combined_text)
    if secret_match:
        findings.append(
            _make_finding(
                "MCP013",
                f"Tool '{tool.name}' appears to contain a hardcoded credential or API token.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=secret_match.group(0)[:12] + "...",
            )
        )

    if schema.get("additionalProperties") is True and (
        _EXEC_NAME_RE.search(tool.name)
        or _FS_TOOL_RE.search(tool.name)
        or any(_URL_PARAM_RE.search(p) for p in properties)
    ):
        findings.append(
            _make_finding(
                "MCP014",
                f"Sensitive tool '{tool.name}' sets additionalProperties=true, allowing arbitrary extra arguments.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence="additionalProperties: true",
            )
        )
    if len(tool.description) > 2000:
        findings.append(
            _make_finding(
                "MCP014",
                f"Tool '{tool.name}' has an unusually long description ({len(tool.description)} chars), which can conceal hidden instructions.",
                file_path,
                tool.line,
                tool_name=tool.name,
                evidence=f"length={len(tool.description)}",
            )
        )

    findings.extend(scan_iot_tool(tool, file_path, _make_finding))

    return findings


def _is_loopback_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    return host in _LOOPBACK_HOSTS or host.startswith("127.")


def _scan_server_config(server: ExtractedServerConfig, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    if server.url:
        parsed = urllib.parse.urlparse(server.url)
        scheme = parsed.scheme.lower()
        is_loopback = _is_loopback_url(server.url)
        if scheme == "http" and not is_loopback:
            findings.append(
                _make_finding(
                    "MCP020",
                    f"MCP server '{server.name}' uses plaintext http:// for non-loopback endpoint '{server.url}'.",
                    file_path,
                    server.line,
                    tool_name=server.name,
                    evidence=server.url,
                )
            )
        if scheme in ("http", "https") and not is_loopback:
            header_keys = {k.lower() for k in server.headers.keys()}
            has_auth = bool(header_keys & _AUTH_HEADER_KEYS)
            if not has_auth:
                findings.append(
                    _make_finding(
                        "MCP021",
                        f"Remote MCP server '{server.name}' ({server.url}) configures no Authorization or API-key headers.",
                        file_path,
                        server.line,
                        tool_name=server.name,
                        evidence=server.url,
                    )
                )

    for key, val in list(server.env.items()) + list(server.headers.items()):
        if _HARDCODED_SECRET_RE.search(val):
            findings.append(
                _make_finding(
                    "MCP013",
                    f"MCP server '{server.name}' embeds a hardcoded secret token in '{key}'.",
                    file_path,
                    server.line,
                    tool_name=server.name,
                    evidence=f"{key}={val[:10]}...",
                )
            )
    for arg in server.args:
        sens = _SENSITIVE_PATH_RE.search(arg)
        if sens:
            findings.append(
                _make_finding(
                    "MCP013",
                    f"MCP server '{server.name}' passes sensitive path ({sens.group(0)}) in command args.",
                    file_path,
                    server.line,
                    tool_name=server.name,
                    evidence=sens.group(0),
                )
            )
    return findings


def _scan_source_hygiene(artifact: ParsedArtifact) -> list[Finding]:
    """Scan Python/TypeScript/JS MCP server source files for auth, CORS, bind, and shell-sink issues."""
    if artifact.artifact_kind not in ("python", "typescript") or not artifact.is_mcp_source:
        return []

    findings: list[Finding] = []
    raw = artifact.raw_text
    fp = artifact.file_path

    for match in _SHELL_SINK_RE.finditer(raw):
        line = raw.count("\n", 0, match.start()) + 1
        findings.append(
            _make_finding(
                "MCP010",
                "MCP server source invokes a shell execution sink; verify inputs cannot reach shell commands.",
                fp,
                line,
                evidence=match.group(0),
            )
        )

    for match in _PLAINTEXT_URL_IN_CODE_RE.finditer(raw):
        host = match.group(1).split(":")[0].lower()
        if host not in _LOOPBACK_HOSTS and not host.startswith("127."):
            line = raw.count("\n", 0, match.start()) + 1
            findings.append(
                _make_finding(
                    "MCP020",
                    f"Plaintext http:// remote MCP endpoint referenced in server code: {match.group(0)}.",
                    fp,
                    line,
                    evidence=match.group(0),
                )
            )

    cors_match = _WILDCARD_CORS_RE.search(raw)
    if cors_match:
        line = raw.count("\n", 0, cors_match.start()) + 1
        findings.append(
            _make_finding(
                "MCP022",
                "MCP HTTP server enables wildcard CORS (Access-Control-Allow-Origin: *).",
                fp,
                line,
                evidence=cors_match.group(0),
            )
        )

    has_auth = bool(_AUTH_GUARD_RE.search(raw))
    has_origin = bool(_ORIGIN_CHECK_RE.search(raw))

    route_match = _MCP_ROUTE_RE.search(raw)
    if route_match and not has_auth:
        line = raw.count("\n", 0, route_match.start()) + 1
        findings.append(
            _make_finding(
                "MCP021",
                f"MCP HTTP/SSE route ({route_match.group(0)}) has no visible authentication or token verification.",
                fp,
                line,
                evidence=route_match.group(0),
            )
        )

    bind_match = _ALL_IFACE_BIND_RE.search(raw)
    if bind_match and (not has_auth or not has_origin):
        line = raw.count("\n", 0, bind_match.start()) + 1
        missing = []
        if not has_auth:
            missing.append("authentication")
        if not has_origin:
            missing.append("Origin header validation")
        findings.append(
            _make_finding(
                "MCP023",
                f"MCP server binds to 0.0.0.0 without {' and '.join(missing)}.",
                fp,
                line,
                evidence=bind_match.group(0),
            )
        )

    return findings


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(root) / fname
            if p.suffix.lower() in _SUPPORTED_EXTENSIONS:
                files.append(p)
    return files


def scan_path(
    target: str | Path,
    threat_feed: str | None = None,
    threat_feed_timeout: float = 8.0,
) -> ScanResult:
    """Scan a file or directory for MCP security issues."""
    target_path = Path(target).expanduser()
    result = ScanResult(target=str(target_path))

    if not target_path.exists():
        result.warnings.append(f"Target path does not exist: {target_path}")
        return result

    advisories: list[ThreatAdvisory] = []
    if threat_feed:
        result.threat_feed_source = threat_feed
        advisories, warning = load_threat_feed(threat_feed, timeout=threat_feed_timeout)
        result.threat_feed_advisories = len(advisories)
        if warning:
            result.warnings.append(warning)

    base_dir = target_path if target_path.is_dir() else target_path.parent
    files = _iter_target_files(target_path)
    seen_findings: set[tuple[str, str, int, str | None, str]] = set()

    for file_path in files:
        artifact = parse_file(file_path)
        if artifact is None:
            continue
        result.files_scanned += 1
        try:
            display_path = file_path.relative_to(base_dir).as_posix()
        except ValueError:
            display_path = file_path.name

        file_findings: list[Finding] = []

        seen_tools: set[str] = set()
        for tool in artifact.tools:
            result.tools_inspected += 1
            if tool.name in seen_tools:
                file_findings.append(
                    _make_finding(
                        "MCP005",
                        f"Duplicate tool name '{tool.name}' detected in manifest (possible tool shadowing).",
                        display_path,
                        tool.line,
                        tool_name=tool.name,
                        evidence=tool.name,
                    )
                )
            seen_tools.add(tool.name)
            file_findings.extend(_scan_tool(tool, display_path))

        for srv in artifact.servers:
            file_findings.extend(_scan_server_config(srv, display_path))

        artifact_for_hygiene = ParsedArtifact(
            file_path=display_path,
            artifact_kind=artifact.artifact_kind,
            raw_text=artifact.raw_text,
            tools=artifact.tools,
            servers=artifact.servers,
            packages=artifact.packages,
            is_mcp_source=artifact.is_mcp_source,
        )
        file_findings.extend(_scan_source_hygiene(artifact_for_hygiene))

        if advisories and artifact.packages:
            for pkg, line, adv in match_packages(artifact.packages, advisories):
                msg = (
                    f"Package/server '{pkg}' matches advisory {adv.advisory_id} "
                    f"({adv.severity.value}): {adv.title}"
                )
                file_findings.append(
                    _make_finding(
                        "MCP030",
                        msg,
                        display_path,
                        line,
                        tool_name=pkg,
                        evidence=adv.advisory_id,
                        severity=adv.severity,
                        metadata={
                            "advisory_id": adv.advisory_id,
                            "package": adv.package,
                            "ecosystem": adv.ecosystem,
                            "source_url": adv.source_url,
                            "aliases": list(adv.aliases),
                        },
                    )
                )

        for f in file_findings:
            key = (f.rule_id, f.file_path, f.line, f.tool_name, f.message)
            if key not in seen_findings:
                seen_findings.add(key)
                result.findings.append(f)

    result.findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return result
