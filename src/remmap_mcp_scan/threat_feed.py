"""Offline and SSRF-guarded RemMap Threat Feed loader and matcher."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Severity

DEFAULT_THREAT_FEED_URL = "https://remmap.com/threats.json"
MAX_FEED_BYTES = 10 * 1024 * 1024  # 10 MiB

_IGNORED_GENERIC_NAMES = frozenset(
    {
        "node",
        "npx",
        "npm",
        "python",
        "python3",
        "uv",
        "uvx",
        "pip",
        "pipx",
        "docker",
        "bash",
        "sh",
        "mcp",
        "server",
        "default",
        "local",
        "test",
        "app",
    }
)


@dataclass(frozen=True)
class ThreatAdvisory:
    """Normalized advisory entry from a threat feed."""

    advisory_id: str
    package: str
    severity: Severity
    title: str
    summary: str = ""
    ecosystem: str = ""
    source_url: str = ""
    aliases: tuple[str, ...] = ()


class UnsafeThreatFeedUrlError(ValueError):
    """Raised when a remote threat-feed URL fails SSRF safety checks."""


def _validate_remote_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise UnsafeThreatFeedUrlError(
            f"Remote threat-feed URL must use https:// (got scheme {parsed.scheme!r})"
        )
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise UnsafeThreatFeedUrlError("Remote threat-feed URL is missing a hostname")
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local"):
        raise UnsafeThreatFeedUrlError(f"Blocked local hostname for threat feed: {hostname}")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if not ip_obj.is_global:
            raise UnsafeThreatFeedUrlError(f"Blocked non-global IP for threat feed: {hostname}")
        return parsed
    except ValueError:
        pass

    # Resolve DNS and verify all returned addresses are globally routable
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError(f"Could not resolve threat-feed host {hostname}: {exc}") from exc

    if not infos:
        raise UnsafeThreatFeedUrlError(f"No IP addresses resolved for {hostname}")

    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global:
            raise UnsafeThreatFeedUrlError(
                f"Blocked non-global IP {ip_str} resolved for threat-feed host {hostname}"
            )
    return parsed


def _parse_feed_payload(payload: Any) -> list[ThreatAdvisory]:
    if not isinstance(payload, dict):
        return []
    raw_items = payload.get("advisories") or payload.get("items") or payload.get("threats") or []
    if not isinstance(raw_items, list):
        return []
    advisories: list[ThreatAdvisory] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package") or item.get("name") or ""
        if not isinstance(pkg, str) or not pkg.strip():
            continue
        adv_id = str(item.get("id") or item.get("cve") or "UNKNOWN")
        sev = Severity.from_str(str(item.get("severity") or "high"))
        title = str(item.get("title") or adv_id)
        summary = str(item.get("summary") or "")
        ecosystem = str(item.get("ecosystem") or "")
        source_url = str(item.get("source_url") or item.get("url") or "")
        raw_aliases = item.get("aliases")
        aliases = tuple(str(a) for a in raw_aliases) if isinstance(raw_aliases, list) else ()
        advisories.append(
            ThreatAdvisory(
                advisory_id=adv_id,
                package=pkg.strip(),
                severity=sev,
                title=title,
                summary=summary,
                ecosystem=ecosystem,
                source_url=source_url,
                aliases=aliases,
            )
        )
    return advisories


def load_threat_feed(source: str, timeout: float = 8.0) -> tuple[list[ThreatAdvisory], str | None]:
    """Load threat advisories from a local JSON path or an SSRF-checked HTTPS URL.

    Returns (advisories, warning_message). On network failure, returns ([], warning)
    for clean offline fallback.
    """
    source = (source or "").strip()
    if not source:
        return [], None

    if source.startswith(("http://", "https://")):
        try:
            _validate_remote_url(source)
        except UnsafeThreatFeedUrlError as exc:
            return [], f"Threat feed blocked by SSRF guard: {exc}"
        except OSError as exc:
            return [], f"Threat feed offline fallback (DNS error): {exc}"

        req = urllib.request.Request(
            source,
            headers={
                "User-Agent": "remmap-mcp-scan/0.1.0",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_FEED_BYTES + 1)
                if len(raw) > MAX_FEED_BYTES:
                    return [], f"Threat feed exceeded maximum size ({MAX_FEED_BYTES} bytes)"
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                return _parse_feed_payload(payload), None
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return [], f"Threat feed offline fallback ({source}): {exc}"

    local_path = Path(source).expanduser()
    if not local_path.is_file():
        return [], f"Threat feed file not found: {source}"
    try:
        payload = json.loads(local_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"Failed to parse local threat feed {source}: {exc}"
    return _parse_feed_payload(payload), None


def _normalize_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def match_packages(
    packages: list[tuple[str, int]],
    advisories: list[ThreatAdvisory],
) -> list[tuple[str, int, ThreatAdvisory]]:
    """Match extracted package/server identifiers against loaded advisories."""
    if not packages or not advisories:
        return []

    by_pkg: dict[str, list[ThreatAdvisory]] = {}
    for adv in advisories:
        key = _normalize_pkg(adv.package)
        if not key or key in _IGNORED_GENERIC_NAMES:
            continue
        by_pkg.setdefault(key, []).append(adv)
        if "/" in key:
            tail = key.split("/", 1)[1]
            if tail and len(tail) >= 5 and tail not in _IGNORED_GENERIC_NAMES:
                by_pkg.setdefault(tail, []).append(adv)

    matches: list[tuple[str, int, ThreatAdvisory]] = []
    seen: set[tuple[str, str]] = set()
    for pkg, line in packages:
        norm = _normalize_pkg(pkg)
        if not norm or norm in _IGNORED_GENERIC_NAMES:
            continue
        candidates = list(by_pkg.get(norm, []))
        if "/" in norm:
            tail = norm.split("/", 1)[1]
            if tail in by_pkg:
                candidates.extend(by_pkg[tail])
        for adv in candidates:
            dedup_key = (norm, adv.advisory_id)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            matches.append((pkg, line, adv))
    return matches
