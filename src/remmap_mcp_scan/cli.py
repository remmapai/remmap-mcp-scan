"""Command-line interface for remmap-mcp-scan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .formatters import render_result
from .rules import list_rules
from .scanner import scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-mcp-scan",
        description="Offline static security scanner for MCP servers, tool manifests, and MCP configurations.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser(
        "scan",
        help="Scan a file or directory containing MCP tool definitions, configs, or server code.",
    )
    scan_cmd.add_argument(
        "target",
        help="Path to an MCP manifest, tools/list JSON snapshot, mcp.json, server source file, or directory.",
    )
    scan_cmd.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit non-zero if any finding meets or exceeds this severity (default: high).",
    )
    scan_cmd.add_argument(
        "--threat-feed",
        default=None,
        help="Optional local JSON path or HTTPS URL (e.g. https://remmap.com/threats.json) to cross-check MCP packages.",
    )
    scan_cmd.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write formatted report to a file instead of stdout.",
    )

    sub.add_parser("rules", help="List all built-in MCP security rules.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        for rule in list_rules():
            print(
                f"{rule.rule_id} [{rule.default_severity.value.upper():8s}] "
                f"({rule.category:11s}) {rule.short_description}"
            )
        return 0

    if args.command != "scan":
        parser.print_help()
        return 2

    target_path = Path(args.target).expanduser()
    if not target_path.exists():
        print(f"error: target path does not exist: {args.target}", file=sys.stderr)
        return 2

    result = scan_path(target_path, threat_feed=args.threat_feed)
    rendered = render_result(result, args.format)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if result.warnings and args.format in ("json", "sarif"):
        for w in result.warnings:
            print(f"warning: {w}", file=sys.stderr)

    return 1 if result.exceeds_threshold(args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
