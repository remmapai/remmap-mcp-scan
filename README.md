# remmap-mcp-scan

[![CI](https://github.com/remmapai/remmap-mcp-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-mcp-scan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)
Offline static security scanner for Model Context Protocol (MCP) servers, tool manifests, `tools/list` JSON snapshots, and `mcp.json` configurations. Zero external runtime dependencies, Python 3.10+, and valid SARIF v2.1.0 output for GitHub Code Scanning.

Part of the open-source [RemMap](https://remmap.com) security toolkit.

## Features

- **Tool poisoning & hidden instruction detection** — flags zero-width/bidi Unicode characters, hidden XML/HTML directive tags (`<IMPORTANT>`, `<SYSTEM>`, comment directives), prompt-injection override/secrecy phrases, covert data-exfiltration directives, and cross-tool shadowing.
- **Tool schema & capability checks** — flags unrestricted shell/command execution, unconstrained filesystem paths, unvalidated URL/network parameters (SSRF), sensitive credential path references (`~/.ssh`, `.env`, cloud credentials) and hardcoded tokens, and overly permissive schemas.
- **Auth & transport hygiene** — flags plaintext `http://` non-loopback endpoints, unauthenticated remote HTTP/SSE endpoints, wildcard CORS policies, and `0.0.0.0` listeners missing auth or `Origin` validation.
- **Optional Threat Feed cross-check** — cross-check referenced MCP server packages against a local snapshot or the public [RemMap Threat Feed](https://remmap.com/threats.json) with strict HTTPS + public-IP SSRF protection and clean offline fallback.
- **GitHub Action + SARIF v2.1.0** — drop directly into CI and upload findings to GitHub Code Scanning.

## Installation

```bash
git clone https://github.com/remmapai/remmap-mcp-scan.git
cd remmap-mcp-scan
pip install .
```

Or run directly without installing dependencies:

```bash
PYTHONPATH=src python3 -m remmap_mcp_scan scan ./path/to/mcp-project
```

## CLI Usage

```bash
# Human-readable report (exits 1 if any high or critical findings are present)
remmap-mcp-scan scan ./my-mcp-server

# JSON output with custom severity gate
remmap-mcp-scan scan ./mcp.json --format json --fail-on medium

# SARIF v2.1.0 output for GitHub Code Scanning
remmap-mcp-scan scan . --format sarif --output remmap-mcp-scan.sarif

# Cross-check against a local or remote RemMap Threat Feed snapshot
remmap-mcp-scan scan ./mcp.json --threat-feed https://remmap.com/threats.json
remmap-mcp-scan scan ./mcp.json --threat-feed ./threats.json

# List all built-in rules
remmap-mcp-scan rules
```

### CLI Options

| Flag | Values | Default | Description |
|---|---|---|---|
| `--format` | `text`, `json`, `sarif` | `text` | Report output format |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `none` | `high` | Minimum severity that causes exit code `1` |
| `--threat-feed` | file path or `https://` URL | disabled | Cross-check MCP packages against a threat feed JSON |
| `--output`, `-o` | file path | stdout | Write report to file |

## GitHub Action

```yaml
name: MCP Security Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan MCP servers and configs
        uses: remmapai/remmap-mcp-scan@v0.1.0
        with:
          path: "."
          format: sarif
          sarif-file: remmap-mcp-scan.sarif
          fail-on: high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: remmap-mcp-scan.sarif
```

## Built-in Rules

| Rule ID | Category | Default Severity | Description |
|---|---|---|---|
| `MCP001` | poisoning | critical | Hidden zero-width, bidi, or Unicode tag characters in tool metadata |
| `MCP002` | poisoning | critical | Hidden instruction markup tags (`<IMPORTANT>`, `<SYSTEM>`, comment directives) |
| `MCP003` | poisoning | critical | Prompt-injection or user-concealment override phrases |
| `MCP004` | poisoning | critical | Covert data exfiltration instructions in tool descriptions |
| `MCP005` | poisoning | high | Cross-tool shadowing directives or duplicate tool names |
| `MCP010` | schema | high | Unrestricted shell/command execution parameter or shell sink |
| `MCP011` | schema | high | Unconstrained filesystem path parameter |
| `MCP012` | schema | medium | Unvalidated URL or network target parameter (SSRF risk) |
| `MCP013` | schema | high | Sensitive file path (`~/.ssh`, `.env`) or hardcoded credential |
| `MCP014` | schema | medium | Permissive `additionalProperties: true` on sensitive tool or oversized description |
| `MCP020` | auth | high | Plaintext `http://` configured for a non-loopback MCP endpoint |
| `MCP021` | auth | high | Remote MCP HTTP/SSE endpoint lacks authentication |
| `MCP022` | auth | medium | Wildcard CORS policy (`Access-Control-Allow-Origin: *`) |
| `MCP023` | auth | medium | HTTP server binds `0.0.0.0` without auth or `Origin` header validation |
| `MCP030` | threat-feed | advisory | Package or server matches an advisory in the configured Threat Feed |

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
