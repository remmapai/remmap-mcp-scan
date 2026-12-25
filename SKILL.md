---
name: remmap-mcp-scan
description: Offline static security scanner for MCP servers, tool manifests, and mcp.json configurations with SARIF 2.1.0 output.
license: MIT
author: RemMap
contact: contact@remmap.com
---

# RemMap MCP Security Scan

Use this skill to statically audit Model Context Protocol (MCP) server configurations, tool schemas, and `mcp.json` files offline before connecting them to an agent runtime.

## When to Use

- Reviewing a new MCP server manifest or `mcp.json` before enabling it.
- Checking tool descriptions for hidden prompt-injection directives, shadowed tool names, or unsafe command invocations.
- Generating SARIF 2.1.0 or JSON security reports in CI workflows.

## Commands

Run a local read-only scan:

```bash
remmap-mcp-scan scan . --format text
remmap-mcp-scan scan mcp.json --format sarif --output remmap-mcp-scan.sarif
```

## Safety Guarantees

- Read-only static inspection; never executes target MCP servers.
- Zero external network calls required during offline scanning.
- Deterministic JSON and SARIF 2.1.0 output for CI and SIEM ingestion.
