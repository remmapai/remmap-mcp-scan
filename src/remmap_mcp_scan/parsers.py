"""Offline parsers for MCP manifests, configs, YAML files, and Python/TS/JS servers."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ExtractedTool:
    """Normalized representation of an MCP tool definition."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    line: int = 1
    source_kind: str = "manifest"
    raw_text: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    schema_known: bool = True


@dataclass
class ExtractedServerConfig:
    """Normalized representation of a configured MCP server entry."""

    name: str
    url: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    transport: str | None = None
    line: int = 1


@dataclass
class ParsedArtifact:
    """All MCP-relevant elements extracted from a single file."""

    file_path: str
    artifact_kind: str
    raw_text: str
    tools: list[ExtractedTool] = field(default_factory=list)
    servers: list[ExtractedServerConfig] = field(default_factory=list)
    packages: list[tuple[str, int]] = field(default_factory=list)
    is_mcp_source: bool = False


def find_line_number(raw_text: str, needle: str, default: int = 1) -> int:
    """Find 1-based line number of a substring in raw_text."""
    if not needle:
        return default
    idx = raw_text.find(needle)
    if idx == -1:
        idx = raw_text.lower().find(needle.lower())
    if idx == -1:
        return default
    return raw_text.count("\n", 0, idx) + 1


def _extract_packages_from_command(command: str | None, args: list[str], line: int) -> list[tuple[str, int]]:
    """Extract likely npm/PyPI/MCP package names from stdio launcher commands."""
    packages: list[tuple[str, int]] = []
    if not command:
        return packages
    cmd_base = Path(command).name.lower()
    if cmd_base in ("npx", "uvx", "pnpx", "bunx", "pipx"):
        for arg in args:
            if arg.startswith("-"):
                continue
            pkg = arg.split("@")[0] if (not arg.startswith("@") and "@" in arg) else arg
            if arg.startswith("@") and arg.count("@") >= 2:
                parts = arg.split("@")
                pkg = "@" + parts[1]
            pkg = pkg.strip()
            if pkg and "/" not in pkg[:1]:
                packages.append((pkg, line))
            break
    elif cmd_base in ("python", "python3", "node"):
        for i, arg in enumerate(args):
            if arg == "-m" and i + 1 < len(args):
                packages.append((args[i + 1].strip(), line))
                break
    return packages


def _coerce_tool_dict(item: dict[str, Any], raw_text: str) -> ExtractedTool | None:
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    desc = item.get("description")
    description = desc if isinstance(desc, str) else ""
    schema = item.get("inputSchema") or item.get("input_schema") or item.get("parameters") or {}
    if not isinstance(schema, dict):
        schema = {}
    line = find_line_number(raw_text, f'"{name}"', find_line_number(raw_text, name, 1))
    annotations = item.get("annotations")
    return ExtractedTool(
        name=name,
        description=description,
        input_schema=schema,
        line=line,
        source_kind="manifest",
        raw_text=json.dumps(item, ensure_ascii=False),
        annotations=dict(annotations) if isinstance(annotations, dict) else {},
        schema_known=bool(schema),
    )


def _extract_from_structured_data(data: Any, file_path: str, raw_text: str, kind: str) -> ParsedArtifact:
    artifact = ParsedArtifact(file_path=file_path, artifact_kind=kind, raw_text=raw_text)
    if not isinstance(data, dict):
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict) and "name" in entry and ("inputSchema" in entry or "description" in entry):
                    tool = _coerce_tool_dict(entry, raw_text)
                    if tool:
                        artifact.tools.append(tool)
        return artifact

    # 1. tools/list JSON-RPC response or manifest with "tools"
    tools_list: Any = None
    if isinstance(data.get("tools"), list):
        tools_list = data["tools"]
    elif isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
        tools_list = data["result"]["tools"]
    if isinstance(tools_list, list):
        for entry in tools_list:
            if isinstance(entry, dict):
                tool = _coerce_tool_dict(entry, raw_text)
                if tool:
                    artifact.tools.append(tool)

    # 2. Single tool manifest
    if not artifact.tools and isinstance(data.get("name"), str) and (
        "inputSchema" in data or "input_schema" in data
    ):
        tool = _coerce_tool_dict(data, raw_text)
        if tool:
            artifact.tools.append(tool)

    # 3. MCP server config (mcpServers / servers)
    servers_obj = data.get("mcpServers") or data.get("servers")
    if isinstance(servers_obj, dict):
        for srv_name, cfg in servers_obj.items():
            if not isinstance(cfg, dict):
                continue
            line = find_line_number(raw_text, str(srv_name), 1)
            url = cfg.get("url") or cfg.get("endpoint") or cfg.get("serverUrl") or cfg.get("baseUrl")
            url_str = url if isinstance(url, str) else None
            command = cfg.get("command") if isinstance(cfg.get("command"), str) else None
            raw_args = cfg.get("args")
            args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
            raw_headers = cfg.get("headers")
            headers = (
                {str(k): str(v) for k, v in raw_headers.items()}
                if isinstance(raw_headers, dict)
                else {}
            )
            raw_env = cfg.get("env")
            env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
            transport = cfg.get("transport") or cfg.get("type")
            transport_str = str(transport) if isinstance(transport, str) else None
            artifact.servers.append(
                ExtractedServerConfig(
                    name=str(srv_name),
                    url=url_str,
                    command=command,
                    args=args,
                    headers=headers,
                    env=env,
                    transport=transport_str,
                    line=line,
                )
            )
            artifact.packages.append((str(srv_name), line))
            artifact.packages.extend(_extract_packages_from_command(command, args, line))
            pkg_field = cfg.get("package")
            if isinstance(pkg_field, str) and pkg_field.strip():
                artifact.packages.append((pkg_field.strip(), line))

    # 4. package.json dependencies (for threat-feed cross-check)
    if Path(file_path).name == "package.json":
        pkg_name = data.get("name")
        if isinstance(pkg_name, str) and pkg_name.strip():
            artifact.packages.append((pkg_name.strip(), find_line_number(raw_text, pkg_name, 1)))
        for dep_key in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(dep_key)
            if isinstance(deps, dict):
                for dep in deps.keys():
                    artifact.packages.append((str(dep), find_line_number(raw_text, str(dep), 1)))

    return artifact


def _parse_yaml_scalar(value: str) -> Any:
    text = value.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        if text.startswith('"'):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text[1:-1]
        return text[1:-1]
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if text.startswith("{") and text.endswith("}"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {}
    return text


def parse_simple_yaml(raw_text: str) -> Any:
    """Parse a practical YAML subset (mappings, sequences, block scalars) using stdlib only."""
    lines = raw_text.splitlines()
    cleaned: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        cleaned.append((indent, line[indent:]))
        i += 1

    if not cleaned:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(cleaned):
            return {}, index
        indent, content = cleaned[index]
        if content.startswith("- ") or content == "-":
            seq: list[Any] = []
            while index < len(cleaned):
                cur_indent, cur_content = cleaned[index]
                if cur_indent < min_indent or not (cur_content.startswith("- ") or cur_content == "-"):
                    break
                if cur_indent > indent:
                    break
                rest = cur_content[2:].strip() if cur_content.startswith("- ") else ""
                if not rest:
                    val, index = parse_block(index + 1, cur_indent + 1)
                    seq.append(val)
                elif ":" in rest and not rest.startswith(("'", '"', "http://", "https://")):
                    key, _, val_part = rest.partition(":")
                    item_dict: dict[str, Any] = {}
                    val_part = val_part.strip()
                    if val_part in ("|", ">", "|-", ">-"):
                        block_lines: list[str] = []
                        index += 1
                        while index < len(cleaned) and cleaned[index][0] > cur_indent:
                            block_lines.append(cleaned[index][1])
                            index += 1
                        item_dict[key.strip()] = "\n".join(block_lines)
                    elif val_part == "":
                        nested, index = parse_block(index + 1, cur_indent + 2)
                        item_dict[key.strip()] = nested
                    else:
                        item_dict[key.strip()] = _parse_yaml_scalar(val_part)
                        index += 1
                    while index < len(cleaned) and cleaned[index][0] > cur_indent:
                        sub_indent = cleaned[index][0]
                        sub_map, index = parse_mapping(index, sub_indent)
                        if isinstance(sub_map, dict):
                            item_dict.update(sub_map)
                        else:
                            break
                    seq.append(item_dict)
                else:
                    seq.append(_parse_yaml_scalar(rest))
                    index += 1
            return seq, index
        return parse_mapping(index, indent)

    def parse_mapping(index: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(cleaned):
            cur_indent, cur_content = cleaned[index]
            if cur_indent < expected_indent:
                break
            if cur_indent > expected_indent:
                index += 1
                continue
            if cur_content.startswith("- "):
                break
            if ":" not in cur_content:
                index += 1
                continue
            key, _, val_part = cur_content.partition(":")
            key = key.strip().strip('"').strip("'")
            val_part = val_part.strip()
            if val_part in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                index += 1
                while index < len(cleaned) and cleaned[index][0] > cur_indent:
                    block_lines.append(cleaned[index][1])
                    index += 1
                mapping[key] = "\n".join(block_lines)
            elif val_part == "":
                if index + 1 < len(cleaned) and cleaned[index + 1][0] > cur_indent:
                    nested, index = parse_block(index + 1, cleaned[index + 1][0])
                    mapping[key] = nested
                else:
                    mapping[key] = None
                    index += 1
            else:
                mapping[key] = _parse_yaml_scalar(val_part)
                index += 1
        return mapping, index

    parsed, _ = parse_block(0, cleaned[0][0])
    return parsed


def _is_mcp_tool_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in ("tool", "register_tool"):
        return True
    if isinstance(target, ast.Name) and target.id in ("tool", "mcp_tool"):
        return True
    return False


def _const_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _literal(node: ast.expr | None) -> Any:
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None


_FIELD_BOUND_KEYS = {
    "ge": "minimum",
    "gt": "exclusiveMinimum",
    "le": "maximum",
    "lt": "exclusiveMaximum",
    "minimum": "minimum",
    "maximum": "maximum",
}


def _apply_field_bounds(call: ast.expr | None, prop_schema: dict[str, Any]) -> None:
    """Record numeric bounds from pydantic-style Field(...) defaults or Annotated metadata."""
    if not isinstance(call, ast.Call):
        return
    func = call.func
    fname = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if fname != "Field":
        return
    for kw in call.keywords:
        target = _FIELD_BOUND_KEYS.get(kw.arg or "")
        if target:
            val = _literal(kw.value)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                prop_schema[target] = val


def _python_annotations(dec: ast.expr) -> dict[str, Any]:
    """Extract MCP tool annotations declared on a decorator or Tool(...) call."""
    if not isinstance(dec, ast.Call):
        return {}
    for kw in dec.keywords:
        if kw.arg != "annotations":
            continue
        val = _literal(kw.value)
        if isinstance(val, dict):
            return {str(k): v for k, v in val.items()}
        if isinstance(kw.value, ast.Call):
            out: dict[str, Any] = {}
            for inner in kw.value.keywords:
                if inner.arg:
                    lit = _literal(inner.value)
                    if lit is not None:
                        out[inner.arg] = lit
            return out
    return {}


def parse_python_source(file_path: str, raw_text: str) -> ParsedArtifact:
    """Extract MCP tool definitions and server indicators from Python source."""
    artifact = ParsedArtifact(file_path=file_path, artifact_kind="python", raw_text=raw_text)
    mcp_markers = (
        "fastmcp",
        "mcp.server",
        "from mcp",
        "import mcp",
        "list_tools",
        "call_tool",
        "@mcp.tool",
        "@server.tool",
        "/mcp",
        "/sse",
    )
    lower = raw_text.lower()
    artifact.is_mcp_source = any(marker in lower for marker in mcp_markers)

    try:
        tree = ast.parse(raw_text, filename=file_path)
    except SyntaxError:
        return artifact

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            matched_dec = None
            for dec in node.decorator_list:
                if _is_mcp_tool_decorator(dec):
                    matched_dec = dec
                    break
            if matched_dec is None:
                continue
            artifact.is_mcp_source = True
            tool_name = node.name
            description = ast.get_docstring(node) or ""
            if isinstance(matched_dec, ast.Call):
                for kw in matched_dec.keywords:
                    if kw.arg == "name":
                        val = _const_str(kw.value)
                        if val:
                            tool_name = val
                    elif kw.arg == "description":
                        val = _const_str(kw.value)
                        if val:
                            description = val
            tool_annotations = _python_annotations(matched_dec)
            props: dict[str, Any] = {}
            required: list[str] = []
            defaults_offset = len(node.args.args) - len(node.args.defaults)
            for idx, arg in enumerate(node.args.args):
                if arg.arg in ("self", "cls", "ctx", "context"):
                    continue
                prop_schema: dict[str, Any] = {"type": "string"}
                if arg.annotation is not None:
                    ann_text = ast.unparse(arg.annotation).lower()
                    if isinstance(arg.annotation, ast.Subscript):
                        base = ast.unparse(arg.annotation.value).lower()
                        if base.endswith("annotated"):
                            for meta in getattr(arg.annotation.slice, "elts", [])[1:]:
                                _apply_field_bounds(meta, prop_schema)
                    if "int" in ann_text:
                        prop_schema["type"] = "integer"
                    elif "float" in ann_text:
                        prop_schema["type"] = "number"
                    elif "bool" in ann_text:
                        prop_schema["type"] = "boolean"
                    elif "literal" in ann_text:
                        prop_schema["enum"] = [ann_text]
                if idx >= defaults_offset:
                    default_node = node.args.defaults[idx - defaults_offset]
                    _apply_field_bounds(default_node, prop_schema)
                    default_val = _const_str(default_node)
                    if default_val is not None:
                        prop_schema["default"] = default_val
                else:
                    required.append(arg.arg)
                props[arg.arg] = prop_schema
            schema = {
                "type": "object",
                "properties": props,
                "required": required,
            }
            artifact.tools.append(
                ExtractedTool(
                    name=tool_name,
                    description=description,
                    input_schema=schema,
                    line=node.lineno,
                    source_kind="python",
                    raw_text=ast.get_source_segment(raw_text, node) or "",
                    annotations=tool_annotations,
                )
            )
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name == "Tool":
                name_val = None
                desc_val = ""
                schema_val: dict[str, Any] = {}
                for kw in node.keywords:
                    if kw.arg == "name":
                        name_val = _const_str(kw.value)
                    elif kw.arg == "description":
                        desc_val = _const_str(kw.value) or ""
                    elif kw.arg in ("inputSchema", "input_schema"):
                        lit = _literal(kw.value)
                        if isinstance(lit, dict):
                            schema_val = lit
                if name_val:
                    artifact.is_mcp_source = True
                    artifact.tools.append(
                        ExtractedTool(
                            name=name_val,
                            description=desc_val,
                            input_schema=schema_val,
                            line=node.lineno,
                            source_kind="python",
                            raw_text=ast.get_source_segment(raw_text, node) or "",
                            annotations=_python_annotations(node),
                            schema_known=bool(schema_val),
                        )
                    )

    return artifact


_TS_TOOL_CALL_RE = re.compile(
    r"""(?:server|mcp)\s*\.\s*(?:tool|registerTool)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:['"\x60]([\s\S]*?)['"\x60]|\{([\s\S]*?)\})""",
    re.MULTILINE,
)

_TS_DESC_FIELD_RE = re.compile(
    r"""description\s*:\s*(['"\x60])([\s\S]*?)\1""",
    re.MULTILINE,
)

_TS_TOOL_OBJ_RE = re.compile(
    r"""\{\s*name\s*:\s*['"]([^'"]+)['"]\s*,\s*description\s*:\s*(['"\x60])([\s\S]*?)\2""",
    re.MULTILINE,
)


_TS_HINT_RE = re.compile(r"\b(readOnlyHint|destructiveHint|idempotentHint|openWorldHint)\s*:\s*(true|false)\b")


def _ts_annotations(text: str) -> dict[str, Any]:
    """Best-effort extraction of MCP annotation hints from a TypeScript tool definition."""
    return {m.group(1): m.group(2) == "true" for m in _TS_HINT_RE.finditer(text or "")}


def parse_ts_js_source(file_path: str, raw_text: str) -> ParsedArtifact:
    """Extract MCP tool definitions and server indicators from TypeScript/JavaScript source."""
    artifact = ParsedArtifact(file_path=file_path, artifact_kind="typescript", raw_text=raw_text)
    lower = raw_text.lower()
    mcp_markers = (
        "@modelcontextprotocol/sdk",
        "mcpserver",
        "ssetransport",
        "streamablehttpservertransport",
        "listtoolsrequestschema",
        "calltoolrequestschema",
        "server.tool(",
        "server.registertool(",
        "/mcp",
        "/sse",
    )
    artifact.is_mcp_source = any(marker in lower for marker in mcp_markers)

    seen: set[tuple[str, int]] = set()
    for match in _TS_TOOL_CALL_RE.finditer(raw_text):
        name = match.group(1)
        desc = match.group(2)
        if desc is None and match.group(3):
            desc_match = _TS_DESC_FIELD_RE.search(match.group(3))
            desc = desc_match.group(2) if desc_match else ""
        line = raw_text.count("\n", 0, match.start()) + 1
        key = (name, line)
        if key not in seen:
            seen.add(key)
            artifact.is_mcp_source = True
            artifact.tools.append(
                ExtractedTool(
                    name=name,
                    description=desc or "",
                    input_schema={},
                    line=line,
                    source_kind="typescript",
                    raw_text=match.group(0),
                    annotations=_ts_annotations(match.group(0)),
                    schema_known=False,
                )
            )

    for match in _TS_TOOL_OBJ_RE.finditer(raw_text):
        name = match.group(1)
        desc = match.group(3)
        line = raw_text.count("\n", 0, match.start()) + 1
        key = (name, line)
        if key not in seen and artifact.is_mcp_source:
            seen.add(key)
            artifact.tools.append(
                ExtractedTool(
                    name=name,
                    description=desc or "",
                    input_schema={},
                    line=line,
                    source_kind="typescript",
                    raw_text=match.group(0),
                    annotations=_ts_annotations(match.group(0)),
                    schema_known=False,
                )
            )

    return artifact


def parse_file(path: Path) -> ParsedArtifact | None:
    """Parse a supported file into a ParsedArtifact, or return None if unsupported."""
    suffix = path.suffix.lower()
    if suffix not in (".json", ".yaml", ".yml", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"):
        return None
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    file_str = str(path)
    if suffix == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return ParsedArtifact(file_path=file_str, artifact_kind="json", raw_text=raw_text)
        return _extract_from_structured_data(data, file_str, raw_text, "json")
    if suffix in (".yaml", ".yml"):
        data = parse_simple_yaml(raw_text)
        return _extract_from_structured_data(data, file_str, raw_text, "yaml")
    if suffix == ".py":
        return parse_python_source(file_str, raw_text)
    return parse_ts_js_source(file_str, raw_text)
