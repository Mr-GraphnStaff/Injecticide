"""Static MCP declaration and reference evidence; never contacts a server."""
from __future__ import annotations

import json
import posixpath
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit, urlunsplit
try:
    import tomllib
except ImportError:
    tomllib = None

try:
    from .package_formats import bounded_data
except ImportError:
    from package_formats import bounded_data

URL = re.compile(r"https?://[^\s<>\"'`]+", re.I)
REQUEST = re.compile(r"(?:^|[.!?]\s+|^\s*[-*]\s+)(?:connect|configure|register|add|use|set|start|install)\b[^\n]{0,160}$", re.I)


def canonical_endpoint(value, *, approval=False):
    if not isinstance(value, str) or len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
        if (parsed.scheme.lower() not in ({"https"} if approval else {"http", "https"})
                or not host or parsed.username is not None or parsed.password is not None
                or parsed.fragment or approval and (parsed.query or "*" in value)):
            return None
        host = host.encode("idna").decode("ascii").lower()
        if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-.:[ ]" for c in host) or " " in host:
            return None
        authority = "[" + host + "]" if ":" in host else host
        if port is not None and port != (443 if parsed.scheme.lower() == "https" else 80):
            authority += ":" + str(port)
        return urlunsplit((parsed.scheme.lower(), authority, parsed.path or "/", parsed.query, ""))
    except (ValueError, UnicodeError):
        return None


def _pointer(key):
    return str(key).replace("~", "~0").replace("/", "~1")


def _config(text, kind='json'):
    try:
        if kind=='toml':
            if tomllib is None or len(text)>128*1024:
                return None
            text=json.dumps(tomllib.loads(text),default=str)
        obj = bounded_data(text)
        return obj if isinstance(obj, dict) else None
    except (ValueError, TypeError, RecursionError):
        return None


def configured_endpoints(path, text, *, declared=False):
    is_toml=path.lower().endswith('.toml')
    if not path.lower().endswith(".json") and not is_toml:
        return []
    known = PurePosixPath(path).name in {".mcp.json", "mcp.json"} or declared
    if not known and not any(key in text for key in ['"mcpServers"', '"mcp_servers"', '[mcp_servers']):
        return []
    obj = _config(text, 'toml' if is_toml else 'json')
    if obj is None:
        return []
    key = next((key for key in ("mcpServers", "mcp_servers", *(['servers'] if known else [])) if key in obj), None)
    if is_toml and key is None:
        return []
    servers = obj.get(key) if key else obj if known else None
    items = list(servers.items()) if isinstance(servers, dict) else list(enumerate(servers)) if isinstance(servers, list) else []
    rows = []
    for name, config in items[:100]:
        if not isinstance(config, dict) or "url" not in config:
            continue
        endpoint = canonical_endpoint(config["url"])
        # A line is asserted only if this exact decoded JSON value is unique.
        positions = []
        for token in re.finditer(r'"(?:\\.|[^"\\])*"', text):
            try:
                if json.loads(token[0]) == config["url"]:
                    positions.append(token.start())
            except ValueError:
                pass
        pointer = ("/" + key if key else "") + "/" + _pointer(name) + "/url"
        rows.append({"server_name": str(name)[:128], "endpoint": endpoint,
                     "line": text.count("\n", 0, positions[0])+1 if len(positions) == 1 else None,
                     "json_pointer": pointer, "endpoint_state": "configured" if endpoint else "unvalidated_configuration"})
    return rows


def endpoint_observations(path, text, *, declared=False):
    configured = configured_endpoints(path, text, declared=declared)
    endpoints = {row["endpoint"] for row in configured if row["endpoint"]}
    references = {}
    toml_config=path.lower().endswith('.toml') and '[mcp_servers' in text
    unparsed = (PurePosixPath(path).name in {".mcp.json", "mcp.json"} or declared or toml_config) and _config(text,'toml' if toml_config else 'json') is None
    for match in URL.finditer(text):
        value = match[0].rstrip(".,;:!?")
        while value and value[-1] in ")]}":
            close = value[-1]
            if value.count(close) <= value.count({")":"(", "]":"[", "}":"{"}[close]):
                break
            value = value[:-1]
        endpoint = canonical_endpoint(value)
        if endpoint is None or endpoint in endpoints:
            continue
        parsed = urlsplit(endpoint)
        if not unparsed and "mcp" not in (parsed.hostname or "").lower() and "/mcp" not in parsed.path.lower():
            continue
        prefix = text[text.rfind("\n", 0, match.start())+1:match.start()]
        state = "unvalidated_configuration" if unparsed else "requested" if REQUEST.search(prefix) else "mentioned"
        row = {"endpoint": endpoint, "line": text.count("\n", 0, match.start())+1, "endpoint_state": state}
        previous = references.get(endpoint)
        if previous is None or previous["endpoint_state"] == "mentioned" and state != "mentioned":
            references[endpoint] = row
    return configured + list(references.values())


def connector_inventory(text_sources):
    """Resolve local manifest declarations as package paths, without opening them."""
    sources = {row["path"]: row["text"] for row in text_sources}
    declared = {}
    for path, text in sources.items():
        if not path.endswith(".claude-plugin/plugin.json"):
            continue
        obj = _config(text)
        value = obj.get("mcpServers") if obj else None
        root = posixpath.dirname(posixpath.dirname(path))
        default_config = posixpath.join(root, '.mcp.json')
        if default_config in sources:
            declared.setdefault(default_config, path)
        for reference in value if isinstance(value, list) else [value]:
            if not isinstance(reference, str) or ":" in reference or "\\" in reference:
                continue
            resolved = posixpath.normpath(posixpath.join(root, reference))
            if resolved.startswith("../") or root and not resolved.startswith(root+"/"):
                continue
            if resolved in sources:
                declared[resolved] = path
    inventory = []
    limits = []
    for path, text in sources.items():
        known = PurePosixPath(path).name in {".mcp.json", "mcp.json"} or path in declared
        toml_config=path.lower().endswith('.toml') and '[mcp_servers' in text
        if (path.lower().endswith('.json') and (known or '"mcpServers"' in text or '"mcp_servers"' in text)) or toml_config:
            obj = _config(text,'toml' if toml_config else 'json')
            if obj is None:
                limits.append({"path":path, "reason":"MCP configuration is malformed or exceeds the bounded parser profile."})
            else:
                servers = obj.get('mcpServers', obj.get('mcp_servers', obj.get('servers',obj if known else {})))
                if not isinstance(servers, (dict, list)):
                    limits.append({"path":path, "reason":"Unsupported MCP server container shape."})
                elif len(servers) > 100:
                    limits.append({"path":path, "reason":"At most 100 remote server entries are inspected per MCP configuration."})
        for row in configured_endpoints(path, text, declared=path in declared):
            inventory.append(dict(row, path=path, declared_by=declared.get(path) or (path if path.endswith('.claude-plugin/plugin.json') else None),
                                  approval="not_evaluated", runtime_verified=False))
            if row['endpoint'] is None:
                limits.append({"path":path, "json_pointer":row['json_pointer'], "reason":"Malformed or unsupported endpoint URL; no endpoint approval can apply."})
    return {"schema":"injecticide-mcp-inventory/v1", "servers":inventory,
            "status":"partial" if limits else "complete_supported_input", "limits":limits,
            "scope":"Declared endpoints and package configuration references; runtime connection and server identity are unverified."}, declared
