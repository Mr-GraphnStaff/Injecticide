"""Static extension evidence and bounded, offline remote-skill captures.

Sources reviewed 2026-12-28:
https://modelcontextprotocol.io/extensions/skills/overview
https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx
https://github.com/openai/mcp-extensions/blob/main/docs/spec.md
https://support.claude.com/en/articles/17153992-what-are-artifacts-and-how-do-i-use-them

``injecticide-mcp-skill-capture/v1`` is an Injecticide interchange format, NOT
an MCP wire format. Captures are uploaded data, never authenticated provenance.
This module never fetches URLs, executes code or treats declared permissions as
grants. Manifest hashes establish consistency with supplied bytes only.
"""
from __future__ import annotations

import base64
import hashlib
import re
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

try:
    from .package_formats import bounded_data, frontmatter, ParserLimitError
except ImportError:
    from package_formats import bounded_data, frontmatter, ParserLimitError

SCHEMA = "injecticide-extension-security/v1"
CAPTURE_SCHEMA = "injecticide-mcp-skill-capture/v1"
ARTIFACT_SCHEMA = "injecticide-artifact-evidence/v1"
PERMISSIONS = ("camera", "microphone", "geolocation", "clipboardWrite", "localNetwork", "loopbackNetwork")
SURFACES = ("mcp_app", "openai_extension", "remote_skill", "artifact", "webmcp")
REQUIRED_EVIDENCE = ("host_permissions", "host_csp", "remote_skill_integrity", "remote_skill_approval",
                     "artifact_runtime", "publisher_identity", "mcp_authorization")
MAX_DOCUMENTS = 500
MAX_LITERAL_CHARS = 64 * 1024 * 1024
MAX_NODES = 20000
MAX_ROWS = 1000
MAX_CAPTURE_RESOURCES = 200
MAX_CAPTURE_BYTES = 1024 * 1024
MAX_CAPTURE_DOCUMENTS = 32
SOURCES = {
    "mcp_apps": "https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx",
    "openai_extensions": "https://github.com/openai/mcp-extensions/blob/main/docs/spec.md",
    "remote_skills": "https://modelcontextprotocol.io/extensions/skills/overview",
    "artifacts": "https://support.claude.com/en/articles/17153992-what-are-artifacts-and-how-do-i-use-them",
}
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_WEBMCP = re.compile(r"\bdocument\s*\.\s*modelContext\b")


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _safe_skill_directory(name):
    """One virtual path component, never a filesystem extraction destination."""
    return (isinstance(name, str) and bool(name.strip()) and name not in {".", ".."}
            and not any(character in '/\\\x00<>:"|?*' or ord(character) < 32 or ord(character) == 127
                        for character in name)
            and not name.endswith((".", " ")))


def _uri(value):
    """A conservative capture profile: absolute, noncredentialed skill:// URIs."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        value.encode("utf-8")
        parsed = urlsplit(value)
        path = unquote(parsed.path)
        return (parsed.scheme == "skill" and bool(parsed.netloc) and not parsed.username and not parsed.password
                and not parsed.query and not parsed.fragment and "\\" not in path and "\x00" not in path
                and all(part not in {".", ".."} for part in path.split("/")))
    except (ValueError, UnicodeError):
        return False


def _source_documents(text_sources):
    documents, limits = [], []
    examined = 0
    for source in text_sources or []:
        if not isinstance(source, dict) or not isinstance(source.get("path"), str) or not isinstance(source.get("text"), str):
            continue
        if PurePosixPath(source["path"]).suffix.lower() != ".json":
            continue
        examined += 1
        if examined > MAX_DOCUMENTS:
            limits.append("json_document_budget")
            break
        try:
            value = bounded_data(source["text"])
        except (ValueError, RecursionError):
            limits.append("json_input_unreadable")
            continue
        documents.append((source["path"], value))
    return documents, sorted(set(limits))


def _capture(path, data):
    """Return safe assessment and decoded internal inputs; never return raw bytes."""
    report = {"path": path, "status": "invalid", "manifest_status": "invalid", "resources": [],
              "origin_authentication": "declared_unverified", "live_content": "unknown",
              "approval": "unknown", "content_scan_status": "unknown", "issues": []}
    projected = []
    issues = report["issues"]
    if "!/remote/" in path:
        issues.append("nested_remote_capture_unsupported")
        return report, projected
    skills, captured = data.get("skills"), data.get("captured_resources")
    server = data.get("server_id")
    if not isinstance(server, str) or not server.strip() or len(server) > 256:
        issues.append("capture_server_identity_missing_or_invalid")
    else:
        try:
            server.encode("utf-8")
        except UnicodeError:
            issues.append("capture_server_identity_missing_or_invalid")
    if not isinstance(skills, list) or not skills or len(skills) > MAX_CAPTURE_RESOURCES:
        issues.append("capture_skill_list_invalid")
    if not isinstance(captured, list) or len(captured) > MAX_CAPTURE_RESOURCES:
        issues.append("capture_resource_list_invalid")
    if issues:
        return report, projected
    supplied, total = {}, 0
    for resource in captured:
        if not isinstance(resource, dict) or not _uri(resource.get("uri")):
            issues.append("capture_resource_uri_unsupported_or_invalid")
            continue
        uri = resource["uri"]
        if uri in supplied:
            issues.append("capture_duplicate_resource_uri")
            continue
        encodings = [key for key in ("text", "base64") if key in resource]
        if len(encodings) != 1 or not isinstance(resource.get(encodings[0]), str):
            issues.append("capture_resource_encoding_invalid")
            continue
        try:
            raw = resource["text"].encode("utf-8") if encodings[0] == "text" else base64.b64decode(resource["base64"], validate=True)
        except (ValueError, UnicodeError):
            issues.append("capture_resource_encoding_invalid")
            continue
        total += len(raw)
        if total > MAX_CAPTURE_BYTES:
            issues.append("capture_byte_budget")
            break
        supplied[uri] = raw
    used, skill_uris, pending, dynamic = set(), set(), [], False
    for skill in skills:
        if not isinstance(skill, dict) or not _uri(skill.get("uri")) or not skill["uri"].endswith("/SKILL.md"):
            issues.append("capture_skill_uri_unsupported_or_invalid")
            continue
        uri = skill["uri"]
        if uri in skill_uris:
            issues.append("capture_duplicate_skill_uri")
            continue
        skill_uris.add(uri)
        expected_frontmatter, manifest = skill.get("frontmatter"), skill.get("resources")
        if not isinstance(expected_frontmatter, dict):
            issues.append("capture_frontmatter_missing_or_invalid")
            continue
        root = uri.rsplit("/", 1)[0]
        skill_directory = unquote(root.rsplit("/", 1)[-1])
        if not _safe_skill_directory(skill_directory):
            issues.append("capture_skill_directory_invalid")
            continue
        if manifest == "dynamic":
            dynamic = True
            report["resources"].append({"uri_sha256": _hash(uri), "status": "dynamic_unverified"})
            continue
        if not isinstance(manifest, list) or not manifest or len(manifest) > MAX_CAPTURE_RESOURCES:
            issues.append("capture_manifest_invalid")
            continue
        manifest_uris = set()
        for entry in manifest:
            if not isinstance(entry, dict) or not _uri(entry.get("uri")) or not entry["uri"].startswith(root + "/"):
                issues.append("capture_manifest_resource_outside_skill")
                continue
            member = entry["uri"]
            if member in manifest_uris:
                issues.append("capture_duplicate_manifest_uri")
                continue
            manifest_uris.add(member)
            digest, size = entry.get("digest"), entry.get("size")
            row = {"uri_sha256": _hash(member), "status": "invalid"}
            report["resources"].append(row)
            if not isinstance(digest, str) or not _DIGEST.fullmatch(digest) or type(size) is not int or size < 0:
                issues.append("capture_manifest_integrity_fields_invalid")
                continue
            row.update(sha256=digest[7:], size=size)
            raw = supplied.get(member)
            if raw is None:
                row["status"] = "missing"
                issues.append("capture_manifest_resource_missing")
                continue
            used.add(member)
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest[7:]:
                issues.append("capture_resource_integrity_mismatch")
                continue
            row["status"] = "consistent"
            try:
                text = raw.decode("utf-8")
            except UnicodeError:
                row["content_scan_status"] = "opaque_binary"
                if member == uri:
                    issues.append("capture_skill_frontmatter_invalid")
                continue
            if member == uri:
                try:
                    observed = frontmatter(text)
                except ValueError:
                    issues.append("capture_skill_frontmatter_invalid")
                    continue
                if (observed != expected_frontmatter or not isinstance(observed.get("name"), str)
                        or not isinstance(observed.get("description"), str)
                        or observed["name"] != unquote(root.rsplit("/", 1)[-1])):
                    issues.append("capture_skill_frontmatter_mismatch")
                    continue
            suffix = PurePosixPath(urlsplit(member).path).suffix
            suffix = suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,10}", suffix) else ".txt"
            name = "SKILL.md" if member == uri else _hash(member)[:16] + suffix
            virtual_path = path + "!/remote/" + _hash(uri)[:16] + "/" + skill_directory + "/" + name
            pending.append({"path": virtual_path, "text": text,
                            "artifact_role": "active" if member == uri else "reference",
                            "origin_metadata": {"server_id": server, "uri": member,
                                                "authentication": "declared_unverified", "capture_only": True}})
        if uri not in manifest_uris:
            issues.append("capture_manifest_skill_file_missing")
    if set(supplied) - used:
        issues.append("capture_unmanifested_resources")
    report["issues"] = sorted(set(issues))
    report["captured_bytes"] = total
    if not report["issues"] and not dynamic:
        report.update(status="consistent", manifest_status="consistent")
        projected = pending
    elif not report["issues"]:
        report.update(status="unknown", manifest_status="dynamic_unverified")
    return report, projected


def _captures(documents):
    reports, sources, limits = [], [], []
    decoded, resources = 0, 0
    for path, data in documents:
        if not isinstance(data, dict) or data.get("schema") != CAPTURE_SCHEMA:
            continue
        if len(reports) >= MAX_CAPTURE_DOCUMENTS:
            limits.append("capture_document_budget")
            break
        report, projected = _capture(path, data)
        decoded += report.get("captured_bytes", 0)
        resources += len(report["resources"])
        if decoded > MAX_CAPTURE_BYTES or resources > MAX_CAPTURE_RESOURCES:
            report.update(status="unknown", manifest_status="unknown")
            report["issues"].append("aggregate_capture_budget")
            reports.append(report)
            limits.append("aggregate_capture_budget")
            break
        reports.append(report)
        sources.extend(projected)
    return reports, sources, limits


def captured_skill_text_sources(text_sources):
    """Verified UTF-8 captures for the existing scanner, not an approval path.

    Input is the same scanned ``[{path, text, artifact_role}]`` list used by the
    package scanner. Returned sources are internal inputs and must be scanned,
    never copied into a report. Invalid or dynamic captures produce no inputs.
    """
    documents, _ = _source_documents(text_sources)
    return _captures(documents)[1]


def build_extension_security(result, text_sources):
    """Observe supported declarations without inferring host grants or safety."""
    documents, limits = _source_documents(text_sources)
    captures, _, capture_limits = _captures(documents)
    limits.extend(capture_limits)
    rows, permissions, hosts, surfaces = [], set(), set(), set()
    if captures:
        surfaces.add("remote_skill")
    nodes = 0
    dropped = 0

    def add(kind, path, status="declared", **details):
        nonlocal dropped
        if len(rows) >= MAX_ROWS:
            dropped += 1
            return
        rows.append({"kind": kind, "path": path, "status": status, **details})

    def permission_declarations(value, allowed, path, namespace):
        if not isinstance(value, dict):
            add("permission_declaration", path, "invalid", namespace=namespace)
            return
        for name, requested in value.items():
            if name not in allowed or not isinstance(requested, dict) or requested:
                add("permission_declaration", path, "invalid", namespace=namespace)
                continue
            permissions.add(name)
            add("permission_declaration", path, name=name, namespace=namespace,
                grant="unknown", enforcement="unknown")

    for path, data in documents:
        if isinstance(data, dict) and data.get("schema") == ARTIFACT_SCHEMA:
            # User-supplied hosted settings cannot authenticate platform state.
            surfaces.add("artifact")
            add("artifact_evidence", path, "declared_unverified", runtime="unknown", permissions="unknown")
        pending = [data]
        while pending:
            nodes += 1
            if nodes > MAX_NODES:
                limits.append("json_node_budget")
                break
            node = pending.pop()
            if isinstance(node, list):
                pending.extend(reversed(node))
                continue
            if not isinstance(node, dict):
                continue
            pending.extend(reversed(list(node.values())))
            meta = node.get("_meta")
            if not isinstance(meta, dict):
                continue
            ui = meta.get("ui")
            if ui is not None:
                surfaces.add("mcp_app")
                if not isinstance(ui, dict):
                    add("mcp_app_metadata", path, "invalid")
                else:
                    if "permissions" in ui:
                        permission_declarations(ui["permissions"], PERMISSIONS[:4], path, "mcp_apps")
                    if "csp" not in ui:
                        add("csp_declaration", path, "default_declared", default_policy="restrictive", enforcement="unknown")
                    elif not isinstance(ui["csp"], dict):
                        add("csp_declaration", path, "invalid")
                    else:
                        for field, values in ui["csp"].items():
                            if field not in {"connectDomains", "resourceDomains", "frameDomains", "baseUriDomains"}:
                                add("csp_declaration", path, "unknown", reason="unrecognized_csp_field")
                                continue
                            if not isinstance(values, list) or len(values) > 100:
                                add("csp_declaration", path, "invalid", directive=field)
                                continue
                            for value in values:
                                try:
                                    parsed = urlsplit(value) if isinstance(value, str) and len(value) <= 2048 else None
                                    valid = (parsed is not None and parsed.scheme in {"http", "https", "ws", "wss"}
                                             and bool(parsed.hostname) and not parsed.username and not parsed.password
                                             and not parsed.query and not parsed.fragment and parsed.path in {"", "/"})
                                    host = parsed.hostname if valid else None
                                except ValueError:
                                    host = None
                                if host:
                                    hosts.add(host.lower())
                                    add("csp_destination", path, directive=field, host=host.lower(), enforcement="unknown")
                                else:
                                    add("csp_destination", path, "invalid", directive=field)
                    visibility = ui.get("visibility", ["model", "app"])
                    if isinstance(visibility, list) and len(visibility) <= 2 and all(isinstance(item, str) and item in {"model", "app"} for item in visibility):
                        add("tool_visibility", path, audience=sorted(set(visibility)),
                            explicit="visibility" in ui, enforcement="unknown")
                    else:
                        add("tool_visibility", path, "invalid")
            openai = meta.get("openai/ui")
            if openai is not None:
                surfaces.add("openai_extension")
                if not isinstance(openai, dict):
                    add("openai_extension_metadata", path, "invalid")
                else:
                    if "permissions" in openai:
                        permission_declarations(openai["permissions"], PERMISSIONS[4:], path, "openai_desktop")
                    entries = openai.get("entrypoints")
                    if isinstance(entries, list):
                        for entry in entries[:100]:
                            kind = entry.get("type") if isinstance(entry, dict) else None
                            if isinstance(kind, str) and kind in {"global", "thread", "deepLink", "file"}:
                                add("openai_entrypoint", path, entrypoint=kind, runtime="unknown")
                            else:
                                add("openai_entrypoint", path, "unknown")
            if "openai/visibility" in meta or "ui/resourceUri" in meta:
                add("deprecated_ui_metadata", path, "review")
        if nodes > MAX_NODES:
            break
    # Literal API evidence is not proof code executes, nor that an HTML file was
    # created by any specific vendor. No LLM judgment or inferred permissions.
    literal_chars = 0
    literal_sources = 0
    for source in text_sources or []:
        if not isinstance(source, dict) or not isinstance(source.get("text"), str):
            continue
        path = source.get("path")
        if not isinstance(path, str):
            continue
        text = source["text"]
        if literal_chars + len(text) > MAX_LITERAL_CHARS:
            limits.append("source_literal_budget")
            break
        literal_chars += len(text)
        literal_sources += 1
        if _WEBMCP.search(text):
            surfaces.add("webmcp")
            add("webmcp_api_reference", path, "observed_literal", execution="unknown")
        if PurePosixPath(path).suffix.lower() in {".html", ".htm"}:
            surfaces.add("artifact")
            add("html_artifact_candidate", path, "candidate", vendor="unknown", runtime="unknown")
    if dropped:
        limits.append("observation_display_budget")
    if any(row["status"] == "invalid" for row in rows):
        limits.append("invalid_extension_declaration")
    if any(capture["status"] != "consistent" for capture in captures):
        limits.append("remote_skill_capture_incomplete")
    if any(row.get("content_scan_status") == "opaque_binary" for capture in captures for row in capture["resources"]):
        limits.append("remote_binary_not_inspected")
    integrity = (bool(captures) and not capture_limits
                 and not {"json_document_budget", "json_input_unreadable", "json_node_budget"}.intersection(limits)
                 and all(capture["status"] == "consistent" for capture in captures))
    evidence = {name: "unknown" for name in REQUIRED_EVIDENCE}
    if integrity:
        evidence["remote_skill_integrity"] = "consistent_capture"
    return {"schema": SCHEMA, "reviewed_on": "2026-12-28", "status": "partial" if limits else "complete_supported_input",
            "surfaces": sorted(surfaces), "permission_names": sorted(permissions), "network_hosts": sorted(hosts),
            "observations": rows, "observations_omitted": dropped, "remote_skills": captures,
            "evidence_status": evidence, "sources": SOURCES,
            "coverage": {"json_documents": len(documents), "literal_sources_examined": literal_sources,
                         "literal_characters_examined": literal_chars,
                         "literal_character_budget": MAX_LITERAL_CHARS,
                         "nodes_examined": min(nodes, MAX_NODES), "limits": sorted(set(limits)),
                         "scope": "Bounded JSON declarations and literal document.modelContext references in supplied text."},
            "limits": ["Declared metadata does not prove host support, authorization, permission grants or enforcement.",
                       "No remote resources are fetched; live server state and future content remain unknown.",
                       "Capture hashes establish consistency, not server identity, publisher trust or benign content.",
                       "Nested remote-skill captures are not recursively expanded.",
                       "Artifact HTML is a candidate; vendor origin, hosting, sharing and runtime behavior are unknown.",
                       "Computed-source metadata, dynamically constructed declarations and binary runtime behavior are not inferred."]}
