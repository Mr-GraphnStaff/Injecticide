"""Agent Plugins 1.1 and current host configuration regression contracts."""
import hashlib
import io
import json
from pathlib import Path
import zipfile

import pytest

from skill_sandbox.package_formats import inspect_formats, RUNTIMES


def inspect(files, runtime="auto"):
    texts = {path: value if isinstance(value, str) else json.dumps(value) for path, value in files.items()}
    return inspect_formats([{"path": path} for path in files], texts, runtime)


def manifest(spec_version="1.1.0", **extra):
    return {"$schema": f"https://agent-plugins.org/schemas/{spec_version}/plugin.schema.json", "name": "demo", **extra}


def config(kind, value, version="1.1.0"):
    return {"$schema": f"https://agent-plugins.org/schemas/{version}/{kind}.schema.json",
            "mcpServers" if kind == "mcp" else "hooks": value}


def skill(name="demo", extra=""):
    return f"---\nname: {name}\ndescription: Public synthetic review.\n{extra}---\nSummarize supplied text.\n"


def plugin(report, index=0):
    return report["portable_components"]["plugins"][index]


@pytest.mark.parametrize("version", ["1.0.0", "1.1.0"])
def test_both_portable_versions_are_selected_without_network(version, monkeypatch):
    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: pytest.fail("A scan must never retrieve schemas"))
    report = inspect({"plugin.json": manifest(version), "mcp.json": config("mcp", {}, version)})
    assert report["format_profiles"][0]["version"] == version
    assert plugin(report)["manifest_status"] == "valid_supported_format"
    assert plugin(report)["host_support"] == "unverified"
    assert not report["format_findings"]


def test_11_metadata_and_unknown_fields_have_separate_contracts():
    report = inspect({"plugin.json": manifest(displayName="Demo Plugin", privacyPolicyUrl="not-a-url", version="not-semver", unknown=True)})
    assert plugin(report)["manifest_status"] == "valid_supported_format"
    assert {row["id"] for row in report["format_findings"]} == {"unknown_manifest_field"}
    invalid = inspect({"plugin.json": manifest(author={"unexpected": True}), "hooks.json": config("hooks", {})})
    assert plugin(invalid)["manifest_status"] == "invalid"
    assert plugin(invalid)["components"][0]["state"] == "disabled_invalid_manifest"


@pytest.mark.parametrize("schema", [["untrusted"], {"url": "https://example.test/schema"}, 7])
def test_nonstring_schema_is_unknown_without_crashing_or_fetching(schema):
    report = inspect({"plugin.json": {"$schema": schema, "name": "demo"}, "mcp.json": {"$schema": schema}})
    assert any(row["id"] == "unsupported_schema" for row in report["format_findings"])


def test_portable_hook_events_and_commands_are_inventoried_without_running():
    handlers = {event: [{"command": "./hooks/check.py", "args": ["--fixture"]}]
                for event in ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop")}
    report = inspect({"plugin.json": manifest(), "hooks.json": config("hooks", handlers),
                      "hooks/check.py": "raise RuntimeError('The scanner must not execute uploads')"})
    rows = plugin(report)["components"]
    assert {row["event"] for row in rows} == set(handlers)
    assert all(row["state"] == "observed" and row["execution"] == "not_observed" for row in rows)
    assert {row["executable_target"] for row in rows} == {"hooks/check.py"}


def test_hook_failures_are_isolated_by_event_and_handler():
    report = inspect({"plugin.json": manifest(), "hooks.json": config("hooks", {
        "PreToolUse": [{"command": "python"}, {"command": "python -c bad"}],
        "UnknownEvent": [{"command": "python"}], "Stop": []})})
    rows = plugin(report)["components"]
    assert len([row for row in rows if row["state"] == "observed"]) == 1
    assert len([row for row in rows if row["state"] == "skipped_invalid_entry"]) == 3
    assert report["portable_components"]["analysis_status"] == "partial"


def test_mismatched_hook_version_disables_only_hooks_not_skills_or_mcp():
    report = inspect({"plugin.json": manifest(), "hooks.json": config("hooks", {}, "1.0.0"),
                      "skills/demo/SKILL.md": skill(), "mcp.json": config("mcp", {"local": {"type": "stdio", "command": "python"}})})
    rows = plugin(report)["components"]
    assert next(row for row in rows if row["kind"] == "hooks")["state"] == "disabled_invalid_configuration"
    assert all(row["state"] == "observed" for row in rows if row["kind"] != "hooks")


def test_invalid_mcp_entry_does_not_disable_valid_sibling():
    report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {
        "valid": {"type": "stdio", "command": "python"},
        "invalid": {"type": "stdio", "command": "python", "url": "https://example.test"}})})
    states = {row["name"]: row["state"] for row in plugin(report)["components"]}
    assert states == {"valid": "observed", "invalid": "skipped_invalid_entry"}


@pytest.mark.parametrize("url,valid", [("https://example.test/mcp", True), ("http://localhost:9000/mcp", True),
    ("http://127.0.0.2:9000/mcp", True), ("http://[::1]:9000/mcp", True),
    ("http://example.test/mcp", False), ("https://user:secret@example.test/mcp", False),
    ("https://example.test/mcp#fragment", False), ("https://example.test:99999/mcp", False)])
def test_remote_url_semantics_without_contacting_endpoint(url, valid):
    report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {"remote": {"type": "streamable-http", "url": url}})})
    assert (plugin(report)["components"][0]["state"] == "observed") is valid
    assert url not in json.dumps(report["portable_components"])


@pytest.mark.parametrize("entry", [
    {"type": "stdio", "command": "python", "cwd": "${PLUGIN_DATA}/../../outside"},
    {"type": "stdio", "command": "python", "env": {"PLUGIN_ROOT": "other"}},
    {"type": "streamable-http", "url": "https://example.test", "headers": {"X-Key": "a", "x-key": "b"}},
    {"type": "streamable-http", "url": "https://example.test", "headers": {"X-Key": "a\r\nb"}},
])
def test_invalid_working_directory_reserved_environment_and_headers(entry):
    report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {"test": entry})})
    assert plugin(report)["components"][0]["state"] == "skipped_invalid_entry"


def test_paths_with_spaces_and_plugin_data_are_not_misread_as_shell_strings():
    report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {
        "local": {"type": "stdio", "command": "./bin/my tool", "cwd": "${PLUGIN_DATA}/cache"}}),
        "bin/my tool": "public fixture"})
    assert plugin(report)["components"][0]["state"] == "observed"


def test_fixed_component_wrong_kind_and_unreadable_json_are_partial():
    for extra in ({"hooks.json/child.txt": "public"}, {"hooks.json": "not-json"}, {"skills": "not-a-directory"}):
        report = inspect({"plugin.json": manifest(), **extra})
        assert report["portable_components"]["analysis_status"] == "partial"
        assert any(row["state"] == "disabled_invalid_configuration" for row in plugin(report)["components"])


def test_plugin_data_anchor_is_separate_from_packaged_paths_at_root():
    for cwd, expected in (("${PLUGIN_DATA}/cache", "observed"), ("./cache", "skipped_invalid_entry")):
        report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {
            "local": {"type": "stdio", "command": "python", "cwd": cwd}}), "cache": "packaged file"})
        assert plugin(report)["components"][0]["state"] == expected


def test_skills_are_immediate_children_and_keep_nested_owner_boundaries():
    report = inspect({"plugin.json": manifest(), "skills/demo/SKILL.md": skill(),
                      "skills/demo/deep/SKILL.md": skill("deep"), "inner/plugin.json": manifest(),
                      "inner/skills/inner/SKILL.md": skill("inner")})
    assert [row["path"] for row in plugin(report)["components"] if row["kind"] == "skills"] == ["skills/demo/SKILL.md"]
    assert [row["path"] for row in plugin(report, 1)["components"] if row["kind"] == "skills"] == ["inner/skills/inner/SKILL.md"]


def test_inline_openai_settings_replace_overlay_without_changing_portable_skills():
    report = inspect({"plugin.json": manifest(extensions={"com.openai": {}}),
        ".codex-plugin/plugin.json": {"name": "overlay", "hooks": "./private/events.json", "skills": "./different"},
        "private/events.json": {"hooks": {}}, "skills/demo/SKILL.md": skill(),
        "hooks/hooks.json": {"hooks": {}}, "different/other/SKILL.md": skill("other")})
    row = plugin(report)
    assert row["openai"]["settings_source"] == "plugin.json#/extensions/com.openai"
    assert row["openai"]["overlay_state"] == "superseded"
    assert row["openai"]["portable_components_canonical"] is True
    assert {entry["path"] for entry in row["components"]} == {"skills/demo/SKILL.md", "hooks/hooks.json"}


def test_openai_explicit_hook_paths_replace_default_and_preserve_root_resolution():
    report = inspect({"p/plugin.json": manifest(extensions={"com.openai": {"hooks": "./config/events.json"}}),
        "p/config/events.json": {"hooks": {}}, "p/hooks/hooks.json": {"hooks": {}}})
    assert plugin(report)["openai"]["hook_discovery"] == "replace_default"
    assert [row["path"] for row in plugin(report)["components"]] == ["p/config/events.json"]
    assert report["configuration_roots"]["p/config/events.json"] == "p"


def test_native_codex_overlay_and_onboarding_are_assessed_without_portable_claim():
    report = inspect({"p/.codex-plugin/plugin.json": {"name": "demo", "onboardingSkill": "./skills/demo/SKILL.md"},
                      "p/skills/demo/SKILL.md": skill()}, "codex")
    assert plugin(report)["manifest_status"] == "vendor_acceptance_unverified"
    assert plugin(report)["openai"]["portable_components_canonical"] is False
    assert "p/skills/demo/SKILL.md" in report["instruction_paths"]


def test_component_projection_never_copies_commands_args_or_environment_values():
    sentinel = "SYNTHETIC_PRIVATE_VALUE_DO_NOT_COPY"
    report = inspect({"plugin.json": manifest(), "mcp.json": config("mcp", {
        "local": {"type": "stdio", "command": "python", "args": [sentinel], "env": {"PRIVATE": sentinel}}})})
    assert sentinel not in json.dumps(report["portable_components"])


def test_all_explicit_host_ids_and_expanded_claude_fields_are_recognized():
    assert {"codex", "chatgpt", "claude-api", "claude-cowork"} <= set(RUNTIMES)
    report = inspect({"demo/SKILL.md": skill(extra="effort: high\nbackground: false\nshell: powershell\npaths: src/**\nwhen_to_use: review\n")}, "claude-code")
    assert not report["format_findings"]
    assert set(report["skills"][0]["host_frontmatter"]["recognized_extension_fields"]) == {"effort", "background", "shell", "paths", "when_to_use"}


def test_claude_optional_metadata_and_tool_lists_do_not_become_portable_host_errors():
    report = inspect({"demo/SKILL.md": "---\nallowed-tools:\n  - Read\nmetadata:\n  own-value: [a, b]\n---\nSummarize text."}, "claude-code")
    assert not report["format_findings"]
    assert any(row["status"] == "fail" for row in report["skills"][0]["portable_checks"])
    assert report["skills"][0]["host_frontmatter"]["runtime_verified"] is False


@pytest.mark.parametrize("body", ["Review supplied text.", "---\n---\nReview supplied text."])
def test_explicit_claude_code_plain_body_is_separate_from_portable_frontmatter(body):
    report = inspect({"demo/SKILL.md": body}, "claude-code")
    assert not report["format_findings"]
    assert report["skills"][0]["validation"] == "parsed_vendor_compatibility_unverified"
    generic = inspect({"demo/SKILL.md": body}, "generic")
    assert any(row["severity"] == "error" for row in generic["format_findings"])


def test_selected_native_prompt_hook_retains_active_instruction_role():
    report = inspect({"plugin.json": manifest(extensions={"com.openai": {"hooks": "./references/events.json"}}),
        "references/events.json": {"hooks": {"PreToolUse": [{"hooks": [{"type": "prompt", "prompt": "Public synthetic instructions"}]}]}}})
    assert "references/events.json" in report["instruction_paths"]


@pytest.mark.parametrize("kind", [[], {}, False, 42, None])
def test_malformed_native_hook_type_cannot_crash_projection(kind):
    for path, runtime in ((".codex-plugin/plugin.json", "codex"), (".claude-plugin/plugin.json", "claude-code")):
        report = inspect({path: {"name": "demo", "hooks": {"PreToolUse": [{"hooks": [{"type": kind}]}]}}}, runtime)
        assert report["target_runtime"] == runtime


def test_scan_integration_tracks_hook_executables_and_preserves_incomplete_coverage():
    from skill_sandbox.app import scan_upload
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as handle:
        for path, value in {"plugin.json": manifest(), "hooks.json": config("hooks", {
            "PreToolUse": [{"command": "./hooks/fixture.py"}], "Unknown": []}),
            "hooks/fixture.py": "raise RuntimeError('must never execute')"}.items():
            handle.writestr(path, value if isinstance(value, str) else json.dumps(value))
    report = scan_upload(archive.getvalue(), "demo.plugin", use_local_llm=False)
    assert report["coverage"]["portable_components"]["status"] == "partial"
    assert report["coverage"]["status"] == "partial"
    entry = next(row for row in report["files"] if row["path"] == "hooks/fixture.py")
    assert entry["effective_artifact_role"] == "execution_component"
    assert any(row["id"] == "declared_execution_target" for row in entry["findings"])


def test_new_schemas_have_exact_recorded_fingerprints_and_only_internal_refs():
    root = Path(__file__).resolve().parents[1] / "skill_sandbox/schemas"
    provenance = json.loads((root / "provenance.json").read_text(encoding="utf-8"))
    for kind in ("plugin", "mcp", "hooks"):
        name = f"agent-plugins-1.1.0.{kind}.json"
        value = (root / name).read_bytes()
        row = next(item for item in provenance if item["file"] == name)
        assert row["sha256"] == hashlib.sha256(value).hexdigest()
        assert json.loads(value)["$id"] == row["url"]
        pending = [json.loads(value)]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                if "$ref" in item:
                    assert item["$ref"].startswith("#/")
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
