"""Offline extension evidence contracts; all packages and identities are synthetic."""
import base64
import copy
import hashlib
import json
from pathlib import PurePosixPath

import pytest

from skill_sandbox.extension_security import (
    ARTIFACT_SCHEMA, CAPTURE_SCHEMA, build_extension_security, captured_skill_text_sources,
)
from skill_sandbox.org_policy import evaluate_policy, validate_policy


def source(value, path="capture.json"):
    return {"path": path, "text": json.dumps(value), "artifact_role": "reference"}


def capture():
    skill = "---\nname: review\ndescription: Review synthetic material.\n---\nReview the supplied text.\n"
    raw = skill.encode()
    uri = "skill://review/SKILL.md"
    return {"schema": CAPTURE_SCHEMA, "server_id": "synthetic-server", "skills": [{"uri": uri,
            "frontmatter": {"name": "review", "description": "Review synthetic material."},
            "resources": [{"uri": uri, "digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "size": len(raw)}]}],
            "captured_resources": [{"uri": uri, "text": skill}]}


def assessment(value):
    return build_extension_security({}, [source(value)])


def policy(when, effect="block", enforcement="mandatory"):
    return {"schema": "injecticide-org-policy/v1", "organization": "Fictional Org", "policy_name": "Test",
            "compiled_date": "2026-12-28", "sources": [{"id": "S1", "title": "Synthetic policy"}],
            "rules": [{"id": "R1", "source": "S1", "title": "Test", "requirement": "Synthetic requirement",
                       "when": when, "effect": effect, "enforcement": enforcement, "approver": "Security"}]}


def test_permissions_namespaces_and_host_grants_are_separate():
    report = assessment({"_meta": {"ui": {"permissions": {"camera": {}, "clipboardWrite": {}}},
                                   "openai/ui": {"permissions": {"localNetwork": {}, "loopbackNetwork": {}}}}})
    assert report["permission_names"] == ["camera", "clipboardWrite", "localNetwork", "loopbackNetwork"]
    assert report["surfaces"] == ["mcp_app", "openai_extension"]
    assert all(row["grant"] == "unknown" for row in report["observations"] if row["kind"] == "permission_declaration")
    assert report["evidence_status"]["host_permissions"] == "unknown"


def test_malformed_unknown_permissions_do_not_become_requested_or_echo_values():
    report = assessment({"_meta": {"ui": {"permissions": {"camera": True, "password=synthetic-secret": {}, "localNetwork": {}}}}})
    assert report["permission_names"] == []
    assert "synthetic-secret" not in json.dumps(report)
    assert all(row["status"] == "invalid" for row in report["observations"] if row["kind"] == "permission_declaration")


def test_csp_hosts_only_and_absent_csp_is_restrictive_default_not_failure():
    report = assessment({"_meta": {"ui": {"csp": {"connectDomains": ["https://api.example.test", "https://user:synthetic-secret@example.test/", "https://example.test/?token=secret"]}}}})
    assert report["network_hosts"] == ["api.example.test"]
    assert "synthetic-secret" not in json.dumps(report)
    default = assessment({"_meta": {"ui": {}}})
    assert next(row for row in default["observations"] if row["kind"] == "csp_declaration")["default_policy"] == "restrictive"
    assert default["evidence_status"]["host_csp"] == "unknown"


def test_visibility_default_explicit_app_only_and_invalid():
    for ui, wanted, explicit in [({}, ["app", "model"], False), ({"visibility": ["app"]}, ["app"], True)]:
        row = next(row for row in assessment({"_meta": {"ui": ui}})["observations"] if row["kind"] == "tool_visibility")
        assert row["audience"] == wanted and row["explicit"] is explicit and row["enforcement"] == "unknown"
    report = assessment({"_meta": {"ui": {"visibility": ["admin"]}}})
    assert next(row for row in report["observations"] if row["kind"] == "tool_visibility")["status"] == "invalid"


def test_capture_integrity_and_frontmatter_projection_preserve_untrusted_origin():
    value = capture()
    report = assessment(value)
    assert report["remote_skills"][0]["status"] == "consistent"
    assert report["evidence_status"]["remote_skill_integrity"] == "consistent_capture"
    projected = captured_skill_text_sources([source(value)])
    assert len(projected) == 1 and projected[0]["path"].endswith("/SKILL.md")
    assert PurePosixPath(projected[0]["path"]).parent.name == "review"
    assert projected[0]["origin_metadata"]["authentication"] == "declared_unverified"
    assert value["captured_resources"][0]["text"] not in json.dumps(report)
    assert report["remote_skills"][0]["content_scan_status"] == "unknown"


def test_generic_capture_keeps_verified_skill_name_for_portable_directory_check():
    from skill_sandbox.app import scan_upload
    result = scan_upload(json.dumps(capture()).encode("utf-8"), "capture.json", target_runtime="generic")
    skill = next(row for row in result["package_analysis"]["skills"] if "!/remote/" in row["path"])
    directory_check = next(row for row in skill["portable_checks"] if row["id"] == "name_directory_match")
    assert directory_check["status"] == "pass"


@pytest.mark.parametrize("change,issue", [
    (lambda c: c["skills"][0]["resources"][0].update(digest="sha256:" + "0" * 64), "capture_resource_integrity_mismatch"),
    (lambda c: c["captured_resources"].clear(), "capture_manifest_resource_missing"),
    (lambda c: c["skills"][0]["frontmatter"].update(name="other"), "capture_skill_frontmatter_mismatch"),
    (lambda c: c["captured_resources"].append(copy.deepcopy(c["captured_resources"][0])), "capture_duplicate_resource_uri"),
    (lambda c: c["skills"][0]["resources"].append({"uri": "skill://other/script.py", "digest": "sha256:" + "0" * 64, "size": 0}), "capture_manifest_resource_outside_skill"),
])
def test_invalid_captures_never_project_inputs(change, issue):
    value = capture()
    change(value)
    assert issue in assessment(value)["remote_skills"][0]["issues"]
    assert captured_skill_text_sources([source(value)]) == []


def test_dynamic_capture_and_claimed_approval_do_not_grant_trust():
    value = capture()
    value["skills"][0]["resources"] = "dynamic"
    value["captured_resources"] = []
    value["approved"] = True
    report = assessment(value)
    assert report["remote_skills"][0]["status"] == "unknown"
    assert report["remote_skills"][0]["approval"] == "unknown"
    assert captured_skill_text_sources([source(value)]) == []


def test_binary_capture_is_integrity_checked_but_not_projected_as_text():
    value = capture()
    raw, uri = b"\xff\x00\xfe", "skill://review/assets/sample.bin"
    value["skills"][0]["resources"].append({"uri": uri, "digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "size": len(raw)})
    value["captured_resources"].append({"uri": uri, "base64": base64.b64encode(raw).decode()})
    report = assessment(value)
    assert report["remote_skills"][0]["status"] == "consistent"
    assert any(row.get("content_scan_status") == "opaque_binary" for row in report["remote_skills"][0]["resources"])
    assert len(captured_skill_text_sources([source(value)])) == 1


def test_binary_skill_entrypoint_cannot_claim_manifest_consistency():
    value = capture()
    raw = b"\xff\x00\xfe"
    resource = value["skills"][0]["resources"][0]
    resource.update(digest="sha256:" + hashlib.sha256(raw).hexdigest(), size=len(raw))
    value["captured_resources"] = [{"uri": resource["uri"], "base64": base64.b64encode(raw).decode("ascii")}]
    report = assessment(value)
    assert report["remote_skills"][0]["status"] == "invalid"
    assert "capture_skill_frontmatter_invalid" in report["remote_skills"][0]["issues"]
    assert report["evidence_status"]["remote_skill_integrity"] == "unknown"
    assert captured_skill_text_sources([source(value)]) == []


@pytest.mark.parametrize("directory", ["%2F", "%5C", "%00", ".", "..", "%2E%2E", "bad%3Aname"])
def test_capture_skill_directory_cannot_supply_virtual_path_segments(directory):
    value = capture()
    uri = "skill://server/" + directory + "/SKILL.md"
    value["skills"][0]["uri"] = uri
    value["skills"][0]["resources"][0]["uri"] = uri
    value["captured_resources"][0]["uri"] = uri
    assert assessment(value)["remote_skills"][0]["status"] == "invalid"
    assert captured_skill_text_sources([source(value)]) == []


def test_aggregate_capture_budget_is_shared_and_reports_incomplete(monkeypatch):
    from skill_sandbox import extension_security as ext
    monkeypatch.setattr(ext, "MAX_CAPTURE_DOCUMENTS", 1)
    inputs = [source(capture(), "first.json"), source(capture(), "second.json")]
    report = build_extension_security({}, inputs)
    assert report["status"] == "partial"
    assert "capture_document_budget" in report["coverage"]["limits"]
    assert len(captured_skill_text_sources(inputs)) == 1


def test_json_budgets_duplicate_keys_and_hostile_shapes_are_reported(monkeypatch):
    from skill_sandbox import extension_security as ext
    report = build_extension_security({}, [{"path": "bad.json", "text": '{"_meta":{},"_meta":{}}'}])
    assert report["status"] == "partial" and "json_input_unreadable" in report["coverage"]["limits"]
    monkeypatch.setattr(ext, "MAX_NODES", 1)
    assert assessment({"nested": {"_meta": {"ui": {}}}})["status"] == "partial"


@pytest.mark.parametrize("value", [
    {"_meta": {"ui": {"visibility": [{}]}}},
    {"_meta": {"openai/ui": {"entrypoints": [{"type": []}]}}},
    {"_meta": {"ui": {"csp": {"connectDomains": [{}, []]}}}},
])
def test_hostile_nested_types_do_not_raise_or_echo(value):
    assert assessment(value)["schema"] == "injecticide-extension-security/v1"


def test_invalid_unicode_capture_uri_is_an_explicit_invalid_capture():
    value = capture()
    value["skills"][0]["uri"] = "skill://review/\ud800/SKILL.md"
    assert assessment(value)["remote_skills"][0]["status"] == "invalid"


def test_invalid_unicode_capture_server_is_not_projected_to_pipeline_hashing():
    value = capture()
    value["server_id"] = "\ud800"
    assert assessment(value)["remote_skills"][0]["status"] == "invalid"
    assert captured_skill_text_sources([source(value)]) == []


def test_nested_capture_is_not_recursively_claimed_complete():
    inputs = [source(capture(), "outer.json!/remote/1234/nested.json")]
    report = build_extension_security({}, inputs)
    assert report["status"] == "partial"
    assert "nested_remote_capture_unsupported" in report["remote_skills"][0]["issues"]
    assert captured_skill_text_sources(inputs) == []


def test_html_is_only_candidate_and_webmcp_only_literal_observation():
    report = build_extension_security({}, [{"path": "view.html", "text": "<script>document.modelContext.registerTool({});</script>"}])
    assert report["surfaces"] == ["artifact", "webmcp"]
    assert report["evidence_status"]["artifact_runtime"] == "unknown"
    assert all(row.get("vendor", "unknown") == "unknown" for row in report["observations"])
    declared = assessment({"schema": ARTIFACT_SCHEMA, "runtime_verified": True})
    assert declared["evidence_status"]["artifact_runtime"] == "unknown"


def test_literal_inspection_reaches_late_file_and_late_text():
    inputs = [{"path": f"reference-{i}.md", "text": "ordinary reference"} for i in range(600)]
    inputs.append({"path": "last.js", "text": " " * (1024 * 1024) + "document.modelContext.registerTool({});"})
    report = build_extension_security({}, inputs)
    assert report["status"] == "complete_supported_input"
    assert report["surfaces"] == ["webmcp"]
    assert report["coverage"]["literal_sources_examined"] == len(inputs)
    assert any(row["path"] == "last.js" for row in report["observations"])


def test_literal_character_limit_records_incomplete_inspection(monkeypatch):
    from skill_sandbox import extension_security as ext
    monkeypatch.setattr(ext, "MAX_LITERAL_CHARS", 10)
    report = build_extension_security({}, [{"path": "large.js", "text": " " * 11}])
    assert report["status"] == "partial"
    assert report["coverage"]["literal_sources_examined"] == 0
    assert "source_literal_budget" in report["coverage"]["limits"]


def test_new_policy_conditions_validate_and_observed_permissions_match():
    result = {"files": [], "extension_security": assessment({"_meta": {"ui": {"permissions": {"camera": {}}}}})}
    evaluated = evaluate_policy(policy({"extension_permission": "camera"}), result)
    assert evaluated["decision"] == "block"
    assert evaluated["rules"][0]["evaluation_status"] == "matched"
    assert evaluated["organization_disposition"] == "block"


def test_missing_assessment_cannot_silently_pass_or_allow():
    for effect in ("block", "allow", "warn", "require_approval"):
        evaluated = evaluate_policy(policy({"extension_permission": "camera"}, effect), {"files": [], "risk_classification": {"recommendation": "allow", "overall_risk": "low"}})
        assert evaluated["rules"][0]["evaluation_status"] == "unknown"
        assert evaluated["decision"] == "require_approval"
        assert evaluated["organization_disposition"] == "require_approval"


def test_three_valued_combinations_do_not_override_known_false_or_true():
    result = {"files": [], "risk_classification": {"recommendation": "allow", "overall_risk": "low"}}
    unknown = {"extension_surface": "mcp_app"}
    false = {"finding": "hardcoded_secret"}
    true = {"risk_at_least": "low"}
    for condition, state in [({"all": [unknown, false]}, "not_matched"),
                             ({"any": [unknown, true]}, "matched"),
                             ({"all": [unknown, true]}, "unknown")]:
        assert evaluate_policy(policy(condition), result)["rules"][0]["evaluation_status"] == state


def test_required_evidence_unknown_matches_without_inventing_host_verification():
    result = {"files": [], "extension_security": assessment({"_meta": {"ui": {}}})}
    evaluated = evaluate_policy(policy({"required_evidence": "host_csp"}, "require_approval"), result)
    assert evaluated["decision"] == "require_approval" and evaluated["rules"][0]["triggered"]
    assert validate_policy(policy({"required_evidence": "host_csp"}, "allow"))[1]


def test_known_absence_in_supported_declarations_is_not_runtime_absence():
    result = {"files": [], "extension_security": assessment({"_meta": {"ui": {}}})}
    evaluated = evaluate_policy(policy({"extension_permission": "camera"}), result)
    assert evaluated["rules"][0]["evaluation_status"] == "not_matched"
    assert result["extension_security"]["evidence_status"]["host_permissions"] == "unknown"
