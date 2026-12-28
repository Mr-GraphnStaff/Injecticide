"""Authored regression cases for evidence mapping, not a detection benchmark."""
import copy
import json

import pytest

from skill_sandbox.assurance_assessment import build_assurance_assessment, build_inventory_bom, load_assurance_catalog


def source(data, path="evidence.json"):
    return {"path": path, "text": json.dumps(data)}


def test_empty_scan_cannot_pass_runtime_or_system_controls():
    report = build_assurance_assessment({})
    assert report["controls"]
    assert report["status"] == "evidence_review_required"
    assert all(row["conformance"] == "not_determined" for row in report["controls"])
    assert all(row["status"] in {"requires_runtime_evidence", "requires_manual_review"} for row in report["controls"])
    assert all(row["applicability"] == "unknown" for row in report["controls"])


def test_observed_security_findings_are_counts_not_proof_of_exploitation():
    result = {"files": [{"findings": [{"id": "prompt_override"}, {"id": "prompt_override"}, {"id": "attacker_secret"}]}]}
    original = copy.deepcopy(result)
    report = build_assurance_assessment(result)
    assert result == original
    assert any(row["observation_status"] == "observed" for row in report["controls"])
    assert "attacker_secret" not in json.dumps(report)
    assert any(e.get("counts", {}).get("prompt_override") == 2 for row in report["controls"] for e in row["evidence"])


@pytest.mark.parametrize("data,kind", [
    ({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"name": "private"}]}, "cyclonedx"),
    ({"spdxVersion": "SPDX-2.3", "packages": [{"name": "private"}]}, "spdx"),
    ({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [{"type": "SpdxDocument", "name": "private"}]}, "spdx"),
])
def test_bom_detection_reports_declaration_without_certifying_or_echoing_names(data, kind):
    report = build_assurance_assessment({}, [source(data)])
    declaration = report["supply_chain_declarations"][0]
    assert declaration["kind"] == kind
    assert declaration["declared_items"] == 1
    assert declaration["status"] == "declared_unverified"
    assert declaration["schema_conformance"] == "not_assessed"
    assert "private" not in json.dumps(report)


def test_slsa_digest_correspondence_does_not_authenticate_issuer_or_build():
    digest = "a" * 64
    data = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": "private", "digest": {"sha256": digest}}], "predicate": {"builder": "untrusted"}}
    report = build_assurance_assessment({"governance_evidence": {"artifact_sha256": digest}}, [source(data)])
    assert report["supply_chain_declarations"][0]["artifact_digest_matches"] is True
    assert report["supply_chain_declarations"][0]["issuer_authenticated"] is False
    assert all(row["conformance"] == "not_determined" for row in report["controls"])
    data["subject"][0]["digest"]["sha256"] = "b" * 64
    assert build_assurance_assessment({"governance_evidence": {"artifact_sha256": digest}}, [source(data)])["supply_chain_declarations"][0]["artifact_digest_matches"] is False


def test_no_subject_digest_without_artifact_hash_is_unknown():
    data = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "subject": [], "predicate": {}}
    assert build_assurance_assessment({}, [source(data)])["supply_chain_declarations"][0]["artifact_digest_matches"] is None


def test_duplicate_json_keys_and_unsupported_statements_are_not_declarations():
    sources = [{"path": "bom.json", "text": '{"bomFormat":"CycloneDX","bomFormat":"Other","specVersion":"1.7"}'},
               source({"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://attacker.invalid/v1", "subject": [], "predicate": {}}),
               source({"@context": "https://attacker.invalid/context", "@graph": [{"type": "SpdxDocument"}]})]
    assert build_assurance_assessment({}, sources)["supply_chain_declarations"] == []


def test_large_json_and_declaration_counts_are_bounded_and_disclosed(monkeypatch):
    monkeypatch.setattr("skill_sandbox.assurance_assessment.MAX_DECLARATIONS", 1)
    report = build_assurance_assessment({}, [source({"bomFormat": "CycloneDX", "specVersion": "1.7"})] * 2)
    assert len(report["supply_chain_declarations"]) == 1
    assert "declaration_count" in report["inspection_limits"]
    monkeypatch.setattr("skill_sandbox.assurance_assessment.MAX_JSON_CHARS", 4)
    assert "json_input_size" in build_assurance_assessment({}, [source({"bomFormat": "CycloneDX"})])["inspection_limits"]


def test_sources_record_publication_status_and_local_mapping_ids():
    catalog = load_assurance_catalog()
    ids = {row["id"] for row in catalog["frameworks"]}
    assert {"etsi-baseline", "etsi-assessment", "cis-mcp", "slsa", "owasp-agentic", "owasp-skills", "owasp-mcp", "mitre-atlas",
            "nist-rmf", "nist-genai", "nist-ssdf", "a2a", "mcpb", "cisa-ai-bom", "asvs"} <= ids
    assert next(row for row in catalog["frameworks"] if row["id"] == "owasp-mcp")["publication_status"] == "beta"
    assert next(row for row in catalog["frameworks"] if row["id"] == "owasp-skills")["publication_status"] == "public_review"
    assert next(row for row in catalog["frameworks"] if row["id"] == "cis-mcp")["review_scope"] == "publication_announcement_only"
    assert all(row["id"].startswith("INJ-") and row["framework"] in ids for row in catalog["controls"])


def test_static_assessment_never_fetches_declared_schema_or_dependency(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("Network access in static assessment")
    monkeypatch.setattr("socket.create_connection", denied)
    report = build_assurance_assessment({}, [source({"bomFormat": "CycloneDX", "specVersion": "1.7", "$schema": "https://private.invalid/schema", "components": []})])
    assert report["supply_chain_declarations"][0]["declared_items"] == 0


def test_inventory_bom_is_deterministic_and_contains_only_measured_files():
    result = {"filename": "sample.skill", "governance_evidence": {"artifact_sha256": "a" * 64},
              "coverage": {"status": "complete_supported_content"},
              "inventory": [{"path": "demo/z.txt", "size": 4, "sha256": "b" * 64},
                            {"path": "demo/SKILL.md", "size": 12, "sha256": "c" * 64}]}
    original = copy.deepcopy(result)
    bom = build_inventory_bom(result)
    assert bom == build_inventory_bom(result)
    assert result == original
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.7"
    assert [row["name"] for row in bom["components"]] == ["demo/SKILL.md", "demo/z.txt"]
    assert bom["metadata"]["component"]["hashes"][0]["content"] == "a" * 64
    assert bom["components"][0]["hashes"][0]["content"] == "c" * 64
    assert not ({"dependencies", "vulnerabilities", "services", "declarations", "signature"} & set(bom))
    assert all(row["type"] == "file" for row in bom["components"])


def test_bom_unknown_hashes_and_partial_coverage_never_invent_digests():
    bom = build_inventory_bom({"coverage": {"status": "partial"}, "inventory": [{"path": "opaque.bin", "sha256": None}]})
    properties = {row["name"]: row["value"] for row in bom["properties"]}
    assert "hashes" not in bom["components"][0]
    assert "hashes" not in bom["metadata"]["component"]
    assert properties["injecticide:scan_coverage"] == "partial"
    assert properties["injecticide:files_without_measured_sha256"] == "1"
    assert properties["injecticide:runtime_verified"] == "false"


def test_bom_inventory_cap_and_invalid_record_omissions_are_explicit(monkeypatch):
    monkeypatch.setattr("skill_sandbox.assurance_assessment.MAX_PACKAGE_FILES", 2)
    bom = build_inventory_bom({"inventory": [{"path": "a"}, {}, {"path": "b"}]})
    properties = {row["name"]: row["value"] for row in bom["properties"]}
    assert [row["name"] for row in bom["components"]] == ["a"]
    assert properties["injecticide:omitted_records"] == "2"


def test_bom_duplicate_conflicting_path_does_not_choose_a_hash():
    bom = build_inventory_bom({"inventory": [{"path": "a", "sha256": "a" * 64}, {"path": "a", "sha256": "b" * 64}]})
    assert len(bom["components"]) == 1
    assert "hashes" not in bom["components"][0]
    assert next(row["value"] for row in bom["properties"] if row["name"] == "injecticide:duplicate_records") == "1"


def test_bom_falls_back_to_scan_files_without_network_or_source_mutation(monkeypatch):
    monkeypatch.setattr("socket.create_connection", lambda *args, **kwargs: pytest.fail("BOM export must remain offline"))
    assert build_inventory_bom({"files": [{"path": "only.txt"}]})["components"][0]["name"] == "only.txt"
