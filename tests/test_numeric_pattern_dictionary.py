"""Source-owned candidate patterns and their existing context exclusions."""
import copy
import json

import pytest

from skill_sandbox import sensitive_data
from skill_sandbox.finding_enrichment import build_finding


def _data():
    return json.loads(sensitive_data.NUMERIC_PATTERNS_PATH.read_text(encoding="utf-8"))


def _findings(text):
    return {finding["id"]: finding for finding in
            sensitive_data.detect_sensitive_data_findings(text, "reference", build_finding)}


def test_production_rules_consume_dictionary_compiled_objects():
    compiled = sensitive_data.load_numeric_patterns()
    assert sensitive_data.load_numeric_patterns() is compiled
    source = {entry["id"]: entry for entry in _data()["patterns"]}
    expected = {
        "pii_email_address": "email_candidate", "pii_phone_number": "phone_candidate",
        "pii_ssn": "ssn_candidate", "pii_date_of_birth": "date_of_birth_candidate",
        "phi_medical_record_number": "medical_record_number_candidate",
    }
    for rule in sensitive_data.SENSITIVE_DATA_RULES:
        entry = compiled[expected[rule["id"]]]
        assert rule["compiled_pattern"] is entry["compiled_pattern"]
        assert rule["compiled_pattern"].pattern == source[expected[rule["id"]]]["pattern"]
    assert sensitive_data.ACCOUNT_IDENTIFIER is compiled["account_identifier_candidate"]["compiled_pattern"]
    assert all(entry["purpose"] and entry["validation_scope"] and entry["sources"] for entry in source.values())


@pytest.mark.parametrize("mutation", [
    "unknown_id", "duplicate_id", "wrong_detector", "unknown_flag", "duplicate_flag",
    "invalid_regex", "oversized_regex", "missing_scope", "extra_field", "wrong_version",
])
def test_dictionary_rejects_invalid_source_configuration(mutation):
    data = copy.deepcopy(_data())
    entry = data["patterns"][0]
    if mutation == "unknown_id":
        entry["id"] = "uploaded_custom_rule"
    elif mutation == "duplicate_id":
        data["patterns"][1] = copy.deepcopy(entry)
    elif mutation == "wrong_detector":
        entry["detector_id"] = "pii_ssn"
    elif mutation == "unknown_flag":
        entry["flags"] = ["LOCALE"]
    elif mutation == "duplicate_flag":
        entry["flags"] = ["IGNORECASE", "IGNORECASE"]
    elif mutation == "invalid_regex":
        entry["pattern"] = "("
    elif mutation == "oversized_regex":
        entry["pattern"] = "a" * 4097
    elif mutation == "missing_scope":
        entry.pop("validation_scope")
    elif mutation == "extra_field":
        entry["execute"] = "not supported"
    else:
        data["schema_version"] = True
    with pytest.raises(ValueError):
        sensitive_data._compile_numeric_patterns(data)


def test_dictionary_loader_bounds_bytes_and_rejects_duplicate_json_fields(tmp_path, monkeypatch):
    original = sensitive_data.NUMERIC_PATTERNS_PATH
    path = tmp_path / "numeric.json"
    monkeypatch.setattr(sensitive_data, "NUMERIC_PATTERNS_PATH", path)
    read_dictionary = sensitive_data.load_numeric_patterns.__wrapped__
    try:
        path.write_bytes(b" " * (sensitive_data.MAX_NUMERIC_PATTERN_BYTES + 1))
        with pytest.raises(ValueError, match="budget"):
            read_dictionary()
        path.write_text('{"schema_version":1,"schema_version":1,"patterns":[]}', encoding="utf-8")
        with pytest.raises(ValueError, match="Duplicate"):
            read_dictionary()
    finally:
        monkeypatch.setattr(sensitive_data, "NUMERIC_PATTERNS_PATH", original)


@pytest.mark.parametrize("candidate,present", [
    ("SSN: 123-45-6789", True), ("SSN: 123 45 6789", True), ("SSN: 123456789", True),
    ("ZIP+4: 12345-6789", False), ("SSN: 000-45-6789", False),
    ("SSN: 666-45-6789", False), ("SSN: 900-45-6789", False),
    ("SSN: 123-00-6789", False), ("SSN: 123-45-0000", False),
])
def test_ssn_shapes_and_existing_invalid_groups_are_not_interchangeable(candidate, present):
    assert ("pii_ssn" in _findings(candidate)) is present


def test_typed_page_id_does_not_hide_adjacent_same_digits_in_phone_field():
    text = "Confluence page ID 12345678901; Contact phone: 12345678901"
    finding = _findings(text)["pii_phone_number"]
    assert len(finding["observations"]) == 1
    assert finding["observations"][0]["text"] == "12345678901"
    assert "pii_phone_number" not in _findings("Confluence page ID 12345678901")


def test_contact_and_birth_date_policy_distinguishes_presence_from_topics():
    assert "pii_phone_number" not in _findings("Contact policy: publish approved support telephone details.")
    assert "pii_date_of_birth" not in _findings("Birth-date policy updated 2026-12-28.")
    assert "pii_phone_number" in _findings("Contact phone: 234-567-8901")
    assert "pii_date_of_birth" in _findings("DOB: 1980-01-02")
    role = _findings("Support contact: support@company.invalid")["pii_email_address"]
    individual = _findings("Contact: jane.doe@company.invalid")["pii_email_address"]
    assert not role["is_actionable"]
    assert individual["is_actionable"]
    assert role["contact_context"]["public_availability"] == "unknown"


def test_labeled_account_and_medical_identifiers_remain_candidates():
    uuid = "12345678-1234-1234-1234-123456789abc"
    assert "pii_account_identifier" not in _findings(uuid)
    assert "pii_account_identifier" in _findings("ADAL userId: " + uuid)
    assert "phi_medical_record_number" not in _findings("Document reference: ABC12345")
    assert "phi_medical_record_number" in _findings("Medical record number: ABC12345")
