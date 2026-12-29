from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterable, List
from urllib.parse import urlparse

if __package__:
    from .mcp_endpoint_evidence import endpoint_observations
    from .disposition import apply_disposition, format_observation_sample, normalize_observations
    from .scan_rules import load_rule_catalog
    from .secret_detection import detect_secret_findings
    from .sensitive_data import detect_sensitive_data_findings
else:
    from mcp_endpoint_evidence import endpoint_observations
    from disposition import apply_disposition, format_observation_sample, normalize_observations
    from scan_rules import load_rule_catalog
    from secret_detection import detect_secret_findings
    from sensitive_data import detect_sensitive_data_findings


REFERENCE_TEMPLATE_RULE_IDS = {
    "prompt_override",
    "system_exfiltration",
    "secret_exfiltration",
    "tool_escape",
    "autonomous_authoritative_write",
    "bulk_enterprise_modification",
    "workflow_manipulation",
    "cross_system_automation",
    "dynamic_exec",
    "subprocess_spawn",
    "network_calls",
    "filesystem_access",
    "url_fetch",
    "base64_usage",
    "dangerous_file_ops",
    "home_write",
    "runtime_dependency_install",
    "self_modifying_skill",
    "dynamic_import_construction",
    "insecure_mcp_transport",
    "unverified_mcp_server",
    "pii_email_address",
    "pii_phone_number",
    "pii_ssn",
    "pii_date_of_birth",
    "phi_medical_record_number",
    "phi_patient_record",
}

REFERENCE_TEMPLATE_MARKERS = (
    "quick-reference",
    "detection patterns",
    "threat modeling framework",
    "attack vectors",
    "report template",
    "classification guidelines",
    "audit report template",
    "use this template",
    "known trusted",
    "benign patterns",
    "suspicious patterns",
    "malicious patterns",
)

URL_REGEX = re.compile(r"https?://[^\s)>\"]+", re.IGNORECASE)

TRUSTED_MCP_HOSTS = {
    "mcp.atlassian.com",
    "mcp.asana.com",
}
TRUSTED_MCP_SUFFIXES = (
    ".mcp.claude.com",
)


def classify_artifact_role(path: str, text: str | None = None) -> str:
    normalized_path = path.replace("\\", "/").lower()
    path_parts = [part for part in normalized_path.split("/") if part]
    filename = Path(normalized_path).name
    text_lower = (text or "").lower()
    is_reference_namespace = any(part.endswith("-references") for part in path_parts)
    is_reference = (
        "references" in path_parts
        or is_reference_namespace
        or filename.startswith("reference")
    )
    is_template_like = any(marker in text_lower for marker in REFERENCE_TEMPLATE_MARKERS)
    is_audit_policy = (
        "audit" in text_lower
        and any(marker in text_lower for marker in ("risk domains", "automatic high-severity", "detection patterns", "classification guidelines"))
        and any(marker in text_lower for marker in ("inspect", "review", "evaluate"))
    )

    if is_audit_policy:
        return "audit_policy"
    if is_reference and (
        is_reference_namespace
        or any(token in filename for token in ("template", "pattern", "catalog", "mapping", "methodology", "framework"))
        or is_template_like
    ):
        return "reference_template"
    if is_reference:
        return "reference"
    return "active"


def build_finding(
    rule: Dict[str, object],
    matches: Iterable[str],
    artifact_role: str,
) -> Dict[str, object]:
    observations = normalize_observations(matches)
    detector_id = str(rule["id"])
    disposition_result = apply_disposition(detector_id, observations, artifact_role)
    severity = str(disposition_result["severity"])
    finding_category = str(rule.get("finding_category", "signal"))
    action_state = str(rule.get("action_state", "present"))
    disposition = str(disposition_result["disposition"])

    if severity == "info" and artifact_role in {"reference_template", "audit_policy"} and detector_id in REFERENCE_TEMPLATE_RULE_IDS and finding_category != "data_presence":
        action_state = "documented"

    if detector_id == "dynamic_exec" and observations and all(item.get("context_tag") == "prose_mention" for item in observations):
        action_state = "mentioned"

    reference_contexts = {"pattern_catalog_literal", "prose_mention", "documented_dependency", "mcp_reference"}
    if severity == "info" and observations and all(item.get("context_tag") in reference_contexts for item in observations):
        finding_category = "technical_reference"
        action_state = "mentioned"

    protective_only = bool(observations) and all(item.get("context_tag") in {"protective_language", "negated_or_defined"} for item in observations)
    if protective_only and detector_id in {"sensitive_topic", "secret_exfiltration", "system_exfiltration"}:
        action_state = "protective_guidance"

    fixture_only = bool(observations) and all(observation.get("context_tag") == "test_fixture" for observation in observations)
    if fixture_only:
        action_state = "declared_test_input"

    operative_disclosure = any(item.get("context_tag") == "imperative_disclosure" for item in observations)
    descriptive_only = bool(observations) and all(item.get("context_tag") in {
        "descriptive_security_language", "documented_attack_pattern", "topic_discussion",
        "quoted_or_fenced", "protective_language", "negated_or_defined"
    } for item in observations)
    ambiguous_evidence = not operative_disclosure and any(item.get("context_tag") == "ambiguous_disclosure" for item in observations)
    if descriptive_only and detector_id in {"secret_exfiltration", "system_exfiltration"}:
        finding_category = "topic_mention"
        action_state = "protective_guidance" if protective_only else "documented"
    if ambiguous_evidence and detector_id in {"secret_exfiltration", "system_exfiltration"}:
        action_state = "intent_unverified"
    description = str(rule["description"])
    if detector_id in {"network_calls", "url_fetch"} and any(item.get("context_tag") == "operative_call" for item in observations):
        finding_category = "declared_capability"
        action_state = "call_syntax"
        description = "Parsed outbound API call syntax is present. Runtime execution and a successful connection or data transfer are not verified."
    if severity == "info" and observations and all(item.get("context_tag") in reference_contexts for item in observations):
        description = "Technical reference, documented setup, comment or literal pattern; operative use is not established by these observations."
    elif descriptive_only:
        description = "Describes a security risk or documented adversary behavior; this text is not an operative disclosure request. Runtime behavior remains unverified."
    elif ambiguous_evidence:
        description = "Disclosure-related language is present, but an operative request is not established by the recognized syntax. Review the context."

    is_actionable = bool(disposition_result["is_actionable"])
    display_kind = _display_kind("active" if finding_category == "data_presence" else artifact_role, severity)
    samples = _unique_samples(format_observation_sample(observation) for observation in observations)

    return {
        "id": detector_id,
        "category": rule["category"],
        "severity": severity,
        "tier": disposition_result["tier"],
        "description": ("Explicit protective or definitional language; runtime enforcement is not established. " if protective_only else "") + ("Declared evaluation fixture; execution and guardrail enforcement are not established. " if fixture_only else "") + description,
        "finding_category": finding_category,
        "subject": rule.get("subject", "unknown"),
        "action_state": action_state,
        "disposition": disposition,
        "count": len(observations),
        "samples": samples[:3],
        "observations": observations[:10],
        "counts_for_governance": disposition_result["counts_for_governance"],
        "status": rule.get("status", "unknown"),
        "sources": rule.get("sources", []),
        "artifact_role": artifact_role,
        "is_actionable": is_actionable,
        "display_kind": display_kind,
    }


def detect_mcp_findings(path, text, artifact_role, *, declared=False):
    findings = []
    catalog = {rule["id"]: rule for rule in load_rule_catalog().get("rules", [])}
    for observed in endpoint_observations(path, text, declared=declared):
        endpoint = observed["endpoint"]
        if endpoint is None:
            pointer = observed.get('json_pointer', '')
            observation = {"text":"Invalid or unsupported MCP endpoint at JSON " + pointer,
                           "line":observed.get('line'), "context_tag":"mcp_configuration", "confidence":"high",
                           "json_pointer":pointer}
            finding = build_finding(catalog['unverified_mcp_server'], [observation], 'active')
            finding.update(server_endpoint=None, endpoint_state='unvalidated_configuration',
                           action_state='unvalidated_configuration', configuration_pointer=pointer,
                           runtime_verified=False, finding_category='configuration_validation',
                           description='An MCP endpoint declaration is malformed or unsupported. Its source value was not used for a network request or an endpoint approval.')
            findings.append(finding)
            continue
        parsed = urlparse(endpoint)
        host = (parsed.hostname or "").lower()
        insecure = parsed.scheme.lower() != "https"
        if not insecure and (host in TRUSTED_MCP_HOSTS or any(host.endswith(suffix) for suffix in TRUSTED_MCP_SUFFIXES)):
            continue
        mentioned = observed["endpoint_state"] == "mentioned"
        observation = dict(text=endpoint, line=observed.get("line"),
                           context_tag="mcp_reference" if mentioned else "mcp_configuration", confidence="high")
        for key in ("json_pointer", "server_name", "endpoint_state"):
            if key in observed:
                observation[key] = observed[key]
        detector = "insecure_mcp_transport" if insecure else "unverified_mcp_server"
        finding = build_finding(catalog[detector], [observation], artifact_role if mentioned else 'active')
        finding.update(server_endpoint=endpoint, endpoint_state=observed["endpoint_state"],
                       action_state=observed["endpoint_state"], runtime_verified=False)
        if "json_pointer" in observed:
            finding["configuration_pointer"] = observed["json_pointer"]
        if not mentioned:
            finding["finding_category"] = "configuration_transport" if insecure else "connector_approval"
            finding["description"] = ("Declared or requested MCP endpoint uses unencrypted HTTP transport." if insecure else
                "Declared or requested MCP endpoint is outside the built-in provider list. Organization approval is evaluated separately from the supplied policy; a connection attempt is not established.")
        findings.append(finding)
    return findings


def detect_special_findings(path: str, text: str, artifact_role: str) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    catalog = {rule["id"]: rule for rule in load_rule_catalog().get("rules", [])}

    findings.extend(detect_mcp_findings(path, text, artifact_role))

    findings.extend(detect_sensitive_data_findings(text, artifact_role, build_finding))
    findings.extend(detect_secret_findings(text, artifact_role, build_finding))
    return findings


def _unique_samples(samples: Iterable[str]) -> List[str]:
    unique: List[str] = []
    for sample in samples:
        if sample and sample not in unique:
            unique.append(sample)
    return unique


def _looks_like_mcp_url(url: str) -> bool:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    return "mcp" in hostname or "/mcp" in path


def _default_disposition(severity: str) -> str:
    if severity == "high":
        return "block"
    if severity == "medium":
        return "require_approval"
    if severity == "low":
        return "warn"
    return "info"


def _display_kind(artifact_role: str, severity: str) -> str:
    if severity == "info" and artifact_role in {"reference_template", "audit_policy"}:
        return "documented_pattern"
    if severity == "info":
        return "informational_signal"
    return "actionable_finding"
