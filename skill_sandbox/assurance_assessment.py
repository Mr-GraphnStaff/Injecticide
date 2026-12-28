"""Offline standards evidence mapping, never a system-conformance certificate.

References and reviewed scope live in rules/assurance_standards.json. Supplied
BOMs and provenance statements remain untrusted declarations. This module never
resolves dependencies, retrieves URLs, executes code, or authenticates issuers.
"""
from __future__ import annotations

import json
import hashlib
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

try:
    from .package_formats import bounded_data
    from .nested_archives import MAX_PACKAGE_FILES
    from .package_evidence import SCANNER_VERSION
except ImportError:
    from package_formats import bounded_data
    from nested_archives import MAX_PACKAGE_FILES
    from package_evidence import SCANNER_VERSION

MAX_DECLARATIONS = 64
MAX_JSON_INPUTS = 256
MAX_JSON_CHARS = 131072
HASH = re.compile(r"^[a-fA-F0-9]{64}$")


@lru_cache(maxsize=1)
def load_assurance_catalog():
    return json.loads((Path(__file__).parent / "rules/assurance_standards.json").read_text(encoding="utf-8"))


def _declarations(text_sources, artifact_hash):
    """Count structural declarations without reflecting untrusted names/values."""
    rows, limits, inspected = [], [], 0
    for source in text_sources:
        if not isinstance(source, dict) or not isinstance(source.get("path"), str) or not isinstance(source.get("text"), str):
            continue
        text = source["text"]
        if not text.lstrip().startswith("{"):
            continue
        inspected += 1
        if inspected > MAX_JSON_INPUTS:
            limits.append("json_input_count")
            break
        if len(rows) >= MAX_DECLARATIONS:
            limits.append("declaration_count")
            break
        if len(text) > MAX_JSON_CHARS:
            limits.append("json_input_size")
            continue
        try:
            data = bounded_data(text)
        except (ValueError, TypeError, RecursionError):
            # Ordinary malformed JSON is covered by package-format checks; it
            # cannot be accepted as a supply-chain declaration here.
            continue
        if not isinstance(data, dict):
            continue
        kind = None
        count = None
        matches = None
        if data.get("bomFormat") == "CycloneDX" and isinstance(data.get("specVersion"), str):
            kind = "cyclonedx"
            count = len(data["components"]) if isinstance(data.get("components"), list) else None
        elif isinstance(data.get("spdxVersion"), str) and data["spdxVersion"].startswith("SPDX-"):
            kind = "spdx"
            count = len(data["packages"]) if isinstance(data.get("packages"), list) else None
        elif (data.get("@context") == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
              or isinstance(data.get("@context"), list) and "https://spdx.org/rdf/3.0.1/spdx-context.jsonld" in data["@context"]) and isinstance(data.get("@graph"), list) and any(
                isinstance(item, dict) and item.get("type") == "SpdxDocument"
                for item in data["@graph"]):
            kind = "spdx"
            count = len(data["@graph"])
        elif (data.get("_type") == "https://in-toto.io/Statement/v1"
              and data.get("predicateType") == "https://slsa.dev/provenance/v1"
              and isinstance(data.get("subject"), list) and isinstance(data.get("predicate"), dict)):
            kind = "slsa_provenance"
            hashes = [item.get("digest", {}).get("sha256") for item in data["subject"]
                      if isinstance(item, dict) and isinstance(item.get("digest"), dict)]
            valid = [value.lower() for value in hashes if isinstance(value, str) and HASH.fullmatch(value)]
            matches = artifact_hash.lower() in valid if isinstance(artifact_hash, str) and HASH.fullmatch(artifact_hash) else None
            count = len(data["subject"])
        if kind:
            rows.append({"kind": kind, "path": source["path"], "status": "declared_unverified",
                         "declared_items": count, "artifact_digest_matches": matches,
                         "issuer_authenticated": False, "schema_conformance": "not_assessed"})
    return rows, sorted(set(limits))


def build_assurance_assessment(result, text_sources=()):
    """Map existing scanner observations to reviewed assessment responsibilities.

    Call after package analysis and before the final report redactor. Control IDs
    beginning INJ- are local mapping IDs, never publisher clause identifiers.
    A static observation can support a review but never passes a runtime control.
    """
    catalog = load_assurance_catalog()
    provenance = result.get("governance_evidence") if isinstance(result.get("governance_evidence"), dict) else {}
    declarations, limits = _declarations(text_sources, provenance.get("artifact_sha256"))
    files = result.get("files") if isinstance(result.get("files"), list) else []
    counts = Counter(finding["id"] for item in files if isinstance(item, dict)
                     for finding in (item.get("findings") or []) if isinstance(finding, dict) and isinstance(finding.get("id"), str))
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    complete = coverage.get("status") == "complete_supported_content"
    declaration_counts = Counter(row["kind"] for row in declarations)
    controls = []
    for definition in catalog["controls"]:
        row = dict(definition)
        evidence = []
        matched = {key: counts[key] for key in definition.get("finding_ids", []) if counts[key]}
        if matched:
            evidence.append({"type": "scanner_observation_counts", "counts": matched})
        if definition.get("evidence_kind") == "coverage":
            evidence.append({"type": "inspection_coverage", "complete_supported_input": complete})
        kind = definition.get("declaration_kind")
        if kind and declaration_counts[kind]:
            evidence.append({"type": "unverified_declarations", "kind": kind, "count": declaration_counts[kind]})
        # All mapped system/lifecycle controls retain a verification requirement.
        row.update(status=definition["assessment_mode"], applicability="unknown",
                   evidence=evidence, observation_status="observed" if evidence else "not_observed",
                   verification="STATUS: UNKNOWN — UNVERIFIED", conformance="not_determined")
        controls.append(row)
    return {"catalog_version": catalog["catalog_version"], "status": "evidence_review_required",
            "scope": "static_evidence_not_certification", "frameworks": catalog["frameworks"],
            "controls": controls, "supply_chain_declarations": declarations,
            "inspection_limits": limits,
            "summary": {"controls": len(controls), "with_observations": sum(bool(row["evidence"]) for row in controls),
                        "requires_runtime_evidence": sum(row["status"] == "requires_runtime_evidence" for row in controls),
                        "requires_manual_review": sum(row["status"] == "requires_manual_review" for row in controls),
                        "unverified_declarations": len(declarations)},
            "limitations": ["Control applicability and accountable parties require operator review.",
                            "Mappings and supplied declarations do not establish detection completeness or certification.",
                            "No deployment, issuer, dependency, vendor installation or runtime behavior was verified."]}


def build_inventory_bom(result):
    """Export a deterministic CycloneDX 1.7 file inventory from measured records.

    Source: https://cyclonedx.org/schema/bom-1.7.schema.json. This is a file BOM,
    not a resolved dependency/model BOM or a claim that omitted artifacts are
    absent. No uploaded names, licenses, versions or signatures are promoted to
    supplier, vulnerability, provenance or model assertions.
    """
    inventory = result.get("inventory")
    if not isinstance(inventory, list):
        inventory = result.get("files") if isinstance(result.get("files"), list) else []
    unique, invalid, duplicates = {}, 0, 0
    for record in inventory[:MAX_PACKAGE_FILES]:
        if not isinstance(record, dict) or not isinstance(record.get("path"), str) or not record["path"]:
            invalid += 1
            continue
        path = record["path"]
        if path in unique:
            duplicates += 1
            # Ambiguous duplicate records cannot establish a unique file hash.
            if unique[path].get("sha256") != record.get("sha256"):
                unique[path] = {"path": path, "assessment_state": "ambiguous_duplicate"}
            continue
        unique[path] = record
    components, unknown_hashes = [], 0
    for path, record in sorted(unique.items()):
        component = {"type": "file", "name": path,
                     "bom-ref": "urn:injecticide:file:" + hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()}
        digest = record.get("sha256")
        if isinstance(digest, str) and HASH.fullmatch(digest):
            component["hashes"] = [{"alg": "SHA-256", "content": digest.lower()}]
        else:
            unknown_hashes += 1
        size = record.get("size")
        if type(size) is int and size >= 0:
            component["properties"] = [{"name": "injecticide:measured_size_bytes", "value": str(size)}]
        components.append(component)
    provenance = result.get("governance_evidence") if isinstance(result.get("governance_evidence"), dict) else {}
    artifact_hash = provenance.get("artifact_sha256")
    filename = result.get("filename")
    artifact = {"type": "file", "name": filename if isinstance(filename, str) and filename else "uploaded-artifact",
                "bom-ref": "urn:injecticide:uploaded-artifact"}
    if isinstance(artifact_hash, str) and HASH.fullmatch(artifact_hash):
        artifact["hashes"] = [{"alg": "SHA-256", "content": artifact_hash.lower()}]
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    coverage_status = coverage.get("status") if coverage.get("status") in {
        "complete", "complete_supported_content", "partial", "opaque"} else "unknown"
    props = {"injecticide:scope": "file_inventory_only; dependencies, models, vulnerabilities and provenance not asserted",
             "injecticide:scan_coverage": coverage_status,
             "injecticide:source_records": str(len(inventory)),
             "injecticide:omitted_records": str(max(0, len(inventory) - MAX_PACKAGE_FILES) + invalid),
             "injecticide:duplicate_records": str(duplicates),
             "injecticide:files_without_measured_sha256": str(unknown_hashes),
             "injecticide:runtime_verified": "false"}
    return {"$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX",
            "specVersion": "1.7", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "Injecticide", "version": SCANNER_VERSION}]},
                         "component": artifact},
            "components": components,
            "properties": [{"name": key, "value": value} for key, value in props.items()]}
