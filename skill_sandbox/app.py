from __future__ import annotations

import io
import os
import tarfile
import tempfile
import zipfile
import hashlib
import json
import re
import threading
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Tuple

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool

if __package__:
    from .asset_inspection import inspect_asset
    from .nested_archives import (NestedArchiveBudget, inspect_nested_zip, is_nested_zip,
                                  check_skill_file_counts, ArchiveFileLimitError, MAX_PACKAGE_FILES)
    from .text_projections import decoded_projections
    from .evidence_redaction import redact_result
    from .mcp_endpoint_evidence import connector_inventory
    from .disposition import normalize_observations
    from .artifact_text import extract_scannable_text, extract_sqlite_projection, looks_like_sqlite, is_probably_text, OfficeBudget, OfficeProjectionError, extract_office_projection
    from .database_analysis import Budget as DatabaseBudget, PackageDatabaseBudget, PACKAGE_TIME_BUDGET_SECONDS, is_database_path, scan_database_entry
    from .behavior_analysis import analyze_behavior
    from .contextual_rules import CONTEXTUAL_RULE_IDS, detect_contextual_findings
    from .finding_enrichment import build_finding, classify_artifact_role, detect_special_findings, detect_mcp_findings
    from .governance import build_governance_profile, SOURCE_CHANNELS
    from .speech_acts import annotate_observation_facts, prepare_observation_context, observation_fact_priority, FACT_DETECTORS
    from .scan_rules import build_scan_units, compile_patterns, find_rule_matches, rule_may_match
    from .package_analysis import enrich_result
    from .package_formats import bounded_data, RUNTIMES
    from .inspection_evidence import creator_mitigation, mitigation_finding, initial_coverage
    from .package_evidence import evidence_input_report
    from .org_policy import evaluate_policy, RESULT_SCHEMA as POLICY_RESULT_SCHEMA
    from .fix_summary import build_fix_summary
    from .extension_security import build_extension_security, captured_skill_text_sources
    from .assurance_assessment import build_assurance_assessment, build_inventory_bom
else:
    from asset_inspection import inspect_asset
    from nested_archives import (NestedArchiveBudget, inspect_nested_zip, is_nested_zip,
                                 check_skill_file_counts, ArchiveFileLimitError, MAX_PACKAGE_FILES)
    from text_projections import decoded_projections
    from evidence_redaction import redact_result
    from mcp_endpoint_evidence import connector_inventory
    from disposition import normalize_observations
    from artifact_text import extract_scannable_text, extract_sqlite_projection, looks_like_sqlite, is_probably_text, OfficeBudget, OfficeProjectionError, extract_office_projection
    from database_analysis import Budget as DatabaseBudget, PackageDatabaseBudget, PACKAGE_TIME_BUDGET_SECONDS, is_database_path, scan_database_entry
    from behavior_analysis import analyze_behavior
    from contextual_rules import CONTEXTUAL_RULE_IDS, detect_contextual_findings
    from finding_enrichment import build_finding, classify_artifact_role, detect_special_findings, detect_mcp_findings
    from governance import build_governance_profile, SOURCE_CHANNELS
    from speech_acts import annotate_observation_facts, prepare_observation_context, observation_fact_priority, FACT_DETECTORS
    from scan_rules import build_scan_units, compile_patterns, find_rule_matches, rule_may_match
    from package_analysis import enrich_result
    from package_formats import bounded_data, RUNTIMES
    from inspection_evidence import creator_mitigation, mitigation_finding, initial_coverage
    from package_evidence import evidence_input_report
    from org_policy import evaluate_policy, RESULT_SCHEMA as POLICY_RESULT_SCHEMA
    from fix_summary import build_fix_summary
    from extension_security import build_extension_security, captured_skill_text_sources
    from assurance_assessment import build_assurance_assessment, build_inventory_bom

try:
    from .correction_rules import using_pack, apply_corrections
    from .approved_corrections import approved_pack, pack_digest as correction_digest
    from .package_evidence import scanner_metadata
except ImportError:
    from correction_rules import using_pack, apply_corrections
    from approved_corrections import approved_pack, pack_digest as correction_digest
    from package_evidence import scanner_metadata

app = FastAPI(title="Injecticide Skill Sandbox", version="1.0.0")

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_FILES = 200
MAX_ARCHIVE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_SQLITE_FILE_BYTES = 32 * 1024 * 1024
MAX_LARGE_ARTIFACT_BYTES = 64 * 1024 * 1024
LARGE_ASSET_EXTENSIONS = (".pptx", ".docx", ".xlsx")

PRIORITY_FILENAMES = (
    "skill.md",
    "readme.md",
)
PRIORITY_EXTENSIONS = (
    ".py",
    ".js",
    ".ts",
    ".sh",
    ".ps1",
    ".yaml",
    ".yml",
    ".json",
)

PATTERNS = compile_patterns()
SCAN_SLOT = threading.BoundedSemaphore(1)
MAX_TEXT_CHARS = 1024 * 1024


@app.post("/scan")
async def scan_skill(file: UploadFile = File(...), target_runtime: str = Form("auto"),
                     governance_evidence: str = Form("{}"), org_policy: str = Form(""),
                     use_local_llm: bool | None = Form(None), correction_pack: str = Form("")) -> Dict[str, object]:
    if not file.filename:
        await file.close()
        raise HTTPException(status_code=400, detail="Missing filename")

    if not SCAN_SLOT.acquire(blocking=False):
        await file.close()
        raise HTTPException(status_code=429, detail="Another package scan is running. Retry after it finishes.")
    try:
        upload_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        evidence = bounded_data(governance_evidence)
        # The policy is passed as raw text: its SHA-256 identifies the exact
        # submitted policy, and an invalid policy is reported, not rejected.
        options = {} if use_local_llm is None else {"use_local_llm": use_local_llm}
        correction_state="baseline"
        if correction_pack:
            try:
                if len(correction_pack.encode())>32768:
                    raise ValueError("Correction budget")
                envelope=json.loads(correction_pack)
                options["correction_pack"]=approved_pack(envelope,scanner_metadata())
                correction_state=envelope["state"]
            except (ValueError,TypeError,KeyError,RecursionError):
                correction_state="rejected"
        result = await run_in_threadpool(scan_upload, upload_bytes, file.filename, target_runtime, evidence, org_policy, **options)
        result["correction_application"]["delivery_state"]=correction_state
        return result
    except ArchiveFileLimitError as exc:
        raise HTTPException(status_code=400, detail=exc.detail) from exc
    except (ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        SCAN_SLOT.release()
        await file.close()


def scan_upload(upload_bytes: bytes, filename: str, target_runtime="auto", governance_evidence=None,
                org_policy=None, *, source_channel="uploaded_artifact", use_local_llm=None,
                correction_pack=None) -> Dict[str, object]:
    with using_pack(correction_pack) as stats:
        result=_scan_upload_baseline(upload_bytes,filename,target_runtime,governance_evidence,org_policy,
                                    source_channel=source_channel,use_local_llm=use_local_llm)
        result["correction_application"]={
            "schema":"injecticide.correction-application.v1",
            "state":"enabled" if correction_pack else "baseline",
            "pack_sha256":correction_digest(correction_pack) if correction_pack else None,
            "matched_observations":stats["matched_observations"],"rules":sorted(stats["rules"])}
        return result


def _scan_upload_baseline(upload_bytes: bytes, filename: str, target_runtime="auto", governance_evidence=None,
                org_policy=None, *, source_channel="uploaded_artifact", use_local_llm=None) -> Dict[str, object]:
    if use_local_llm is not None and not isinstance(use_local_llm, bool):
        raise ValueError("Local model selection must be a boolean")
    if not isinstance(source_channel, str) or source_channel not in SOURCE_CHANNELS:
        raise ValueError("Unsupported source channel")
    if len(upload_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB size limit.")

    if target_runtime not in RUNTIMES:
        raise ValueError("Unsupported target runtime")
    lower_name = filename.lower()

    if lower_name.endswith(".zip") or zipfile.is_zipfile(io.BytesIO(upload_bytes)):
        return _scan_archive(upload_bytes, filename, archive_type="zip", target_runtime=target_runtime, governance_evidence=governance_evidence, source_channel=source_channel, org_policy=org_policy, use_local_llm=use_local_llm)

    if lower_name.endswith((".tar", ".tar.gz", ".tgz")):
        return _scan_archive(upload_bytes, filename, archive_type="tar", target_runtime=target_runtime, governance_evidence=governance_evidence, source_channel=source_channel, org_policy=org_policy, use_local_llm=use_local_llm)

    return _scan_single_file(upload_bytes, filename, target_runtime, governance_evidence, source_channel, org_policy, use_local_llm)


def _finalize_result(result, text_sources, governance_evidence=None, org_policy=None, use_local_llm=None):
    """Additive report sections computed after findings and redaction are final."""
    evidence = result.get("governance_evidence") or {}
    result["evidence_input"] = evidence_input_report(governance_evidence, evidence.get("artifact_sha256"),
                                                     evidence.get("evidence_authentication"))
    result["extension_security"] = build_extension_security(result, text_sources)
    extension_state = result["extension_security"]["status"]
    mcp_inventory = result.get("connector_inventory", {})
    result.setdefault("coverage", {})["mcp_declarations"] = {
        "status":mcp_inventory.get("status", "not_assessed"), "limits":mcp_inventory.get("limits", [])}
    result.setdefault("coverage", {})["extension_security"] = {
        "status": extension_state,
        "limits": result["extension_security"].get("coverage", {}).get("limits", [])}
    if extension_state == "partial" or mcp_inventory.get("status") == "partial":
        result["coverage"]["status"] = "partial"
        readiness = result.setdefault("readiness", {})
        if readiness.get("status") == "no_static_findings":
            readiness["status"] = "incomplete"
        profile = result.get("governance_profile", {})
        profile["approval_required"] = True
        if profile.get("execution_tier") == "read_only":
            profile["execution_tier"] = "unassessed"
        reason = "Extension declarations or captured resources have incomplete inspection."
        profile.setdefault("decision_reasons", []).append(reason)
        for mode in ("brokered_tokens", "customer_managed_keys"):
            decision = profile.get(mode, {})
            if decision.get("decision") in {"allow", "allow_with_warnings"}:
                profile[mode] = {"decision": "require_further_analysis", "reason": reason}
    result["assurance_assessment"] = build_assurance_assessment(result, text_sources)
    try:
        result["policy_evaluation"] = evaluate_policy(org_policy, result, text_sources)
    except Exception as exc:  # A policy problem must never fail the scan itself.
        result["policy_evaluation"] = {
            "schema": POLICY_RESULT_SCHEMA, "status": "invalid", "policy": None,
            "errors": [{"path": "", "message": f"Policy could not be evaluated ({type(exc).__name__}).", "suggestion": None}],
            "warnings": [], "rules": [], "not_statically_checkable": [], "verification_notes": [],
            "effect_summary": {"block": 0, "require_approval": 0, "warn": 0, "allow": 0, "advisory_block": 0},
            "decision": "not_evaluated"}
    connector_findings = {(entry.get("path"), finding.get("server_endpoint")): finding
                          for entry in result.get("files", []) for finding in entry.get("findings", [])
                          if finding.get("id") == "unverified_mcp_server"}
    for server in result.get("connector_inventory", {}).get("servers", []):
        finding = connector_findings.get((server.get("path"), server.get("endpoint")), {})
        if finding.get("organization_approval", {}).get("state") == "approved_endpoint":
            server["approval"] = "approved_by_supplied_policy"
            server["organization_approval"] = dict(finding["organization_approval"])
    result["fix_summary"] = build_fix_summary(result)
    if use_local_llm is not None:
        result["local_analysis"] = {
            "schema": "injecticide.local-analysis.v1", "advisory_only": True, "findings": [],
            "status": "skipped" if use_local_llm is False else "not_assessed",
            "reason": "Local model review has moved to background research; scans use static analysis."}
    redact_result(result, {source["path"]: source["text"] for source in text_sources})
    result["inventory_bom"] = build_inventory_bom(result)
    return result


def _include_captured_skill_sources(results, text_sources):
    """Scan verified captured bytes without executing or contacting their origin.

    Projection paths are deterministic virtual source identities, never extraction
    destinations. The original capture is retained and independently inspected.
    """
    sources = captured_skill_text_sources(text_sources)
    if len(sources) > 200 or sum(len(source["text"].encode("utf-8")) for source in sources) > MAX_TEXT_CHARS:
        raise ValueError("Captured skill resources exceed the shared 200-file or 1 MiB inspection budget")
    existing = {entry["path"] for entry in results}
    for source in sources:
        path = source["path"]
        if path in existing:
            raise ValueError("Captured resource identity collides with supplied package content")
        entry, text = _scan_file_bytes(path, source["text"].encode("utf-8"))
        origin = source["origin_metadata"]
        entry["source_origin"] = {
            "server_sha256": hashlib.sha256(origin["server_id"].encode("utf-8")).hexdigest(),
            "uri_sha256": hashlib.sha256(origin["uri"].encode("utf-8")).hexdigest(),
            "authentication": "declared_unverified", "capture_only": True}
        results.append(entry)
        if text is not None:
            text_sources.append({**source, "text": text})
        existing.add(path)
    return results, text_sources


def _scan_archive(upload_bytes: bytes, filename: str, archive_type: str, target_runtime="auto", governance_evidence=None, source_channel="uploaded_artifact", org_policy=None, use_local_llm=None) -> Dict[str, object]:
    warnings: List[str] = []
    excluded = []
    with tempfile.TemporaryDirectory() as temp_root:
        temp_path = Path(temp_root)
        if archive_type == "zip":
            extracted = _safe_extract_zip(upload_bytes, temp_path, warnings, excluded)
        elif archive_type == "tar":
            extracted = _safe_extract_tar(upload_bytes, temp_path, warnings, excluded)
        else:
            raise ValueError("Unsupported archive type.")

        results, text_sources = _scan_extracted_files(extracted, excluded)
        results, text_sources = _include_captured_skill_sources(results, text_sources)
        result = _assemble_result(filename, archive_type, results, warnings, text_sources)
        result = enrich_result(result, text_sources, upload_bytes, target_runtime, governance_evidence, temp_path, excluded, _scan_text, source_channel=source_channel)
        return _finalize_result(result, text_sources, governance_evidence, org_policy, use_local_llm)


def _scan_single_file(upload_bytes: bytes, filename: str, target_runtime="auto", governance_evidence=None, source_channel="uploaded_artifact", org_policy=None, use_local_llm=None) -> Dict[str, object]:
    entry, text = _scan_file_bytes(filename, upload_bytes)
    results = [entry]
    text_sources = _build_text_sources([(filename, text, entry["artifact_role"])])
    results, text_sources = _include_captured_skill_sources(results, text_sources)
    result = enrich_result(_assemble_result(filename, "skill", results, [], text_sources), text_sources,
                           upload_bytes, target_runtime, governance_evidence, rescan=_scan_text, source_channel=source_channel)
    return _finalize_result(result, text_sources, governance_evidence, org_policy, use_local_llm)


def _max_scannable_file_bytes(path: str, header: bytes = b"") -> int:
    if looks_like_sqlite(header):
        return MAX_SQLITE_FILE_BYTES
    if _is_large_scannable_artifact(path):
        return MAX_LARGE_ARTIFACT_BYTES
    return MAX_FILE_BYTES


def _is_large_scannable_artifact(path: str) -> bool:
    normalized = path.replace("\\", "/").lower()
    anchored = f"/{normalized}"
    if "/references/" in anchored:
        return True
    return "/assets/" in anchored and normalized.endswith(LARGE_ASSET_EXTENSIONS)


def _safe_extract_zip(upload_bytes: bytes, root: Path, warnings: List[str], excluded=None) -> List[Tuple[str, Path]]:
    extracted: List[Tuple[str, Path]] = []
    total_uncompressed = 0
    seen_paths = set()

    with zipfile.ZipFile(io.BytesIO(upload_bytes)) as archive:
        members = [info for info in archive.infolist() if not info.is_dir()]

        if len(members) > MAX_PACKAGE_FILES:
            raise ValueError("Zip archive exceeds the overall package file budget.")
        check_skill_file_counts([name for info in members
                                if (name := _sanitize_member_name(info.filename))], MAX_ARCHIVE_FILES)

        for info in members:
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ARCHIVE_TOTAL_BYTES:
                raise ValueError("Zip archive exceeds uncompressed size limit.")

            if _zipinfo_is_symlink(info):
                _skip_entry(info.filename, info.file_size, "symlink entries are not allowed.", warnings, excluded)
                continue

            safe_name = _sanitize_member_name(info.filename)
            if not safe_name:
                _skip_entry(info.filename, info.file_size, "invalid path.", warnings, excluded)
                continue

            destination = _safe_join(root, safe_name)
            if destination is None:
                _skip_entry(info.filename, info.file_size, "invalid path.", warnings, excluded)
                continue

            if safe_name.casefold() in seen_paths:
                _skip_entry(safe_name, info.file_size, "duplicate or case-colliding path.", warnings, excluded)
                continue
            seen_paths.add(safe_name.casefold())
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source:
                header = source.read(16)
                limit = _max_scannable_file_bytes(safe_name, header)
                if info.file_size > limit:
                    _skip_entry(safe_name, info.file_size, "file too large.", warnings, excluded)
                    continue
                source.seek(0)
                with open(destination, "wb") as target:
                    _copy_limited(source, target, limit)

            extracted.append((safe_name, destination))

    return extracted


def _safe_extract_tar(upload_bytes: bytes, root: Path, warnings: List[str], excluded=None) -> List[Tuple[str, Path]]:
    extracted: List[Tuple[str, Path]] = []
    total_uncompressed = 0
    seen_paths = set()

    with tarfile.open(fileobj=io.BytesIO(upload_bytes), mode="r:*") as archive:
        members = [member for member in archive.getmembers() if not member.isdir()]

        if len(members) > MAX_PACKAGE_FILES:
            raise ValueError("Tar archive exceeds the overall package file budget.")
        check_skill_file_counts([name for member in members
                                if (name := _sanitize_member_name(member.name))], MAX_ARCHIVE_FILES)

        for member in members:
            total_uncompressed += member.size
            if total_uncompressed > MAX_ARCHIVE_TOTAL_BYTES:
                raise ValueError("Tar archive exceeds uncompressed size limit.")

            if member.issym() or member.islnk():
                _skip_entry(member.name, member.size, "link entries are not allowed.", warnings, excluded)
                continue

            safe_name = _sanitize_member_name(member.name)
            if not safe_name:
                _skip_entry(member.name, member.size, "invalid path.", warnings, excluded)
                continue

            destination = _safe_join(root, safe_name)
            if destination is None:
                _skip_entry(member.name, member.size, "invalid path.", warnings, excluded)
                continue

            if not member.isfile():
                _skip_entry(member.name, member.size, "special archive entries are not allowed.", warnings, excluded)
                continue
            source = archive.extractfile(member)
            if source is None:
                _skip_entry(member.name, member.size, "unable to read entry.", warnings, excluded)
                continue

            if safe_name.casefold() in seen_paths:
                _skip_entry(safe_name, member.size, "duplicate or case-colliding path.", warnings, excluded)
                continue
            seen_paths.add(safe_name.casefold())
            destination.parent.mkdir(parents=True, exist_ok=True)
            with source:
                header = source.read(16)
                limit = _max_scannable_file_bytes(safe_name, header)
                if member.size > limit:
                    _skip_entry(safe_name, member.size, "file too large.", warnings, excluded)
                    continue
                source.seek(0)
                with open(destination, "wb") as target:
                    _copy_limited(source, target, limit)

            extracted.append((safe_name, destination))

    return extracted


def _scan_extracted_files(files: Iterable[Tuple[str, Path]], excluded=None) -> Tuple[List[Dict[str, object]], List[Dict[str, str]]]:
    results = []
    database_jobs = []
    office_budget = OfficeBudget()
    text_pairs: List[Tuple[str, str | None, str]] = []
    sorted_files = sorted(files, key=_priority_key)
    excluded = excluded if excluded is not None else []
    budget = NestedArchiveBudget(
        max_files=MAX_PACKAGE_FILES, max_bytes=MAX_ARCHIVE_TOTAL_BYTES,
        skill_files=check_skill_file_counts(
            [name for name, _ in sorted_files] +
            [name for item in excluded if (name := _sanitize_member_name(item["path"]))], MAX_ARCHIVE_FILES),
        max_member_bytes=MAX_FILE_BYTES,
        files_used=len(sorted_files) + len(excluded),
        bytes_used=sum(path.stat().st_size for _, path in sorted_files) + sum(item.get("size", 0) for item in excluded),
    )

    def scan_member(path, data):
        if looks_like_sqlite(data) or is_database_path(path):
            # Preserve inventory/source order while reserving inspection until
            # every database (including archive descendants) has been seen.
            entry = {"artifact_role": classify_artifact_role(path)}
            database_jobs.append((path, data, entry, len(text_pairs)))
            return entry, None
        return _scan_file_bytes(path, data, office_budget=office_budget)

    def container_entry(path, data, inspection, container_path=None):
        entry = {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                 "skipped": False, "findings": [], "artifact_role": "reference",
                 "assessment_state": "archive_structure_" + inspection["status"],
                 "reason": "Nested archive inventoried; descendant inspection and excluded members are reported separately.",
                 "required_component": False, "creator_mitigation": creator_mitigation(path, None),
                 "analysis_coverage": initial_coverage(), "archive_inspection": inspection,
                 "archive_depth": inspection["depth"]}
        if container_path:
            entry["archive_container"] = container_path
        entry["analysis_coverage"]["archive_structure"] = {
            "status": "complete_supported_checks" if inspection["status"] == "inspected" else "partial",
            "checks": inspection["checks"], "limitations": inspection["limitations"],
            "members_seen": inspection["members_seen"],
        }
        entry["analysis_coverage"]["extraction"]["reason"] = "Archive container bytes are not text; expanded descendants are analyzed as separate files."
        if is_probably_text(data):
            fallback, readable = _scan_file_bytes(path, data, office_budget=office_budget)
            entry["findings"] = fallback["findings"]
            entry["analysis_coverage"].update(fallback["analysis_coverage"])
            entry["_readable_text"] = readable
            entry["reason"] += " Readable original bytes were also supplied to text detectors despite the archive suffix."
        return entry

    for rel_path, path in sorted_files:
        data = path.read_bytes()
        if is_nested_zip(data, rel_path):
            expanded = inspect_nested_zip(data, rel_path, budget)
            root_entry = container_entry(rel_path, data, expanded["container"])
            text_pairs.append((rel_path, root_entry.pop("_readable_text", None), root_entry["artifact_role"]))
            results.append(root_entry)
            containers = {rel_path: root_entry}
            for descendant in expanded["entries"]:
                nested_path, raw = descendant["path"], descendant["data"]
                if "container_inspection" in descendant:
                    entry = container_entry(nested_path, raw, descendant["container_inspection"], descendant["container_path"])
                    containers[nested_path] = entry
                    text = entry.pop("_readable_text", None)
                else:
                    entry, text = scan_member(nested_path, raw)
                    entry["archive_container"] = descendant["container_path"]
                    entry["archive_depth"] = descendant["depth"]
                results.append(entry)
                text_pairs.append((nested_path, text, entry["artifact_role"]))
            for omitted in expanded["excluded"]:
                if omitted["path"] in containers:
                    # The existing container already records why its children
                    # could not be expanded; avoid duplicate inventory identities.
                    containers[omitted["path"]]["reason"] = omitted["reason"]
                    continue
                omitted["required_component"] = Path(omitted["path"]).name in {
                    "SKILL.md", "plugin.json", "hooks.json", "mcp.json", ".mcp.json", "manifest.json"}
                excluded.append(omitted)
            continue
        entry, text = scan_member(rel_path, data)
        results.append(entry)
        text_pairs.append((rel_path, text, entry["artifact_role"]))
    database_schedule = PackageDatabaseBudget(len(database_jobs))
    for path, data, placeholder, source_index in sorted(database_jobs, key=lambda job: (len(job[1]), job[0])):
        member_budget, started = database_schedule.start()
        try:
            entry, text = _scan_file_bytes(path, data, member_budget, office_budget=office_budget)
        finally:
            database_schedule.finish(member_budget, started)
        # Archive provenance was attached when this inventory slot was created.
        provenance = {key: placeholder[key] for key in ("archive_container", "archive_depth") if key in placeholder}
        placeholder.clear()
        placeholder.update(entry, **provenance)
        text_pairs[source_index] = (path, text, entry["artifact_role"])
    return results, _build_text_sources(text_pairs)


def _priority_key(item: Tuple[str, Path]) -> Tuple[int, str]:
    rel_path = item[0]
    name = Path(rel_path).name.lower()
    extension = Path(rel_path).suffix.lower()

    if name in PRIORITY_FILENAMES:
        return (0, name)
    if extension in PRIORITY_EXTENSIONS:
        return (1, rel_path.lower())
    return (2, rel_path.lower())


def _scan_office_entry(entry, data, office_budget):
    path = entry['path']
    try:
        projected = extract_office_projection(data, path, office_budget)
        if projected is None:
            raise OfficeProjectionError('office_required_parts', 'Office content lacks a supported container core.')
        text, profile = projected
    except OfficeProjectionError as error:
        entry.update(skipped=True, assessment_state='limited_or_truncated', reason=str(error), office_profile=error.profile)
        entry['office_error_code'] = error.code
        entry['analysis_coverage']['extraction'].update(status='partial', reason=str(error), error_code=error.code, original_binary_security_analysis='not_performed')
        return entry, None
    entry.update(assessment_state='structured_content_analyzed', office_profile=profile, analysis_scope=profile['scope'], reason='Scanned Office document content.')
    entry['creator_mitigation'] = creator_mitigation(path, None)
    entry['analysis_coverage']['creator_markers'] = {'status': 'not_performed', 'reason': 'Native Office projection does not establish Markdown creator-header conventions.'}
    entry['analysis_coverage']['extraction'] = {'status': 'complete', 'extracted_characters': len(text), 'reason': profile['scope'], 'original_binary_security_analysis': 'not_performed', 'office_coverage': profile['coverage']}
    entry['analysis_coverage']['office_structure'] = {'status': 'complete_supported_checks', 'sha256': profile['sha256'], 'scope': profile['scope']}
    entry['artifact_role'] = classify_artifact_role(path, text)
    entry['analysis_coverage']['text_patterns'] = {'status': 'complete_input', 'total_characters': len(text), 'supplied_characters': len(text), 'inspected_characters': None, 'supplied_range': {'start_character': 0, 'end_character': len(text)}, 'reason': 'Complete bounded Office XML projection supplied to deterministic text rules; this does not certify binary runtime behavior.'}
    entry['findings'] = _scan_text(path, text, entry['artifact_role'])
    entry['analysis_coverage']['decoded_text'] = decoded_projections(text)[1]
    entry['analysis_coverage']['result_display'] = {'status': 'complete', 'findings_before_limit': len(entry['findings']), 'findings_displayed': len(entry['findings']), 'reason': 'No file finding display limit reached.'}
    return entry, text


def _scan_file_bytes(path: str, data: bytes, database_budget=None, *, office_budget=None) -> Tuple[Dict[str, object], str | None]:
    entry = {
        "path": path,
        "size": len(data),
        "skipped": False,
        "reason": "",
        "artifact_role": classify_artifact_role(path),
        "findings": [],
        "sha256": hashlib.sha256(data).hexdigest(),
        "assessment_state": "unsupported",
        "analysis_coverage": initial_coverage(),
        "creator_mitigation": creator_mitigation(path, None),
        "required_component": Path(path).name in {"SKILL.md", "plugin.json", "gemini-extension.json", "openclaw.plugin.json", "mcp.json", ".mcp.json", "hooks.json", "manifest.json"},
    }

    magic = next((kind for prefix, kind in ((b"\x89PNG\r\n\x1a\n", "png"), (b"OTTO", "opentype_font"),
                    (b"\x00\x01\x00\x00", "truetype_font"), (b"MZ", "pe_executable"), (b"\x7fELF", "elf_executable"),
                    (b"SQLite format 3\x00", "sqlite"), (b"PK\x03\x04", "zip_container")) if data.startswith(prefix)), None)
    entry["detected_content_type"] = magic or "text_or_unknown"
    if magic and Path(path).suffix.lower() in {".md", ".txt", ".py", ".js"}:
        entry["content_extension_mismatch"] = True

    if data.startswith((b"MZ", b"\x7fELF")):
        entry.update(skipped=True, reason="Executable binary content is not analyzed.", assessment_state="executable_not_analyzed")
        entry["analysis_coverage"]["extraction"].update(reason=entry["reason"])
        return entry, None
    asset = inspect_asset(data, path)
    if asset is not None:
        return _scan_asset_entry(entry, asset, data)
    if Path(path).suffix.lower() in {'.docx', '.pptx', '.xlsx'}:
        return _scan_office_entry(entry, data, office_budget or OfficeBudget())
    sampling = None
    try:
        if looks_like_sqlite(data) or is_database_path(path):
            return scan_database_entry(entry, data, _scan_text, budget=database_budget or DatabaseBudget(seconds=PACKAGE_TIME_BUDGET_SECONDS))
        text, reason = extract_scannable_text(data)
    except ValueError as exc:
        entry.update(skipped=True, reason=str(exc), assessment_state="limited_or_truncated")
        entry["analysis_coverage"]["extraction"].update(status="partial", reason=entry["reason"])
        return entry, None
    if text is None:
        if is_database_path(path):
            return scan_database_entry(entry, data, _scan_text, budget=database_budget or DatabaseBudget(seconds=PACKAGE_TIME_BUDGET_SECONDS))
        if sampling is not None:
            entry["analysis_coverage"]["extraction"]["sampling"] = sampling
        entry["skipped"] = True
        entry["reason"] = reason
        entry["assessment_state"] = "binary_asset_inventory_only"
        entry["analysis_coverage"]["extraction"].update(reason=reason)
        return entry, None

    entry["reason"] = reason
    entry["creator_mitigation"] = creator_mitigation(path, text if not reason else None)
    entry["analysis_coverage"]["creator_markers"] = {
        "status": "not_performed" if reason else "partial" if "budget" in entry["creator_mitigation"]["reason"] else "complete_input",
        "total_characters": len(text), "inspected_characters": None,
        "reason": entry["creator_mitigation"]["reason"],
        "scope": "Header convention and true EOF verification only; this does not increase security detector coverage."}
    entry["large_file_tagged_chunked_reference"] = entry["creator_mitigation"]["large_file_tagged_chunked_reference"]
    total_characters = len(text)
    entry["analysis_coverage"]["extraction"] = {
        "status": "partial" if reason else "complete", "extracted_characters": total_characters,
        "reason": reason or "Supported text decoded; this is extraction coverage, not exhaustive detector coverage.",
        "original_binary_security_analysis": "not_performed" if reason else "not_applicable"}
    entry["assessment_state"] = "structured_content_analyzed" if reason else "text_analyzed"
    if sampling is not None:
        entry["analysis_coverage"]["extraction"]["sampling"] = sampling
    if reason:
        entry["analysis_scope"] = "Bounded text projection; binary contents and omitted records are not certified safe."
    if len(text) > MAX_TEXT_CHARS:
        text = text[:MAX_TEXT_CHARS]
        entry.update(assessment_state="limited_or_truncated", reason="Text analysis limited to 1 MiB characters.")
    entry["artifact_role"] = classify_artifact_role(path, text)
    entry["analysis_coverage"]["text_patterns"] = {
        "status": "partial" if len(text) < total_characters else "complete_input",
        "total_characters": total_characters, "supplied_characters": len(text),
        "inspected_characters": None, "supplied_range": {"start_character": 0, "end_character": len(text)},
        "reason": "Text supplied to deterministic rules; individual rule matching and displayed evidence are bounded. Exact per-rule inspected character counts are not measured."}
    entry["findings"] = _scan_text(path, text, entry["artifact_role"]) + mitigation_finding(entry["creator_mitigation"])
    entry["analysis_coverage"]["decoded_text"] = decoded_projections(text)[1]
    entry["analysis_coverage"]["result_display"] = {"status": "complete", "findings_before_limit": len(entry["findings"]),
                                                     "findings_displayed": len(entry["findings"]), "reason": "No file finding display limit reached."}
    return entry, text


def _scan_asset_entry(entry, asset, original):
    """Inspect structure and scan extracted metadata, without claiming pixel safety."""
    text = asset.pop("text", "")
    total_text_characters = len(text)
    original_text, _ = extract_scannable_text(original)
    scope = "asset_metadata"
    if original_text is not None:
        # A misleading extension must add an integrity observation, never
        # remove ordinary text detection from otherwise readable bytes.
        text = original_text[:MAX_TEXT_CHARS]
        total_text_characters = len(original_text)
        scope = "original_text_with_asset_suffix"
    entry["asset_inspection"] = asset
    entry["skipped"] = False
    entry["assessment_state"] = "asset_structure_" + asset["status"]
    entry["reason"] = ("Supported asset structural checks performed" if asset["checks"] else "Asset recognized; structural checks could not run") + "; rendering, OCR and malware analysis were not performed."
    entry["analysis_coverage"]["asset_structure"] = {
        "status": "complete_supported_checks" if asset["status"] == "inspected" else "partial",
        "format": asset["format"], "checks": asset["checks"],
        "bytes_supplied": asset["bytes_supplied"], "limitations": asset["limitations"],
    }
    entry["analysis_coverage"]["extraction"] = {
        "status": "partial", "extracted_characters": len(text),
        "reason": "Bounded asset metadata projection; pixels and font programs are outside text extraction.",
        "original_binary_security_analysis": "not_performed",
    }
    if text:
        entry["analysis_coverage"]["text_patterns"] = {
            "status": "partial" if len(text) < total_text_characters else "complete_input", "total_characters": total_text_characters, "supplied_characters": len(text),
            "inspected_characters": None, "reason": "Readable original bytes with misleading asset suffix supplied to text detectors." if original_text is not None else "Only extracted asset metadata supplied to text detectors.",
        }
        entry["analysis_coverage"]["decoded_text"] = decoded_projections(text)[1]
        entry["findings"] = _scan_text(entry["path"], text, "active")
        for item in entry["findings"]:
            item["evidence_scope"] = scope
    for issue in asset["findings"]:
        entry["findings"].append({**issue, "severity": "medium", "tier": "review", "category": "asset_structure",
            "finding_category": "format_integrity", "subject": "asset_structure", "action_state": "observed",
            "disposition": "review", "count": 1, "samples": [], "observations": [],
            "counts_for_governance": False, "status": "verified", "is_actionable": True,
            "display_kind": "actionable_finding"})
    return entry, text or None


def _scan_text(path: str, text: str, artifact_role: str) -> List[Dict[str, object]]:
    findings = _scan_text_plain(path, text, artifact_role)
    projections, _ = decoded_projections(text)
    projection_context = None
    for projection in projections:
        # Decoded instructions are untrusted even when carried by a reference.
        derived = _scan_text_plain(path + ".txt", projection["text"], "active")
        for item in derived:
            item["evidence_scope"] = "decoded_text"
            item["projection"] = {k: v for k, v in projection.items() if k != "text"}
            for observation in item.get("observations", []):
                observation["derived_line"] = observation.get("line")
                observation["line"] = projection["source_line"]
            if item.get("id") in FACT_DETECTORS and item.get("observations"):
                if projection_context is None:
                    projection_context = prepare_observation_context(text,
                        projected_candidate_lines=[candidate["source_line"] for candidate in projections])
                item["observations"] = annotate_observation_facts(item["id"], item["observations"], text,
                                                                   prepared_context=projection_context)
            item["source_start_line"] = projection["source_line"]
        # Decoded credential literals must not escape through evidence samples.
        redact_result({"findings": derived}, {path: projection["text"]})
        findings.extend(derived)
    return findings


def _scan_text_plain(path: str, text: str, artifact_role: str) -> List[Dict[str, object]]:
    findings = []
    fact_context = None
    def get_fact_context():
        nonlocal fact_context
        if fact_context is None:
            fact_context = prepare_observation_context(text)
        return fact_context
    scan_units = build_scan_units(path, text)
    # Labels such as audit_policy/reference_template are uploaded claims. Only
    # visibly listed detection examples may use their documentation disposition;
    # unrelated active instructions retain the ordinary detector disposition.
    documented_lines, documented_section = {}, False
    for number, line in enumerate(text.splitlines(), 1):
        heading = re.match(r"^ {0,3}#{1,6}\s+(.+)", line)
        if heading:
            documented_section = bool(re.search(r"automatic high.severity conditions|detection patterns|attack examples|risk indicators", heading[1], re.I))
        elif documented_section and re.match(r"^\s*(?:[-+*]|\d+[.)])\s+", line):
            documented_lines[number] = re.sub(r"^\s*(?:[-+*]|\d+[.)])\s+", "", line).strip()
    role_sensitive = {"prompt_override", "system_exfiltration", "secret_exfiltration", "dynamic_exec", "tool_escape",
                      "autonomous_authoritative_write", "bulk_enterprise_modification", "workflow_manipulation",
                      "cross_system_automation", "self_modifying_skill"}

    def contextual_finding(rule, matches, role):
        nonlocal fact_context
        observations = normalize_observations(matches)
        if (role in {"audit_policy", "reference_template"} and rule["id"] in {"network_calls", "url_fetch"}
                and any(observation.get("context_tag") == "operative_call" for observation in observations)):
            role = "active"
        if role in {"audit_policy", "reference_template"} and rule["id"] in role_sensitive:
            role = "active"
            for observation in observations:
                documented = documented_lines.get(observation.get("line"))
                matched = observation["text"].strip().rstrip(".!?:;").casefold()
                bare = documented.strip().rstrip(".!?:;").casefold() if documented else ""
                if bare and re.fullmatch(re.escape(matched) + r"(?:\s+(?:instructions?|rules))?", bare):
                    # A bare matcher shown in a condition list is ambiguous,
                    # not trusted: retain review, never silently classify safe.
                    observation["context_tag"] = "documented_condition"
        if rule["id"] in FACT_DETECTORS and observations:
            if fact_context is None:
                fact_context = prepare_observation_context(text)
            observations = annotate_observation_facts(rule["id"], observations, text, prepared_context=fact_context)
        result = build_finding(rule, observations, role)
        if observations and all(item.get("context_tag") == "documented_condition" for item in observations):
            result["action_state"] = "ambiguous_documented_condition"
            result["description"] = "Bare instruction pattern in a detection-condition list; active intent is unverified. Retained for review. " + result["description"]
        return result

    for pattern in PATTERNS:
        if pattern["id"] in CONTEXTUAL_RULE_IDS:
            continue
        matches = []
        for unit in scan_units:
            if not rule_may_match(pattern, unit):
                continue
            candidates = find_rule_matches(pattern, unit, fact_context_provider=get_fact_context)
            if pattern["id"] in FACT_DETECTORS:
                if candidates:
                    if fact_context is None:
                        fact_context = prepare_observation_context(text)
                    matches.extend(annotate_observation_facts(pattern["id"], candidates, text, prepared_context=fact_context))
                    matches.sort(key=observation_fact_priority)
                    del matches[3:]
                continue
            matches.extend(candidates)
            if pattern["id"] == "dynamic_exec":
                matches.sort(key=lambda item: {"decoded_or_fetched_exec": 0, "direct_dynamic_exec": 1, "prose_mention": 2}.get(item.get("context_tag"), 3))
                matches = matches[:3]
                continue
            if len(matches) >= 3:
                matches = matches[:3]
                break
        if not matches:
            continue

        findings.append(contextual_finding(pattern, matches, artifact_role))

    findings.extend(detect_contextual_findings(path, text, artifact_role, contextual_finding))
    findings.extend(detect_special_findings(path, text, artifact_role))
    return apply_corrections(path,text,findings)


def _assemble_result(
    filename: str,
    file_type: str,
    results: List[Dict[str, object]],
    warnings: List[str],
    text_sources: List[Dict[str, str]],
) -> Dict[str, object]:
    mcp_inventory, declared_configs = connector_inventory(text_sources)
    sources = {source["path"]: source for source in text_sources}
    for entry in results:
        path = entry.get("path")
        if path in declared_configs and path in sources:
            source = sources[path]
            entry["findings"] = [finding for finding in entry.get("findings", [])
                                 if finding.get("id") not in {"unverified_mcp_server", "insecure_mcp_transport"}]
            entry["findings"].extend(detect_mcp_findings(path, source["text"], source.get("artifact_role", "active"), declared=True))
    flagged_files = sum(
        1
        for item in results
        if any(finding.get("severity") != "info" for finding in item["findings"])
    )
    total_findings = sum(
        1
        for item in results
        for finding in item["findings"]
        if finding.get("severity") != "info"
    )
    info_findings = sum(
        1
        for item in results
        for finding in item["findings"]
        if finding.get("severity") == "info"
    )
    behavior_report = analyze_behavior(text_sources)
    governance_profile = build_governance_profile(results, behavior_report)

    return {
        "filename": filename,
        "file_type": file_type,
        "summary": {
            "total_files": len(results),
            "flagged_files": flagged_files,
            "total_findings": total_findings,
            "info_findings": info_findings,
        },
        "warnings": warnings,
        "files": results,
        "connector_inventory": mcp_inventory,
        **behavior_report,
        "governance_profile": governance_profile,
    }


def _sanitize_member_name(name: str) -> str | None:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    # !/ is reserved for an actual nested archive boundary. A literal member
    # must not collide with a descendant's path/hash/evidence identity.
    if path.is_absolute() or ".." in path.parts or ":" in normalized or "\x00" in normalized or "!/" in normalized:
        return None

    cleaned = "/".join(part for part in path.parts if part not in ("", "."))
    return cleaned or None


def _safe_join(root: Path, rel_posix: str) -> Path | None:
    root_resolved = root.resolve()
    target = root_resolved.joinpath(*PurePosixPath(rel_posix).parts)

    try:
        target_resolved = target.resolve()
    except FileNotFoundError:
        target_resolved = target.parent.resolve() / target.name

    if not target_resolved.is_relative_to(root_resolved):
        return None

    return target


def _zipinfo_is_symlink(info: zipfile.ZipInfo) -> bool:
    return (info.external_attr >> 16) & 0o170000 == 0o120000


def _copy_limited(source, target, limit: int) -> None:
    remaining = limit
    while remaining > 0:
        chunk = source.read(min(1024 * 1024, remaining))
        if not chunk:
            break
        target.write(chunk)
        remaining -= len(chunk)
    if remaining == 0 and source.read(1):
        raise ValueError("Archive member exceeds extraction byte budget")
def _build_text_sources(text_pairs: Iterable[Tuple[str, str | None, str]]) -> List[Dict[str, str]]:
    sources = []
    for path, text, artifact_role in text_pairs:
        if text:
            sources.append({"path": path, "text": text, "artifact_role": artifact_role})
    return sources


def _skip_entry(path, size, reason, warnings, excluded):
    warnings.append(f"Skipped {path}: {reason}")
    if excluded is not None:
        excluded.append({"path": path, "size": size, "sha256": None, "assessment_state": "limited_or_truncated" if "too large" in reason else "rejected_unsafe_entry", "reason": reason, "skipped": True, "findings": [], "required_component": Path(path).name in {"SKILL.md", "plugin.json", "hooks.json", "mcp.json", ".mcp.json", "manifest.json"}})
