"""Trusted offline gate against actual scanner outcomes on shipped synthetic cases."""
from __future__ import annotations

import hashlib
import copy
from collections import Counter
import json
import re
import sqlite3
import sys
from pathlib import Path
from datetime import datetime, timezone

if __package__:
    from .correction_rules import contract_digest, evaluate_pack, feature_schema, load_cases, using_pack, validate_pack
    from .package_evidence import scanner_metadata
else:
    from correction_rules import contract_digest, evaluate_pack, feature_schema, load_cases, using_pack, validate_pack
    from package_evidence import scanner_metadata

RECEIPT_SCHEMA = "injecticide.correction-gate.v1"
GATE_REVISION = 3
MAX_PACK_BYTES = 65536
REGRESSION_PATH = Path(__file__).parent / "rules" / "false_positive_cases.json"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate JSON field")
        value[key] = item
    return value


def _reject_constant(value):
    raise ValueError("Nonfinite JSON value")


def read_pack(stream):
    raw = stream.read(MAX_PACK_BYTES + 1)
    if not raw or len(raw) > MAX_PACK_BYTES:
        raise ValueError("Correction pack budget")
    return validate_pack(json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant))


def _actionable_ids(findings):
    return sorted({item["id"] for item in findings
                   if isinstance(item, dict) and isinstance(item.get("id"), str)
                   and re.fullmatch(r"[a-z0-9_]{1,64}", item["id"])
                   and item.get("severity") in {"low", "medium", "high", "critical"}
                   and item.get("is_actionable", True) is not False})


def _outcomes(findings):
    return sorted(hashlib.sha256(canonical(item)).hexdigest() for item in findings)


DATABASE_CONTROLS = tuple(case for case in load_cases() if case["feature"] == "intake_invariance")


def _actionable_evidence(findings):
    """Retain individual facts: an existing detector ID cannot hide new citations."""
    atoms = Counter()
    for finding in findings:
        if not _actionable_ids([finding]):
            continue
        observations = finding.get("observations") or [None]
        for observation in observations:
            atoms[hashlib.sha256(canonical({"id": finding["id"], "observation": observation})).hexdigest()] += 1
    return atoms


def _transition_changes(before, after, mutable_detector=None, *, allow_profile_correction=False):
    introduced = sum((_actionable_evidence(after) - _actionable_evidence(before)).values())
    # Only the declared target of a source-owned negative case may change.
    mutable = ({mutable_detector} if isinstance(mutable_detector, str) else set(mutable_detector or ()))
    class_by_detector = {"pii_ssn": "ssn", "pii_phone_number": "work_phone", "phi_patient_record": "health"}
    target_classes = {class_by_detector[detector] for detector in mutable if detector in class_by_detector}
    compare_profiles = allow_profile_correction and bool(target_classes)
    excluded = set(mutable)
    if compare_profiles:
        # Source-owned negative PII cases intentionally correct classification.
        # Coverage must remain identical; independent mixed/clean DB controls
        # below require the complete profile to remain unchanged under a pack.
        excluded.add("database_profile")
    original = Counter(_outcomes([f for f in before if f.get("id") not in excluded]))
    updated = Counter(_outcomes([f for f in after if f.get("id") not in excluded]))
    unrelated = sum((original - updated).values()) + sum((updated - original).values())
    if compare_profiles:
        def profiles(rows):
            result = Counter()
            for finding in rows:
                if finding.get("id") != "database_profile":
                    continue
                profile = copy.deepcopy(finding["profile"])
                profile.pop("contact_records", None)
                for table in profile.get("tables", []):
                    for column in table.get("columns", []):
                        if "data_classes" in column:
                            column["data_classes"] = [value for value in column["data_classes"] if value not in target_classes]
                result[hashlib.sha256(canonical(profile)).hexdigest()] += 1
            return result
        old_profile, new_profile = profiles(before), profiles(after)
        unrelated += sum((old_profile - new_profile).values()) + sum((new_profile - old_profile).values())
    return introduced, unrelated


def _mutable_detectors(case, pack, applied):
    """Authorize only source-declared features with actual native application."""
    additional = case.get("additional_features", [])
    schema = feature_schema()
    if (not isinstance(additional, list) or any(not isinstance(value, str) or value not in schema for value in additional)
            or len(additional) != len(set(additional))):
        raise ValueError("Invalid source-owned additional correction features")
    if case["expected"] != "correct":
        if additional:
            raise ValueError("Protected cases cannot authorize additional corrections")
        return set()
    allowed = {case["feature"], *additional}
    mutable = set()
    for rule in pack["rules"]:
        if rule["id"] not in applied or not set(rule["all_features"]) <= allowed:
            continue
        primary = rule["detector"] == case["detector"] and case["feature"] in rule["all_features"]
        secondary = any(schema[feature] == rule["detector"] for feature in additional if feature in rule["all_features"])
        if primary or secondary:
            mutable.add(rule["detector"])
    return mutable

def _native_findings(case,pack):
    if __package__:
        from .app import scan_upload
    else:
        from app import scan_upload
    raw=case["text"].encode("utf-8")
    if "database" in case:
        spec=case["database"]
        connection=sqlite3.connect(":memory:")
        try:
            columns=spec["columns"]
            connection.execute("CREATE TABLE facts ("+",".join('"'+c+'" TEXT' for c in columns)+")")
            connection.executemany("INSERT INTO facts VALUES ("+",".join("?" for c in columns)+")",spec["rows"])
            connection.commit()
            raw=connection.serialize()
        finally:
            connection.close()
    value=scan_upload(raw,case["path"],correction_pack=pack)
    findings=[]
    for entry in value["files"]:
        findings.extend(entry["findings"])
        if "database_profile" in entry:
            findings.append({"id":"database_profile","severity":"info","profile":entry["database_profile"]})
    return findings,value["correction_application"]["rules"]


def run_gate(pack, scanner=None):
    """Produce a content-free receipt; all acceptance labels belong to source."""
    validate_pack(pack)
    before_contract=contract_digest()
    interpretation = evaluate_pack(pack)
    native_scanner=scanner is None
    if scanner is None:
        if __package__:
            from .app import _scan_text_plain
        else:
            from app import _scan_text_plain
        scanner = _scan_text_plain
    before_identity = scanner_metadata()
    cases = []
    reductions = preserved = losses = introduced = unrelated = 0
    verified=set()
    for case in load_cases():
        if native_scanner:
            baseline_findings,_=_native_findings(case,None)
            corrected_findings,applied=_native_findings(case,pack)
        else:
            with using_pack(None):
                baseline_findings=scanner(case["path"],case["text"],"active")
            with using_pack(pack,gate=False) as stats:
                corrected_findings=scanner(case["path"],case["text"],"active")
                applied=sorted(stats["rules"])
        baseline=_actionable_ids(baseline_findings)
        corrected=_actionable_ids(corrected_findings)
        original, updated = set(baseline), set(corrected)
        before_outcomes,after_outcomes=_outcomes(baseline_findings),_outcomes(corrected_findings)
        mutable = _mutable_detectors(case, pack, applied)
        added, changed = _transition_changes(baseline_findings, corrected_findings, mutable,
            allow_profile_correction=bool(mutable & {"pii_ssn", "pii_phone_number", "phi_patient_record"}))
        introduced += added
        unrelated += changed
        if case["expected"] == "keep":
            before_counter,after_counter=Counter(before_outcomes),Counter(after_outcomes)
            preserved += sum((before_counter & after_counter).values())
            losses += sum((before_counter - after_counter).values())
        elif any(rule["detector"] == case["detector"] and
                 case["feature"] in rule["all_features"] for rule in pack["rules"]):
            # Both removal and downgrade count only when an actionable target
            # actually existed. Already informational/absent cases count zero.
            reductions += int(case["detector"] in original - updated)
        if case["expected"]=="correct" and case["detector"] not in updated:
            verified.update((rule["id"],case["feature"]) for rule in pack["rules"]
                            if rule["id"] in applied and rule["detector"]==case["detector"]
                            and case["feature"] in rule["all_features"])
        cases.append({"applied_rules":applied,"id": case["id"], "baseline": baseline,
                      "corrected": corrected, "expected": case["expected"],
                      "introduced_actionable": added, "unrelated_changes": changed,
                      "baseline_outcomes":before_outcomes,"corrected_outcomes":after_outcomes})
    after_identity = scanner_metadata()
    identity_stable = (before_identity["engine_source_sha256"] == after_identity["engine_source_sha256"]
                       and before_identity["scanner_version"] == after_identity["scanner_version"]
                       and before_contract==contract_digest()==pack["contract_sha256"])
    return {"schema": RECEIPT_SCHEMA,
            "pack_sha256": hashlib.sha256(canonical(pack)).hexdigest(),
            "contract_sha256": contract_digest(),
            "scanner_source_sha256": after_identity["engine_source_sha256"],
            "scanner_version": after_identity["scanner_version"],
            "gate_revision": GATE_REVISION,
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "passed": interpretation.get("passed") is True and identity_stable
                      and reductions > 0 and preserved > 0 and losses == 0 and introduced == 0 and unrelated == 0
                      and all((rule["id"],feature) in verified for rule in pack["rules"] for feature in rule["all_features"]),
            "fp_reductions": reductions, "protected_preserved": preserved,
            "protected_losses": losses, "introduced_actionable": introduced,
            "unrelated_changes": unrelated, "cases": cases}


def run_regression_audit():
    """Exercise trusted paired cases through intake; never install exemptions.

    This deliberately uses the base scanner, independently of learned packs.
    A new error outside the finite correction grammar needs an engine change;
    another model/research cycle cannot be reported as having resolved it.
    """
    with REGRESSION_PATH.open("rb") as stream:
        raw = stream.read(131073)
    if len(raw) > 131072:
        raise ValueError("Regression catalogue budget")
    catalogue = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    if (not isinstance(catalogue, dict) or set(catalogue) != {"schema", "revision", "scope", "cases"}
            or catalogue["schema"] != "injecticide.false-positive-regressions/v1"
            or not isinstance(catalogue["cases"], list) or not 1 <= len(catalogue["cases"]) <= 128):
        raise ValueError("Invalid regression catalogue")
    groups, detectors, ids = {}, {}, set()
    for case in catalogue["cases"]:
        fields = {"id", "group", "detector", "path", "expected", "text", "reason"}
        if (not isinstance(case, dict) or not fields <= set(case) <= fields | {"required_tier"}
                or any(not isinstance(value, str) for value in case.values())
                or not re.fullmatch(r"[a-z0-9_-]{1,80}", case["id"]) or case["id"] in ids
                or case["expected"] not in {"actionable", "not_actionable"}
                or len(case["text"]) > 16384
                or ("required_tier" in case and (case["required_tier"] != "block" or case["expected"] != "actionable"))):
            raise ValueError("Invalid regression case")
        ids.add(case["id"])
        groups.setdefault(case["group"], set()).add(case["expected"])
        detectors.setdefault(case["group"], set()).add(case["detector"])
    if any(labels != {"actionable", "not_actionable"} for labels in groups.values()):
        raise ValueError("Each regression group requires a protected positive control")
    if any(len(values) != 1 for values in detectors.values()):
        raise ValueError("Paired regression controls must target the same detector")
    before = scanner_metadata()
    results = []
    for case in catalogue["cases"]:
        findings, _ = _native_findings(case, None)
        actual = "actionable" if case["detector"] in _actionable_ids(findings) else "not_actionable"
        tiers = sorted({finding.get("tier", "unknown") for finding in findings if finding.get("id") == case["detector"]})
        results.append({"id": case["id"], "group": case["group"], "detector": case["detector"],
                        "expected": case["expected"], "actual": actual, "tiers":tiers,
                        "required_tier":case.get("required_tier"),
                        "passed": actual == case["expected"] and ("required_tier" not in case or case["required_tier"] in tiers)})
    after = scanner_metadata()
    with REGRESSION_PATH.open("rb") as stream:
        stable = before == after and stream.read(131073) == raw
    passed = stable and all(row["passed"] for row in results)
    return {"schema": "injecticide.regression-audit/v1", "passed": passed,
            "contract_sha256": contract_digest(),
            "status": "base_engine_verified" if passed else "engine_change_required",
            "catalogue_sha256": hashlib.sha256(raw).hexdigest(), "catalogue_revision": catalogue["revision"],
            "scanner_version": after["scanner_version"], "scanner_source_sha256": after["engine_source_sha256"],
            "negative_cases": sum(case["expected"] == "not_actionable" for case in catalogue["cases"]),
            "protected_cases": sum(case["expected"] == "actionable" for case in catalogue["cases"]),
            "automatic_engine_updates": False, "private_content_retained": False, "cases": results}


def main():
    try:
        if sys.argv[1:] in (["--audit"], ["--audit-status"]):
            receipt = run_regression_audit()
        elif sys.argv[1:]:
            raise ValueError("Unsupported gate arguments")
        else:
            receipt = run_gate(read_pack(sys.stdin.buffer))
        print(canonical(receipt).decode("utf-8"))
        return 0 if receipt["passed"] or sys.argv[1:] == ["--audit-status"] else 1
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as error:
        # Never echo a submitted pack, source excerpt, or exception message.
        print(json.dumps({"error": type(error).__name__, "passed": False}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
