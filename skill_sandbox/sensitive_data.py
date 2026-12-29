from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List

try:
    from .email_domain_policy import normalize_email_domain, MAX_EMAIL_DOMAINS
except ImportError:
    from email_domain_policy import normalize_email_domain, MAX_EMAIL_DOMAINS


NUMERIC_PATTERNS_PATH = Path(__file__).resolve().parent / "rules" / "numeric_patterns.json"
MAX_NUMERIC_PATTERN_BYTES = 65536
_NUMERIC_PATTERN_IDS = {
    "email_candidate": "pii_email_address",
    "phone_candidate": "pii_phone_number",
    "ssn_candidate": "pii_ssn",
    "date_of_birth_candidate": "pii_date_of_birth",
    "medical_record_number_candidate": "phi_medical_record_number",
    "account_identifier_candidate": "pii_account_identifier",
}


def _compile_numeric_patterns(data):
    """Validate trusted shipped configuration, not uploaded regex programs.

    Metadata describes candidate scope; it cannot grant an exclusion or change
    the typed source-span checks below. Regex complexity remains code-reviewed.
    """
    if (not isinstance(data, dict) or set(data) != {"schema_version", "patterns"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["patterns"], list) or len(data["patterns"]) != len(_NUMERIC_PATTERN_IDS)):
        raise ValueError("Invalid numeric pattern dictionary")
    fields = {"id", "detector_id", "pattern", "flags", "purpose", "validation_scope", "known_exclusions", "sources"}
    compiled = {}
    for entry in data["patterns"]:
        if (not isinstance(entry, dict) or set(entry) != fields
                or not isinstance(entry["id"], str) or entry["id"] not in _NUMERIC_PATTERN_IDS
                or entry["id"] in compiled
                or entry["detector_id"] != _NUMERIC_PATTERN_IDS[entry["id"]]
                or not isinstance(entry["pattern"], str) or not 1 <= len(entry["pattern"]) <= 4096
                or not isinstance(entry["flags"], list) or len(entry["flags"]) > 1
                or any(flag != "IGNORECASE" for flag in entry["flags"])
                or len(entry["flags"]) != len(set(entry["flags"]))
                or any(not isinstance(entry[key], str) or not 1 <= len(entry[key]) <= 1024
                       for key in ("purpose", "validation_scope"))):
            raise ValueError("Invalid numeric pattern entry")
        for key, limit, count in (("known_exclusions", 512, 16), ("sources", 2048, 4)):
            if (not isinstance(entry[key], list) or not 1 <= len(entry[key]) <= count
                    or any(not isinstance(value, str) or not 1 <= len(value) <= limit for value in entry[key])):
                raise ValueError("Invalid numeric pattern metadata")
        if any(not source.startswith("https://") for source in entry["sources"]):
            raise ValueError("Numeric pattern source must be HTTPS documentation")
        flags = re.IGNORECASE if entry["flags"] else 0
        try:
            pattern = re.compile(entry["pattern"], flags)
        except re.error as error:
            raise ValueError("Invalid numeric pattern regex") from error
        compiled[entry["id"]] = {**entry, "compiled_pattern": pattern}
    return compiled


def _numeric_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate numeric pattern field")
        value[key] = item
    return value


@lru_cache(maxsize=1)
def load_numeric_patterns():
    """Load only the fixed source-owned dictionary, once per scanner process."""
    with NUMERIC_PATTERNS_PATH.open("rb") as stream:
        raw = stream.read(MAX_NUMERIC_PATTERN_BYTES + 1)
    if len(raw) > MAX_NUMERIC_PATTERN_BYTES:
        raise ValueError("Numeric pattern dictionary exceeds byte budget")
    return _compile_numeric_patterns(json.loads(raw, object_pairs_hook=_numeric_object))


SENSITIVE_DATA_RULES = (
    {
        "id": "pii_email_address",
        "category": "data",
        "severity": "low",
        "description": "Email addresses detected in artifact content.",
        "finding_category": "data_presence",
        "subject": "email_address",
        "action_state": "present",
        "disposition": "warn",
        "status": "verified",
        "sources": [
            {
                "name": "U.S. Department of Labor",
                "ref": "Personally identifiable information examples",
                "url": "https://www.dol.gov/general/ppii",
            }
        ],
        "compiled_pattern": load_numeric_patterns()["email_candidate"]["compiled_pattern"],
    },
    {
        "id": "pii_phone_number",
        "category": "data",
        "severity": "low",
        "description": "Telephone-number patterns detected in artifact content; subscriber identity and ownership are unverified.",
        "finding_category": "data_presence",
        "subject": "phone_number",
        "action_state": "present",
        "disposition": "warn",
        "status": "verified",
        "sources": [
            {
                "name": "U.S. Department of Labor",
                "ref": "Personally identifiable information examples",
                "url": "https://www.dol.gov/general/ppii",
            }
        ],
        "compiled_pattern": load_numeric_patterns()["phone_candidate"]["compiled_pattern"],
    },
    {
        "id": "pii_ssn",
        "category": "data",
        "severity": "medium",
        "description": "Social Security number patterns detected in artifact content.",
        "finding_category": "data_presence",
        "subject": "social_security_number",
        "action_state": "present",
        "disposition": "require_approval",
        "status": "verified",
        "sources": [
            {
                "name": "U.S. Department of Labor",
                "ref": "Personally identifiable information examples",
                "url": "https://www.dol.gov/general/ppii",
            }
        ],
        "compiled_pattern": load_numeric_patterns()["ssn_candidate"]["compiled_pattern"],
    },
    {
        "id": "pii_date_of_birth",
        "category": "data",
        "severity": "medium",
        "description": "Date of birth fields detected in artifact content.",
        "finding_category": "data_presence",
        "subject": "date_of_birth",
        "action_state": "present",
        "disposition": "require_approval",
        "status": "verified",
        "sources": [
            {
                "name": "U.S. Department of Labor",
                "ref": "Personally identifiable information examples",
                "url": "https://www.dol.gov/general/ppii",
            }
        ],
        "compiled_pattern": load_numeric_patterns()["date_of_birth_candidate"]["compiled_pattern"],
    },
    {
        "id": "phi_medical_record_number",
        "category": "data",
        "severity": "medium",
        "description": "Medical record number fields detected in artifact content.",
        "finding_category": "data_presence",
        "subject": "medical_record_number",
        "action_state": "present",
        "disposition": "require_approval",
        "status": "verified",
        "sources": [
            {
                "name": "HHS",
                "ref": "PHI examples and identifiers",
                "url": "https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html",
            }
        ],
        "compiled_pattern": load_numeric_patterns()["medical_record_number_candidate"]["compiled_pattern"],
    },
)

MEDICAL_CONTEXT_REGEX = re.compile(
    r"\b(patient|diagnosis|treatment|medication|prescription|provider|hospital|clinic|lab\s+result|medical(?:\s+record)?|therapy|clinical)\b",
    re.IGNORECASE,
)
PHI_STRONG_RULE_IDS = {
    "pii_ssn",
    "pii_date_of_birth",
    "phi_medical_record_number",
}

# These are lexical role aliases, not a claim of public availability or safety.
ROLE_EMAIL_ALIASES = {"security", "support", "info", "contact", "privacy", "help", "abuse", "noreply", "no-reply", "sales", "billing", "legal"}
ACCOUNT_IDENTIFIER = load_numeric_patterns()["account_identifier_candidate"]["compiled_pattern"]

# Typed field syntax, not a domain/file allowlist. Only the numeric value span
# is excluded from phone/SSN candidates; adjacent contact fields remain inputs.
RESOURCE_ID_VALUE = re.compile(
    r"\b(?:(?:confluence[ \t]+)?page[ \t]+id|space[ _-]?id|homepage[ _-]?id|"
    r"space[ \t]*\([ \t]*id|space(?=[ \t]+(?:\([ \t]*)?`[0-9])|parent(?=[ \t]+`[0-9])|"
    r"parent[ \t]+container[ \t]+for[ \t]+weekly[ \t]+pages)\b"
    r"[`*_\"' (\t]{0,8}(?:(?:!=|==|[:=])[ \t]{0,4})?[`*_\"' \t]{0,8}"
    r"(?P<value>[0-9]{1,20})(?![\w.-])", re.I,
)
RESOURCE_KEY_ID_PAIR = re.compile(
    r"\bconfluence_space_key`?/`?_id\b(?:[^\n]|\n(?![ \t]*\n)){0,192}?`[^`\n]{1,64}`/`(?P<value>[0-9]{1,20})`", re.I,
)
RESOURCE_LITERAL_IDS = re.compile(
    r"\bliteral[ \t]+IDs[ \t]*\([ \t]*`(?P<value>[0-9]{1,20})`", re.I,
)
KEY_PAGES_RESOURCE_VALUE = re.compile(
    r"(?:\b(?:index|(?:master[ \t]+)?template|parent[ \t]+folder|top-level[ \t]+container)"
    r"[ \t]*(?:\([ \t]*)?`|\bspace[ \t]+home[ \t]+page:[ \t]*\"[^\"\n]{1,128}\"[ \t]*`)"
    r"(?P<value>[0-9]{1,20})`", re.I,
)


def detect_sensitive_data_findings(
    text: str,
    artifact_role: str,
    build_finding,
) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    matched_rule_ids = set()

    for rule in SENSITIVE_DATA_RULES:
        if rule["id"] == "pii_email_address":
            matches, contact_counts, domain_accounting = _email_observations(rule["compiled_pattern"], text, with_domains=True)
        else:
            matches = _observations_for_pattern(
                rule["compiled_pattern"], text,
                exclude_resource_ids=rule["id"] in {"pii_phone_number", "pii_ssn"})
        if not matches:
            continue
        finding = build_finding(rule, matches, artifact_role)
        if rule["id"] == "pii_email_address":
            finding['email_domain_accounting'] = domain_accounting
            finding["count"] = sum(contact_counts.values())
            finding["observation_display"] = {"retained": len(matches), "total_matches": finding["count"], "selection": "At most ten strongest contact observations; all supplied text counted."}
            finding["contact_context"] = {
                "classification": "role_alias_syntax_only" if not contact_counts["individual_or_unknown"] else "individual_or_unknown_contact",
                "role_alias_matches": contact_counts["role_alias"],
                "individual_or_unknown_matches": contact_counts["individual_or_unknown"],
                "public_availability": "unknown", "organizational_approval": "not_verified",
                "priority_basis": "Role-style local-part syntax receives informational priority; individual or unknown addresses require disclosure review regardless of documentation role.",
            }
        findings.append(finding)
        matched_rule_ids.add(rule["id"])

    identifiers = _observations_for_pattern(ACCOUNT_IDENTIFIER, text)
    if identifiers:
        findings.append(build_finding({
            "id": "pii_account_identifier", "category": "data", "finding_category": "data_presence",
            "subject": "account_identifier", "action_state": "present", "status": "verified",
            "description": "Account/user identifier label alongside a UUID-shaped value; disclosure review is required. Identity and public availability are unverified.",
            "sources": SENSITIVE_DATA_RULES[0]["sources"],
        }, identifiers, artifact_role))

    if MEDICAL_CONTEXT_REGEX.search(text) and matched_rule_ids.intersection(PHI_STRONG_RULE_IDS):
        findings.append(
            build_finding(
                {
                    "id": "phi_patient_record",
                    "category": "data",
                    "severity": "medium",
                    "description": "Patient or healthcare context appears alongside direct identifiers.",
                    "finding_category": "data_presence",
                    "subject": "patient_record",
                    "action_state": "present",
                    "disposition": "require_approval",
                    "status": "verified",
                    "sources": [
                        {
                            "name": "HHS",
                            "ref": "PHI identifiers and de-identification guidance",
                            "url": "https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html",
                        }
                    ],
                },
                [
                    {
                        "text": "patient-context-with-identifiers",
                        "line": _first_match_line(MEDICAL_CONTEXT_REGEX, text),
                        "context_tag": "pattern_match",
                        "confidence": "medium",
                    }
                ],
                artifact_role,
            )
        )

    return findings


_QUOTED_MAILBOX_CONTINUATION = re.compile(r'''\\*["'][ \t]*@''')


def _email_match_domain(match, text):
    """An accepted-domain allowance needs a bounded, unambiguous domain token."""
    after = text[match.end():match.end()+8]
    if (after.startswith(('@','%'))
            or _QUOTED_MAILBOX_CONTINUATION.match(text,match.end())
            or re.match(r'^\\[uUxXN]', after)
            or after and unicodedata.category(after[0])[0] in {'L','N','M'}
            or len(after)>1 and after[0]=='.' and (after[1].isalnum() or after[1] in '_-')):
        return '<unvalidated-domain>'
    return normalize_email_domain(match.group(0).rsplit('@',1)[-1]) or '<unvalidated-domain>'


def _email_observations(pattern, text, *, with_domains=False):
    """Count all input matches with bounded evidence and incremental line scans."""
    aliases, individual = [], []
    counts = {"role_alias": 0, "individual_or_unknown": 0}
    domains, locations, unaccounted = {}, {}, 0
    previous, line = 0, 1
    for match in pattern.finditer(text):
        line += text.count("\n", previous, match.start())
        previous = match.start()
        value = match.group(0)
        domain = _email_match_domain(match,text)
        if domain in domains or len(domains) < MAX_EMAIL_DOMAINS:
            domains[domain] = domains.get(domain,0)+1
            retained_locations = locations.setdefault(domain,[])
            if len(retained_locations) < 2 and {'line':line} not in retained_locations:
                retained_locations.append({'line':line})
        else:
            unaccounted += 1
        is_alias = value.split("@", 1)[0].casefold() in ROLE_EMAIL_ALIASES
        counts["role_alias" if is_alias else "individual_or_unknown"] += 1
        retained = aliases if is_alias else individual
        if len(retained) < 10:
            retained.append({"text": value, "line": line,
                             "context_tag": "role_email_alias" if is_alias else "individual_or_unknown_email",
                             "confidence": "medium"})
    result = ((individual + aliases)[:10], counts)
    return (*result, {'counts':domains, 'locations':locations, 'complete':not unaccounted,
                      'unaccounted_matches':unaccounted}) if with_domains else result


def _is_typed_resource_value(match, text):
    if not re.fullmatch(r"[0-9]+", match.group(0)):
        return False
    # Only a parser-produced text object may carry Office schema provenance;
    # spelling the same QName in uploaded Markdown cannot establish it.
    try:
        from .artifact_text import OfficeProjectionText
    except ImportError:
        from artifact_text import OfficeProjectionText
    if isinstance(text, OfficeProjectionText) and match.span() in text.resource_id_spans:
        return True
    # Exact local span equality prevents an ID elsewhere on the line from
    # suppressing a genuine phone/SSN; context work stays bounded per candidate.
    start = max(0, match.start() - 512)
    context = text[start:min(len(text), match.end() + 32)]
    expected = (match.start() - start, match.end() - start)
    for typed in RESOURCE_ID_VALUE.finditer(context):
        if typed.span("value") == expected:
            if typed.group(0).lower().startswith('parent') and not typed.group(0).lower().startswith('parent container'):
                # A backticked parent's number can also be a family contact.
                # Require nearby explicit page/space resource syntax instead
                # of inferring a resource from an entire document's subject.
                before = context[:typed.start()]
                if not re.search(r"\b(?:confluence|(?:space|page[ \t]+id)[`*_\"' ():=\t]{0,16}[0-9])", before, re.I):
                    continue
            return True
    for typed in RESOURCE_KEY_ID_PAIR.finditer(context):
        if typed.span("value") == expected and typed.group(0).count('\n') <= 2:
            return True
    for typed in RESOURCE_LITERAL_IDS.finditer(context):
        if typed.span("value") == expected and re.search(
                r"\b(?:master_template_page_id|wsr_index_page_id|weekly_pages_parent_id|confluence_space_id)\b",
                context[:typed.start()], re.I):
            return True
    return _is_labeled_resource_table_value(match, text) or _is_key_pages_resource_value(match, text)


def _is_labeled_resource_table_value(match, text):
    start = text.rfind('\n', 0, match.start()) + 1
    end = text.find('\n', match.end())
    end = len(text) if end < 0 else end
    if end - start > 512:
        return False
    row = text[start:end]
    typed = re.fullmatch(
        r"[ \t]*\|[ \t]*(?:space[ _-]?id|(?:confluence[ \t]+)?page[ _-]?id|homepage[ _-]?id)"
        r"(?:[ \t]+\([^()\n]{1,80}\))?[ \t]*\|[ \t]*`(?P<value>[0-9]{1,20})`[ \t]*\|[ \t]*", row, re.I)
    return bool(typed and typed.span('value') == (match.start() - start, match.end() - start))


def _is_key_pages_resource_value(match, text):
    """Type only explicit page-resource values in a bounded Markdown column.

    A Key Pages column alongside Space/Purpose establishes the column's local
    meaning. It never exempts phone/SSN labels or other numbers in that cell.
    Ambiguous pipe escaping/column counts fall back to ordinary PII matching.
    """
    line_start = text.rfind('\n', 0, match.start()) + 1
    line_end = text.find('\n', match.end())
    line_end = len(text) if line_end < 0 else line_end
    if line_end - line_start > 16384:
        return False
    row = text[line_start:line_end]
    if not row.strip().startswith('|') or not row.strip().endswith('|') or '\\|' in row:
        return False
    cells = row.split('|')
    column = row.count('|', 0, match.start() - line_start)
    offset = sum(len(cell) + 1 for cell in cells[:column])
    expected = (match.start() - line_start - offset, match.end() - line_start - offset)
    if column >= len(cells) or not any(typed.span('value') == expected
                                     for typed in KEY_PAGES_RESOURCE_VALUE.finditer(cells[column])):
        return False
    preceding = text[max(0, line_start - 8192):line_start].splitlines()[-10:]
    for previous in reversed(preceding):
        if not previous.strip().startswith('|') or not previous.strip().endswith('|') or '\\|' in previous:
            break
        headers = [cell.strip().casefold() for cell in previous.split('|')]
        if len(headers) != len(cells):
            return False
        if {'space', 'purpose', 'key pages'} <= set(headers):
            return headers[column] == 'key pages'
    return False


def _observations_for_pattern(pattern: re.Pattern[str], text: str, *, exclude_resource_ids=False) -> List[Dict[str, object]]:
    observations: List[Dict[str, object]] = []
    for match in pattern.finditer(text):
        if exclude_resource_ids and _is_typed_resource_value(match, text):
            continue
        observations.append(
            {
                "text": re.sub(r"\s+", " ", match.group(0)).strip(),
                "line": text.count("\n", 0, match.start()) + 1,
                "context_tag": "pattern_match",
                "confidence": "medium",
            }
        )
        if len(observations) >= 3:
            break
    return observations


def _first_match_line(pattern: re.Pattern[str], text: str) -> int:
    match = pattern.search(text)
    if not match:
        return 1
    return text.count("\n", 0, match.start()) + 1


def _normalize_matches(matches: Iterable[object]) -> List[str]:
    normalized: List[str] = []
    for match in matches:
        if isinstance(match, tuple):
            value = " ".join(str(item) for item in match if item)
        else:
            value = str(match)
        value = re.sub(r"\s+", " ", value).strip()
        if value and value not in normalized:
            normalized.append(value)
    return normalized[:3]
