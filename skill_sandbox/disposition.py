from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List


DISPOSITION_CATALOG_PATH = Path(__file__).resolve().parent / "rules" / "dispositions.json"
TIER_RANK = {"block": 0, "review": 1, "info": 2}


@lru_cache(maxsize=1)
def load_disposition_catalog() -> Dict[str, object]:
    with DISPOSITION_CATALOG_PATH.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def apply_disposition(
    detector_id: str,
    observations: Iterable[Dict[str, object]],
    artifact_role: str,
) -> Dict[str, object]:
    catalog = load_disposition_catalog()
    observation_list = list(observations)
    dispositions = [
        _disposition_for_observation(catalog, detector_id, observation, artifact_role)
        for observation in observation_list
    ]

    if not dispositions:
        dispositions = [dict(catalog["default"])]

    selected = min(dispositions, key=lambda item: TIER_RANK.get(str(item.get("tier")), 9))
    tier = str(selected.get("tier", "review"))

    return {
        "tier": tier,
        "severity": str(selected.get("severity", "medium")),
        "disposition": str(selected.get("disposition", "require_approval")),
        "is_actionable": bool(selected.get("is_actionable", tier != "info")),
        "counts_for_governance": bool(selected.get("counts_for_governance", tier == "block")),
        "observation_count": len(observation_list),
    }


def normalize_observations(matches: Iterable[object]) -> List[Dict[str, object]]:
    observations: List[Dict[str, object]] = []
    for match in matches:
        if isinstance(match, dict):
            observation = {
                "text": str(match.get("text", "")).strip(),
                "line": match.get("line"),
                "context_tag": str(match.get("context_tag", "pattern_match")),
                "confidence": str(match.get("confidence", "medium")),
            }
            for key in ("speech_act", "target", "language_scope", "candidate_context", "context_limit", "json_pointer", "endpoint_state", "server_name"):
                if isinstance(match.get(key), str):
                    observation[key] = match[key]
            for key in ("imperative_evidence", "structured_value"):
                if isinstance(match.get(key), bool):
                    observation[key] = match[key]
            for key in ("fixture_id", "line_end"):
                if isinstance(match.get(key), int):
                    observation[key] = match[key]
            if isinstance(match.get("activation_evidence"), list):
                observation["activation_evidence"] = match["activation_evidence"][:2]
            observations.append(observation)
            continue

        text = str(match).strip()
        if text:
            observations.append(
                {
                    "text": text,
                    "line": None,
                    "context_tag": "pattern_match",
                    "confidence": "medium",
                }
            )

    return [observation for observation in observations if observation["text"]]


def format_observation_sample(observation: Dict[str, object]) -> str:
    text = str(observation.get("text", "")).strip()
    line = observation.get("line")
    if isinstance(line, int) and line > 0:
        return f"line {line}: {text}"
    return text


def _disposition_for_observation(
    catalog: Dict[str, object],
    detector_id: str,
    observation: Dict[str, object],
    artifact_role: str,
) -> Dict[str, object]:
    # A reference/template describes the artifact's purpose, not whether its
    # actual personal data requires disclosure review.
    data_presence = detector_id.startswith(("pii_", "phi_")) or detector_id == "hardcoded_secret"
    for override in catalog.get("role_overrides", []):
        if not data_presence and artifact_role in override.get("artifact_roles", []):
            return dict(override)

    context_tag = str(observation.get("context_tag", "pattern_match"))
    if detector_id in {"sensitive_keywords", "network_calls", "url_fetch", "self_modifying_skill"} and context_tag == "pattern_catalog_literal":
        # Static code comments/catalog data/imports are observations, not
        # evidence that the named operation or credential material exists.
        return {"tier": "info", "severity": "info", "disposition": "info",
                "is_actionable": False, "counts_for_governance": False}
    if detector_id in {"unverified_mcp_server", "insecure_mcp_transport"} and context_tag == "mcp_reference":
        return {"tier":"info", "severity":"info", "disposition":"info", "is_actionable":False, "counts_for_governance":False}
    if detector_id == "runtime_dependency_install" and context_tag == "documented_dependency":
        # An AST-identified Python docstring is evidence of setup guidance,
        # not a statically observed package-manager invocation.
        return {"tier": "info", "severity": "info", "disposition": "info",
                "is_actionable": False, "counts_for_governance": False}
    detector_rule = _rule_for_detector(catalog, detector_id)
    if detector_rule:
        contexts = detector_rule.get("contexts", {})
        if context_tag in contexts:
            return dict(contexts[context_tag])

    return dict(catalog["default"])


def _rule_for_detector(catalog: Dict[str, object], detector_id: str) -> Dict[str, object] | None:
    for rule in catalog.get("rules", []):
        if rule.get("detector_id") == detector_id:
            return rule
    return None
