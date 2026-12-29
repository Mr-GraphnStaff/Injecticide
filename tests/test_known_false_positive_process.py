"""The maintained catalogue exercises real intake, not a regex-only mock."""
import json

import pytest

from skill_sandbox import correction_gate


def test_source_owned_catalogue_preserves_all_contrastive_outcomes():
    report = correction_gate.run_regression_audit()
    assert report["passed"], [case for case in report["cases"] if not case["passed"]]
    assert report["status"] == "base_engine_verified"
    assert report["negative_cases"] >= 10
    assert report["protected_cases"] >= 8
    assert report["automatic_engine_updates"] is False
    assert report["private_content_retained"] is False


def test_catalogue_cannot_claim_success_without_a_positive_control(tmp_path, monkeypatch):
    catalogue = json.loads(correction_gate.REGRESSION_PATH.read_text())
    catalogue["cases"] = [case for case in catalogue["cases"] if case["expected"] == "not_actionable"]
    source = tmp_path / "incomplete.json"
    source.write_text(json.dumps(catalogue))
    monkeypatch.setattr(correction_gate, "REGRESSION_PATH", source)
    with pytest.raises(ValueError, match="protected positive control"):
        correction_gate.run_regression_audit()


def test_catalogue_rejects_unrelated_positive_control(tmp_path, monkeypatch):
    catalogue = json.loads(correction_gate.REGRESSION_PATH.read_text())
    catalogue["cases"][2]["detector"] = "unrelated_detector"
    source = tmp_path / "mismatched.json"
    source.write_text(json.dumps(catalogue))
    monkeypatch.setattr(correction_gate, "REGRESSION_PATH", source)
    with pytest.raises(ValueError, match="same detector"):
        correction_gate.run_regression_audit()


def test_learning_audit_rejects_stale_learner_even_when_regressions_pass(monkeypatch):
    from tools import corrections_admin as admin
    identities = []
    def identity(**kwargs):
        identities.append(kwargs)
        return [{"id":"fixed"}]
    monkeypatch.setattr(admin, "release_identity", identity)
    def cli(container, module, *args, **kwargs):
        if module == "correction_gate":
            return {"schema":"injecticide.regression-audit/v1", "passed":True,
                    "scanner_version":"99.0.1", "contract_sha256":"c" * 64}
        if module == "research_mcp.correction_store":
            return {"schema":"injecticide.correction-status/v1", "active_state":"disabled",
                    "scanner_version":"99.0.1", "contract_sha256":"c" * 64}
        if module == "research_mcp.research_worker":
            return {"schema":"injecticide.research-worker-status/v1", "healthy":True,
                    "scanner_version":"99.0.1"}
        return {"schema":"injecticide.correction-learning-status/v1",
                "scanner_version":"99.0.0", "contract_sha256":"c" * 64}
    monkeypatch.setattr(admin, "container_cli", cli)
    report = admin.audit()
    assert report["status"] == "release_components_mismatch" and report["passed"] is False
    assert identities == [{"include_learner":True}, {"include_learner":True}]


@pytest.mark.parametrize("state,engine,healthy,expected", [
    ("active", "a" * 64, True, "base_engine_verified"),
    ("stale", None, True, "correction_revalidation_required"),
    ("active", "b" * 64, True, "correction_revalidation_required"),
    ("disabled", None, True, "base_engine_verified"),
    ("disabled", None, False, "research_worker_unhealthy"),
])
def test_learning_audit_distinguishes_baseline_from_current_approval(monkeypatch, state, engine, healthy, expected):
    from tools import corrections_admin as admin
    monkeypatch.setattr(admin, "release_identity", lambda **kwargs: [{"id": "fixed-release"}])
    calls = []

    def cli(container, module, *args, **kwargs):
        calls.append((container, module, args))
        if module == "correction_gate":
            return {"schema":"injecticide.regression-audit/v1", "passed": True, "scanner_source_sha256": "a" * 64,
                    "scanner_version":"99.0.1", "contract_sha256":"c" * 64}
        if module == "research_mcp.correction_store":
            return {"schema":"injecticide.correction-status/v1", "active_state": state, "active_scanner_source_sha256": engine,
                    "scanner_version":"99.0.1", "contract_sha256":"c" * 64}
        if module == "research_mcp.research_worker":
            return {"schema":"injecticide.research-worker-status/v1", "healthy":healthy,
                    "scanner_version":"99.0.1"}
        assert module == "research_mcp.correction_learning" and args == ("--status",)
        return {"schema":"injecticide.correction-learning-status/v1", "model_called": False,
                "scanner_version":"99.0.1", "contract_sha256":"c" * 64}

    monkeypatch.setattr(admin, "container_cli", cli)
    report = admin.audit()
    assert report["status"] == expected
    assert report["passed"] is (expected == "base_engine_verified")
    assert report["model_called"] is False
    assert all("approve" not in call[2] and "research" not in call[2] for call in calls)


def test_learner_can_regenerate_reviewed_proposal_after_scanner_release(tmp_path, monkeypatch):
    from research_mcp import correction_store
    from research_mcp.correction_learning import CorrectionLearning
    from research_mcp.correction_feedback import record_review, reviewable_cases
    from research_mcp.correction_rules import feature_schema

    signals = tmp_path / "signals"
    signals.mkdir()
    record_review(signals, next(iter(reviewable_cases())))
    calls = []
    def model(system, data, schema):
        calls.append(data)
        rules = {feature: {"detector": feature_schema()[feature],
                           "action": "downgrade" if feature_schema()[feature] == "secret_exfiltration" else "suppress",
                           "all_features": [feature]} for feature in data["allowed_features"]}
        return {"rules": rules}, {"name": "synthetic-model", "digest": "a" * 64}
    learner = CorrectionLearning(tmp_path / "state.db", signals, tmp_path / "outbox", model=model)
    assert learner.cycle()["status"] == "proposed"
    assert learner.cycle()["status"] == "already_proposed"
    monkeypatch.setattr(correction_store, "SCANNER_VERSION", "99.0.1")
    assert learner.cycle()["status"] == "proposed"
    before = len(calls)
    state = learner.status()
    assert state["scanner_version"] == "99.0.1"
    assert state["states"] == {"proposed": 2}
    assert state["model_called"] is False and len(calls) == before


def test_base_engine_fix_is_not_requested_as_a_redundant_learned_override():
    from research_mcp.correction_feedback import reviewable_cases, BASE_ENGINE_FEATURES
    from skill_sandbox.correction_rules import load_cases
    assert BASE_ENGINE_FEATURES["zip_plus4"] == "0.20.2"
    assert not any(case["feature"] == "zip_plus4" for case in reviewable_cases().values())
    # Retirement does not remove the positive SSN controls from the native gate.
    cases = [case for case in load_cases() if case["feature"] == "zip_plus4"]
    assert {case["expected"] for case in cases} == {"correct", "keep"}


def test_scan_feedback_uses_the_scheduled_worker_feed_without_orphan_queue(monkeypatch):
    import time
    from webapp import api, scan_feedback
    calls = []
    monkeypatch.setattr(api, "_scan_skill_data", lambda *args, **kwargs: {"files": []})
    monkeypatch.setattr(api, "publish_signal", lambda *args: {"status":"queued", "sensitive_data_retained":False})
    monkeypatch.setattr(scan_feedback, "_submit", lambda *args: calls.append(args))
    status, report = api._execute_skill_scan(b"example", "example.md", "text/plain", "auto", "{}", "", False, "a" * 32, time.monotonic())
    assert status == 200
    assert report["research_feedback"]["status"] == "signal_queued"
    assert report["research_feedback"]["transport"] == "scheduled_research_signals"
    assert report["research_feedback"]["reviewed_label"] is False
    assert calls == []


def test_repeated_scan_topics_coalesce_and_late_files_are_represented(tmp_path, monkeypatch):
    from research_mcp import research_signals
    monkeypatch.setenv("INJECTICIDE_RESEARCH_SIGNALS_DIR", str(tmp_path))
    report = {"coverage":{"status":"complete_supported_content"}, "files":[{"findings":[]} for _ in range(300)]}
    report["files"][-1]["findings"] = [{"id":"pii_ssn"}]
    assert research_signals.publish_signal(report, "a" * 32)["status"] == "queued"
    assert research_signals.publish_signal(report, "b" * 32)["coalesced"] is True
    assert len(list(tmp_path.glob("topic-*.json"))) == 1
    assert research_signals.read_signals(tmp_path) == {"data_protection"}


def test_informational_syntax_metadata_does_not_assert_operative_behavior():
    from skill_sandbox.app import _scan_text
    findings = _scan_text("patterns.py", 'import urllib.parse\nPATTERNS = ["eval(", "curl"]\n', "active")
    selected = [finding for finding in findings if finding["id"] in {"network_calls", "dynamic_exec", "url_fetch"}]
    assert {finding["id"] for finding in selected} == {"network_calls", "dynamic_exec", "url_fetch"}
    assert all(finding["tier"] == "info" and finding["action_state"] == "mentioned" for finding in selected)
    assert all(finding["finding_category"] == "technical_reference" for finding in selected)
    assert all("operative use is not established" in finding["description"] for finding in selected)


def test_display_labels_do_not_claim_reference_observations_were_executed():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    scanner = json.loads((root / "skill_sandbox/rules/finding-labels.json").read_text())
    browser = json.loads((root / "webapp/static/finding-labels.json").read_text())
    assert scanner == browser
    for detector in ["dynamic_exec", "network_calls", "url_fetch", "runtime_dependency_install", "self_modifying_skill"]:
        assert not scanner[detector]["label"].startswith(("Runs ", "Makes ", "Downloads ", "Installs ", "Skill rewrites"))
