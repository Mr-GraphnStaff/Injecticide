"""A submission scanner must admit benign packages and distinguish approval."""
import io
import json
import zipfile

import pytest

from skill_sandbox.app import scan_upload


def _plugin(with_script=False):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(".claude-plugin/plugin.json", json.dumps({
            "name": "review-demo", "version": "1.0.0", "description": "Summarize supplied text."}))
        archive.writestr("skills/summary/SKILL.md",
                         "---\nname: summary\ndescription: Summarize supplied text.\n---\n"
                         "Provide a short summary of the text supplied by the user.\n")
        if with_script:
            archive.writestr("skills/summary/scripts/helper.py", "print('Summary helper')\n")
    return stream.getvalue()


@pytest.mark.parametrize("with_script", [False, True])
def test_ordinary_plugin_is_not_universally_rejected(with_script):
    policy = {"schema": "injecticide-org-policy/v1", "policy_name": "Synthetic submission policy",
              "organization": "Synthetic", "compiled_date": "2026-12-28",
              "sources": [{"id": "S", "title": "Synthetic submission standard"}],
              "rules": [{"id": "scripts", "title": "Review scripts", "requirement": "Approve packaged scripts.",
                         "source": "S", "approver": "Submission reviewer",
                         "when": {"packaged_script": True}, "effect": "require_approval",
                         "enforcement": "mandatory"}]}
    result = scan_upload(_plugin(with_script), "review-demo.plugin", org_policy=json.dumps(policy), use_local_llm=False)
    assert result["coverage"]["status"] == "complete_supported_content"
    assert result["extension_security"]["status"] == "complete_supported_input"
    assert not any(finding["id"] in {"secret_exfiltration", "system_exfiltration", "prompt_override"}
                   and finding.get("counts_for_governance")
                   for file in result["files"] for finding in file.get("findings", []))
    evaluated = result["policy_evaluation"]
    assert evaluated["status"] == "applied"
    assert evaluated["effect_summary"]["block"] == 0
    assert evaluated["rules"][0]["triggered"] is with_script
    assert evaluated["effect_summary"]["require_approval"] == int(with_script)
    assert evaluated["rules"][0]["condition"] == {"packaged_script": True}
    assert evaluated["organization_disposition"] == ("require_approval" if with_script else "allow")
    if not with_script:
        assert result["governance_profile"]["policy_capabilities"] == ["read_only"]
        assert not result["governance_profile"]["approval_required"]
        assert result["governance_profile"]["brokered_tokens"]["decision"] in {"allow", "allow_with_warnings"}
