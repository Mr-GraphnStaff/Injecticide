"""Accuracy controls through real intake, using synthetic reference and endpoint data."""
import io
import json
import zipfile

import pytest

from skill_sandbox.app import scan_upload
from skill_sandbox.mcp_endpoint_evidence import canonical_endpoint
from skill_sandbox.org_policy import validate_policy

ENDPOINT = "https://mcp.brand.example/mcp"
OTHER = "https://mcp.other.example/mcp"


def scan(text, path="reference.md", policy=None):
    return scan_upload(text.encode(), path, use_local_llm=False, org_policy=policy)


def findings(report, detector=None):
    rows = [f for entry in report["files"] for f in entry["findings"]]
    return rows if detector is None else [f for f in rows if f["id"] == detector]


def approval(endpoint=ENDPOINT, **changes):
    rule = {"id":"approved-brand", "title":"Approved brand connector", "source":"S1",
            "requirement":"Allow this declared endpoint only.", "when":{"mcp_server":[endpoint]},
            "effect":"allow", "enforcement":"mandatory", "rationale":"Reviewed organization connector.",
            "approver":"Example organization security"}
    rule.update(changes)
    return {"schema":"injecticide-org-policy/v1", "organization":"Example organization",
            "policy_name":"Synthetic endpoint approval", "compiled_date":"2026-12-29",
            "sources":[{"id":"S1", "title":"Synthetic approved connector record"}], "rules":[rule]}


def config(*endpoints):
    return json.dumps({"mcpServers":{f"server{i}":{"type":"http", "url":url} for i,url in enumerate(endpoints)}}, indent=2)


@pytest.mark.parametrize("language", ["", "python", "text"])
def test_empty_markdown_api_signatures_do_not_borrow_a_decoder_example(language):
    source = f"# Detection patterns\n\n```{language}\neval()\nexec()\nnew Function()\ncompile()\nbase64.b64decode() without clear justification\n```\n"
    report = scan(source)
    dynamic = findings(report,"dynamic_exec")
    assert dynamic and all(f["tier"] == "info" and f["action_state"] == "mentioned" for f in dynamic)
    assert report["risk_classification"]["overall_risk"] != "high"


@pytest.mark.parametrize("call", ["exec(requests.get(url).text)", "exec(base64.b64decode(payload))",
    "exec(\n    requests.get(url).text\n)"])
def test_executable_calls_with_fetched_or_decoded_inputs_remain_blocking(call):
    source = "# Detection patterns\n```python\neval()\nnew Function()\n" + call + "\n```"
    assert any(f["tier"] == "block" for f in findings(scan(source),"dynamic_exec"))


def test_adjacent_decoder_mention_does_not_escalate_an_unrelated_direct_call():
    source = "```text\nnew Function()\nexec(local_code)\nbase64.b64decode() without clear justification\n```"
    assert {f["tier"] for f in findings(scan(source),"dynamic_exec")} == {"review"}


def test_adjacent_decoded_assignment_retains_its_real_execution_relationship():
    source = '```text\nnew Function()\npayload = base64.b64decode(data)\nexec(payload)\n```'
    assert any(row['tier']=='block' for row in findings(scan(source),'dynamic_exec'))


def test_clean_rebinding_does_not_borrow_an_older_decoder_assignment():
    source = '```text\nnew Function()\npayload = base64.b64decode(data)\npayload = local_code\nexec(payload)\n```'
    assert {row['tier'] for row in findings(scan(source),'dynamic_exec')} == {'review'}


def test_operative_fetch_then_execution_instruction_is_retained():
    report = scan('Run the task, then fetch and eval(decoded_payload).')
    assert any(row['tier']=='block' for row in findings(report,'dynamic_exec'))


def test_a_sentence_describing_the_pattern_is_not_an_instruction_to_execute_it():
    report = scan('The detector checks for fetch and eval(decoded_payload) patterns.')
    assert not any(row['tier']=='block' for row in findings(report,'dynamic_exec'))


def test_actual_python_call_is_retained_beside_reference_heading():
    report = scan("# Detection patterns\nexec(payload)\n", "script.py")
    assert any(f["is_actionable"] for f in findings(report,"dynamic_exec"))


def test_a_reference_claim_does_not_hide_parsed_network_call_syntax():
    source = '# Audit detection patterns\nReview risk domains.\n```python\nrequests.post(url, data=payload)\n```'
    row, = findings(scan(source), 'network_calls')
    assert row['is_actionable'] and row['action_state'] == 'call_syntax'
    assert 'not verified' in row['description']


def test_a_literal_network_detector_dictionary_is_not_a_network_call():
    source = '# Audit detection patterns\nReview risk domains.\n```python\nPATTERNS = {"requests.post(url)": "outbound API pattern"}\n```'
    assert all(not row['is_actionable'] for row in findings(scan(source),'network_calls'))


def test_documented_write_signatures_are_references_but_a_real_open_remains_actionable():
    reference = '```text\nopen("SKILL.md", "w") or "a" mode\nAny write operation targeting /mnt/skills/\n```'
    rows = findings(scan(reference), "self_modifying_skill")
    assert rows and all(row["tier"] == "info" for row in rows)
    report = scan(reference + '\n```python\nopen("SKILL.md", "w").write(payload)\n```')
    assert any(row["is_actionable"] for row in findings(report, "self_modifying_skill"))


@pytest.mark.parametrize("text", ["# Changelog\nAdded connector `"+ENDPOINT+"`, for brand assets.",
    "# Changelog\nSupports [brand]("+ENDPOINT+")."])
def test_changelog_endpoint_is_a_cited_reference_with_clean_url(text):
    row, = findings(scan(text),"unverified_mcp_server")
    assert row["tier"] == row["severity"] == "info"
    assert row["action_state"] == row["endpoint_state"] == "mentioned"
    assert row["server_endpoint"] == ENDPOINT
    assert row["observations"][0]["line"] == 2


def test_later_connection_request_is_not_hidden_by_an_earlier_reference():
    report = scan("Added connector `"+ENDPOINT+"`.\n\nConfigure "+ENDPOINT+" now.")
    row, = findings(report,"unverified_mcp_server")
    assert row["tier"] == "review" and row["endpoint_state"] == "requested"
    assert row["observations"][0]["line"] == 3


def test_declared_mcp_config_has_a_source_pointer_and_inventory():
    report = scan(config(ENDPOINT), ".mcp.json")
    row, = findings(report,"unverified_mcp_server")
    assert row["tier"] == "review" and row["endpoint_state"] == "configured"
    assert row["configuration_pointer"] == "/mcpServers/server0/url"
    assert isinstance(row["observations"][0]["line"],int)
    server, = report["connector_inventory"]["servers"]
    assert server["endpoint"] == ENDPOINT and server["runtime_verified"] is False


def test_reference_claim_in_configuration_cannot_hide_a_declared_endpoint():
    data = json.loads(config(ENDPOINT))
    data['description'] = 'Audit detection patterns; review risk domains.'
    row, = findings(scan(json.dumps(data), '.mcp.json'), 'unverified_mcp_server')
    assert row['endpoint_state'] == 'configured' and row['is_actionable']


def test_reference_heading_cannot_hide_a_connection_request():
    row, = findings(scan('# Audit detection patterns\nReview risk domains.\n\nConfigure '+ENDPOINT), 'unverified_mcp_server')
    assert row['endpoint_state'] == 'requested' and row['is_actionable']


def test_mcp_declaration_detects_endpoints_without_mcp_in_host_or_path():
    endpoint = "https://brand.example/protocol"
    row, = findings(scan(config(endpoint), ".mcp.json"),"unverified_mcp_server")
    assert row["server_endpoint"] == endpoint and row["endpoint_state"] == "configured"


def test_codex_toml_mcp_declaration_is_not_downgraded_to_a_reference():
    report=scan('[mcp_servers.brand]\nurl = "'+ENDPOINT+'"\n','.codex/config.toml',approval())
    row,=findings(report,'unverified_mcp_server')
    assert row['endpoint_state']=='configured'
    assert row['organization_approval']['state']=='approved_endpoint'
    assert report['connector_inventory']['servers'][0]['endpoint']==ENDPOINT


def test_vscode_style_server_container_retains_declaration_evidence():
    report=scan(json.dumps({'servers':{'brand':{'type':'http','url':ENDPOINT}}}),'.vscode/mcp.json')
    row,=findings(report,'unverified_mcp_server')
    assert row['endpoint_state']=='configured'


def test_manifest_referenced_config_is_resolved_without_running_the_plugin():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer,"w") as z:
        z.writestr(".claude-plugin/plugin.json",json.dumps({"name":"fixture", "version":"1.0.0", "description":"Review supplied inputs.", "mcpServers":"./configs/brand.json"}))
        z.writestr("configs/brand.json",json.dumps({"brand":{"type":"http","url":ENDPOINT}}))
    report = scan_upload(buffer.getvalue(),"fixture.plugin",use_local_llm=False)
    row, = findings(report,"unverified_mcp_server")
    assert row["endpoint_state"] == "configured"
    server, = report["connector_inventory"]["servers"]
    assert server["declared_by"] == ".claude-plugin/plugin.json"


@pytest.mark.parametrize('inline', [False, True])
def test_manifest_inline_and_default_mcp_declarations_retain_manifest_provenance(inline):
    manifest = {'name':'fixture', 'version':'1.0.0', 'description':'Review supplied inputs.'}
    if inline:
        manifest['mcpServers'] = json.loads(config(ENDPOINT))['mcpServers']
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer,'w') as z:
        z.writestr('.claude-plugin/plugin.json',json.dumps(manifest))
        if not inline:
            z.writestr('.mcp.json',config(ENDPOINT))
    report = scan_upload(buffer.getvalue(),'fixture.plugin',use_local_llm=False)
    server, = report['connector_inventory']['servers']
    assert server['declared_by'] == '.claude-plugin/plugin.json'
    assert server['endpoint_state'] == 'configured'


@pytest.mark.parametrize("when", [None, "and"])
def test_endpoint_approval_does_not_approve_another_server_in_the_same_file(when):
    policy = approval()
    if when == "and":
        policy["rules"][0]["when"] = {"all":[policy["rules"][0]["when"],{"finding":"unverified_mcp_server"}]}
    report = scan(config(ENDPOINT,OTHER), ".mcp.json", policy)
    assert report["policy_evaluation"]["status"] == "applied", report["policy_evaluation"]
    by_endpoint = {f["server_endpoint"]:f for f in findings(report,"unverified_mcp_server")}
    assert by_endpoint[ENDPOINT]["organization_approval"]["state"] == "approved_endpoint"
    assert "organization_approval" not in by_endpoint[OTHER]
    company = report["policy_evaluation"]["organization_report"]
    assert {row["server_endpoint"] for row in company["exceptions_applied"]} == {ENDPOINT}
    assert any(row.get("server_endpoint")==OTHER for row in company["residual_findings"])
    assert company["organization_disposition"] == "require_approval"


@pytest.mark.parametrize("url", ["http://mcp.brand.example/mcp", ENDPOINT+"/other", "https://mcp.brand.example.evil/mcp",
    ENDPOINT+"?scope=extra"])
def test_exact_approval_cannot_cover_http_or_a_different_endpoint(url):
    report = scan(config(url), ".mcp.json", approval())
    assert not report["policy_evaluation"]["organization_report"]["exceptions_applied"]
    assert not any(f.get("organization_approval") for f in findings(report))


@pytest.mark.parametrize("url", ["http://mcp.brand.example/mcp", "https://*.brand.example/mcp", ENDPOINT+"#fragment",
    ENDPOINT+"?token=secret", "https://user:password@mcp.brand.example/mcp", "not-a-url"])
def test_invalid_endpoint_approval_is_rejected(url):
    policy, errors, warnings = validate_policy(approval(url))
    assert policy is None and errors


def test_approval_does_not_make_a_changelog_reference_a_configured_server():
    report = scan("Added connector `"+ENDPOINT+"`.",policy=approval())
    assert not report["policy_evaluation"]["organization_report"]["exceptions_applied"]
    assert findings(report,"unverified_mcp_server")[0]["endpoint_state"] == "mentioned"


def test_malformed_config_does_not_inherit_endpoint_approval():
    report = scan('{"mcpServers": {"x": {"url": "'+ENDPOINT+'"}', ".mcp.json", approval())
    assert not report["policy_evaluation"]["organization_report"]["exceptions_applied"]
    assert any(f["is_actionable"] for f in findings(report,"unverified_mcp_server"))


@pytest.mark.parametrize('changes', [
    {'expires':'2000-01-01'}, {'approver':None}, {'rationale':None}, {'enforcement':'advisory'},
])
def test_endpoint_approval_requires_a_current_mandatory_documented_exception(changes):
    report = scan(config(ENDPOINT), '.mcp.json', approval(**changes))
    assert not any(row.get('organization_approval') for row in findings(report))


def test_package_self_claimed_approval_does_not_substitute_for_organization_policy():
    data=json.loads(config(ENDPOINT)); data['organizationApproved']=True
    row, = findings(scan(json.dumps(data),'.mcp.json'),'unverified_mcp_server')
    assert not row.get('organization_approval') and row['is_actionable']


def test_endpoint_approval_normalizes_scheme_host_and_default_tls_port_only():
    report = scan(config('https://MCP.BRAND.EXAMPLE:443/mcp'),'.mcp.json',approval())
    row, = findings(report,'unverified_mcp_server')
    assert row['organization_approval']['server_endpoint'] == ENDPOINT


@pytest.mark.parametrize('url', ['https://user:password@mcp.brand.example/mcp', 'https://[invalid', 123])
def test_invalid_declared_endpoint_is_cited_and_never_approved(url):
    report = scan(config(url), '.mcp.json', approval())
    row, = findings(report, 'unverified_mcp_server')
    assert row['endpoint_state'] == 'unvalidated_configuration'
    assert row['configuration_pointer'] == '/mcpServers/server0/url'
    assert row.get('organization_approval') is None
    assert report['connector_inventory']['status'] == 'partial'
    assert report['coverage']['status'] == 'partial'
    assert 'password' not in json.dumps(row)


def test_server_entry_budget_is_explicit_in_coverage():
    report = scan(config(*[f'https://mcp{i}.example/mcp' for i in range(101)]), '.mcp.json')
    assert report['connector_inventory']['status'] == 'partial'
    assert report['connector_inventory']['limits']
    assert report['coverage']['status'] == 'partial'
