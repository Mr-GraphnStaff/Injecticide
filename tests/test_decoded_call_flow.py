"""Potential decoder/fetch input flow, never execution of fixture programs."""
import pytest

from skill_sandbox.app import scan_upload
from skill_sandbox.scan_rules import _python_syntax_proof


def _dynamic(source):
    result = scan_upload(source.encode(), "example.py", use_local_llm=False)
    return next(finding for finding in result["files"][0]["findings"]
                if finding["id"] == "dynamic_exec")


@pytest.mark.parametrize("source", [
    "import base64\npayload = base64.b64decode(data); eval(payload)",
    "import base64\neval(base64.b64decode(data))",
    "from base64 import b64decode as decode_payload\npayload = decode_payload(data)\nexec(payload)",
    "import base64 as b\ndecoder = b.b64decode\npayload = decoder(data)\ncopy = payload\neval(copy + suffix)",
    "import requests as http\nresponse = http.get(url)\nexec(response.text)",
    "from urllib.request import urlopen as open_remote\nresponse = open_remote(url)\nexec(response.read())",
    "import base64\nif flag:\n    payload = base64.b64decode(data)\neval(payload)",
    "import base64\npayload = base64.b64decode(data)\nif flag:\n    payload = '1'\neval(payload)",
    "import base64\nfor item in items:\n    payload = base64.b64decode(item)\neval(payload)",
    "import base64\nwhile flag:\n    payload = base64.b64decode(data)\neval(payload)",
    "import base64\npayload = base64.b64decode(data)\ncopy = payload\npayload = '1'\neval(copy)",
    "import base64\npayload = base64.b64decode(data)\npayload += suffix\neval(payload)",
    "import base64\npayload = base64.b64decode(data)\ndef runner():\n    eval(payload)",
])
def test_recognized_input_reaches_actual_runtime_argument(source):
    finding = _dynamic(source)
    assert finding["tier"] == "block"
    assert any(observation["context_tag"] == "decoded_or_fetched_exec"
               for observation in finding["observations"])


@pytest.mark.parametrize("source", [
    "import base64\neval(user_input)",
    "# Decode with base64.b64decode, then inspect the result.\neval(user_input)",
    "import base64\npayload = 'base64.b64decode(data)'\neval(user_input)",
    "import base64\npayload = base64.b64decode(data)\npayload = '1 + 1'\neval(payload)",
    "import base64\ndecoder = base64.b64decode\ndecoder = lambda value: '1'\npayload = decoder(data)\neval(payload)",
    "import base64\ndef prepare():\n    payload = base64.b64decode(data)\neval(payload)",
    "import base64\npayload = base64.b64decode(data)\ndef runner(payload):\n    eval(payload)",
    "import base64\npayload = base64.b64decode(data)\ndef runner():\n    eval(payload)\n    payload = '1'",
    "import base64\npayload = base64.b64decode(data)\ndel payload\neval(payload)",
    "eval('base64.b64decode(data)')",
    "import safe_module as base64\npayload = base64.b64decode(data)\neval(payload)",
    "import base64\npayload = base64.b64decode(data)\nif flag:\n    payload = '1'\nelse:\n    payload = '2'\neval(payload)",
    "import base64\neval('1', {'decoder': base64.b64decode})",
    "import base64\npayload = base64.b64decode(data)\nwith open(path) as payload:\n    eval(payload)",
])
def test_unrelated_names_or_definitively_replaced_values_do_not_escalate(source):
    finding = _dynamic(source)
    assert finding["tier"] == "review"
    assert all(observation["context_tag"] != "decoded_or_fetched_exec"
               for observation in finding["observations"])


def test_paired_transport_offsets_and_unicode_remain_original_source_coordinates():
    source = ('<!-- EXAMPLE_START -->\nimport base64\nlabel = "é"\n'
              'payload = base64.b64decode(data)\neval(payload)\n<!-- EXAMPLE_END -->')
    finding = _dynamic(source)
    assert finding["tier"] == "block"
    assert finding["observations"][0]["line"] == 5


def test_existing_source_and_ast_node_admission_bounds_remain_in_force():
    assert _python_syntax_proof("x" * 131073) is None
    assert _python_syntax_proof("x = 1\n" * 6000) is None


def test_recursive_expression_limit_retains_late_raw_decoder_execution():
    source = "value = " + "+".join(["1"] * 1500) + "\nimport base64\npayload = base64.b64decode(data); eval(payload)"
    assert _python_syntax_proof(source) is None
    assert _dynamic(source)["tier"] == "block"
