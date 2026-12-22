# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Exercise nd_rest through the real HTTP response decoder and request helper."""

import json
from io import BytesIO
from types import SimpleNamespace

import pytest

from ansible.module_utils import basic
from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi
from ansible_collections.cisco.nd.plugins.module_utils import nd
from ansible_collections.cisco.nd.plugins.modules import nd_rest

HTML = "<!DOCTYPE html>\r\n<html><body>ISSU report — 漢字 🙂</body></html>\n"
PATH = "/api/v1/analyze/programmableReports/reports/fixture/export"


class ModuleResult(Exception):
    pass


@pytest.fixture
def run_rest(monkeypatch):
    def run(responses, **options):
        calls = []
        pending = iter(responses)

        class Connection:
            def __init__(self, _socket_path):
                pass

            def set_params(self, _params):
                pass

            def pop_messages(self):
                return []

            def send_request(self, method, path, data=None):
                calls.append((method, path, data))
                status, text = next(pending)
                decoder = object.__new__(HttpApi)
                decoder.info = {}
                decoder.error = None
                decoder.status = status
                response = SimpleNamespace(
                    headers={},
                    msg="fixture response",
                    getcode=lambda: status,
                    geturl=lambda: "https://nd.example" + path,
                    info=lambda: {},
                )
                return decoder._verify_response(response, method, path, None if text is None else BytesIO(text.encode("utf-8")))

        def exit_json(_self, **result):
            raise ModuleResult(result)

        def fail_json(_self, **result):
            result["failed"] = True
            raise ModuleResult(result)

        args = {"host": "nd.example", "username": "fixture-user", "password": "fixture-password", "path": PATH}
        args.update(options)
        monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode("utf-8"))
        if hasattr(basic, "_ANSIBLE_PROFILE"):
            monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
        monkeypatch.setattr(nd, "Connection", Connection)
        monkeypatch.setattr(basic.AnsibleModule, "exit_json", exit_json)
        monkeypatch.setattr(basic.AnsibleModule, "fail_json", fail_json)
        with pytest.raises(ModuleResult) as captured:
            nd_rest.main()
        return captured.value.args[0], calls

    return run


def test_get_exports_html_text_without_changing_the_playbook(run_rest):
    result, calls = run_rest([(200, HTML)])
    assert result.get("failed") is not True
    assert result["current"] == result["jsondata"] == HTML
    assert result["current"].encode("utf-8") == HTML.encode("utf-8")
    assert result["status"] == 200 and result["changed"] is False
    assert calls == [("GET", PATH, None)]


@pytest.mark.parametrize("status", [200, 207])
def test_json_and_multistatus_keep_parsed_output_and_metadata_sanitizing(run_rest, status):
    body = {"metadata": {"fixture": True}, "results": [{"status": "failed"}, {"status": "success"}]}
    result, calls = run_rest([(status, json.dumps(body))])
    assert result.get("failed") is not True
    assert result["jsondata"] == body
    assert result["current"] == {"results": body["results"]}
    assert result["status"] == status and result["changed"] is False
    assert len(calls) == 1


@pytest.mark.parametrize("status,body", [(200, "null"), (204, None)])
def test_empty_and_null_responses_are_not_replaced_with_text(run_rest, status, body):
    result, calls = run_rest([(status, body)])
    assert result.get("failed") is not True
    assert result["current"] is None and result["jsondata"] is None
    assert result["status"] == status and result["changed"] is False
    assert len(calls) == 1


@pytest.mark.parametrize("method", ["put", "patch", "delete"])
@pytest.mark.parametrize("same", [True, False])
def test_write_compares_previous_and_current_text(run_rest, method, same):
    before = HTML if same else "<!DOCTYPE html><p>previous</p>"
    result, calls = run_rest([(200, before), (200, HTML)], method=method, content={"fixture": True})
    assert result.get("failed") is not True
    assert result["previous"] == before and result["current"] == HTML
    assert result["changed"] is (not same)
    assert [call[0] for call in calls] == ["GET", method.upper()]


def test_suppress_previous_does_not_add_a_request(run_rest):
    result, calls = run_rest([(200, HTML)], method="put", content={"fixture": True}, suppress_previous=True)
    assert result.get("failed") is not True
    assert result["previous"] == {} and result["current"] == HTML and result["changed"] is True
    assert [call[0] for call in calls] == ["PUT"]


def test_check_mode_reads_previous_but_never_writes(run_rest):
    content = {"fixture": True}
    result, calls = run_rest([(200, HTML)], method="put", content=content, _ansible_check_mode=True)
    assert result.get("failed") is not True
    assert result["previous"] == HTML and result["current"] == HTML
    assert result["jsondata"] == content and result["changed"] is True
    assert [call[0] for call in calls] == ["GET"]


@pytest.mark.parametrize("body", [HTML, json.dumps({"code": "fixture", "message": "denied"})])
def test_error_status_does_not_become_raw_success(run_rest, body):
    result, calls = run_rest([(400, body)])
    assert result["failed"] is True
    assert result["status"] == 400
    assert len(calls) == 1


@pytest.mark.parametrize("output_format", [None, "json", "raw", "auto"])
@pytest.mark.parametrize("body,raw", [({"fixture": True}, None), (None, HTML), (None, None)])
def test_request_preserves_existing_modes_and_auto_fallback(monkeypatch, output_format, body, raw):
    info = {"body": body, "status": 200, "msg": "OK", "url": "https://nd.example" + PATH}
    if raw is not None:
        info["raw"] = raw
    connection = SimpleNamespace(
        set_params=lambda _params: None,
        pop_messages=lambda: [],
        send_request=lambda *_args: dict(info),
    )
    monkeypatch.setattr(nd, "Connection", lambda _socket_path: connection)
    module = SimpleNamespace(params={}, _socket_path=None, _debug=False)
    helper = nd.NDModule(module)
    options = {} if output_format is None else {"output_format": output_format}
    result = helper.request(PATH, method="GET", **options)
    expected = raw if output_format == "raw" or (output_format == "auto" and body is None and raw is not None) else body
    assert result == expected
