# Copyright: (c) 2026, astawast <astawast@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Secrets stay out of debug logs, error text and public result copies while requests keep the real values."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType
from ansible_collections.cisco.nd.plugins.module_utils.rest.redaction import NO_LOG_PLACEHOLDER, SecretRedactor, get_redactor
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender

# BGP passwords must be hex; these are dummies that never reach a controller.
USER_SECRET = "d0d0cafe0001"
ND_SECRET = "d0d0cafe0002"
ALL_SECRETS = (USER_SECRET, ND_SECRET)
CONNECTION = "ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd.Connection"


def _assert_clean(text):
    for secret in ALL_SECRETS:
        assert secret not in text


def test_response_handler_does_not_log_raw_controller_message(caplog):
    caplog.set_level(logging.DEBUG)
    handler = ResponseHandler()
    handler.verb = HttpVerbEnum.GET
    handler.response = {"RETURN_CODE": 400, "MESSAGE": f"Invalid credential {ND_SECRET}", "DATA": None}

    handler.commit()

    assert handler.response["MESSAGE"].endswith(ND_SECRET)
    assert not handler.result["success"]
    assert "RETURN_CODE 400" in caplog.text
    _assert_clean(caplog.text)


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (ND_SECRET, TypeError),
        ({"RETURN_CODE": 400, "DATA": {"bgpPassword": ND_SECRET}}, ValueError),
        ({"MESSAGE": f"Invalid credential {ND_SECRET}"}, ValueError),
    ],
)
def test_invalid_controller_response_is_not_echoed_in_error(response, error):
    handler = ResponseHandler()
    with pytest.raises(error) as exc_info:
        handler.response = response

    _assert_clean(str(exc_info.value))


def test_redactor_masks_by_key_and_by_registered_value_without_mutating():
    module = SimpleNamespace(no_log_values={"short", "short-and-longer"})
    redactor = SecretRedactor(module)
    redactor.add_keys({"bgpPassword", "", None})
    data = {"fabricData": {"bgpPassword": "k1", "empty": ""}, "items": ({"bgpPassword": None}, "has short-and-longer")}

    assert redactor.redact_keys(data) == {
        "fabricData": {"bgpPassword": NO_LOG_PLACEHOLDER, "empty": ""},
        "items": [{"bgpPassword": None}, "has short-and-longer"],
    }
    assert redactor.redact(data)["items"][1] == f"has {NO_LOG_PLACEHOLDER}"
    assert data["fabricData"]["bgpPassword"] == "k1"
    module.no_log_values.add("k9")
    assert redactor.redact_text("failed with k9") == f"failed with {NO_LOG_PLACEHOLDER}"
    assert redactor.keys == frozenset({"bgpPassword"})


def test_only_secret_field_values_are_registered_from_responses():
    module = SimpleNamespace(no_log_values=set())
    redactor = SecretRedactor(module)
    redactor.add_secret_value_keys({"bgpPassword"})
    redactor.add_sensitive_containers({"vrfTemplateConfig": frozenset({"vrfVlanName"})})

    redactor.register_secret_values({"vrfs": [{"fabricData": {"bgpPassword": ND_SECRET}, "vrfTemplateConfig": {"vrfVlanName": "true"}}, {"bgpPassword": ""}]})

    assert module.no_log_values == {ND_SECRET}
    assert "vrfTemplateConfig" in redactor.keys


def test_get_redactor_is_shared_per_module():
    module = SimpleNamespace()
    assert get_redactor(module) is get_redactor(module)
    assert get_redactor(None) is not get_redactor(None)
    assert isinstance(get_redactor(MagicMock()), SecretRedactor)


def test_results_api_copies_are_redacted_and_live_response_is_not():
    results = Results()
    results.redactor = SecretRedactor()
    results.redactor.add_keys({"bgpPassword"})
    response = {"RETURN_CODE": 200, "DATA": {"fabricData": {"bgpPassword": ND_SECRET}}}
    results.response_current = response
    results.result_current = {"success": True, "changed": False}
    results.action = "query"
    results.operation_type = OperationType.QUERY
    results.path_current = "/vrfs"
    results.verb_current = HttpVerbEnum.GET
    results.payload_current = {"fabricData": {"bgpPassword": USER_SECRET}}

    results.register_api_call()
    results.build_final_result()

    assert results.final_result["response"][0]["DATA"]["fabricData"]["bgpPassword"] == NO_LOG_PLACEHOLDER
    assert results.final_result["payload"][0]["fabricData"]["bgpPassword"] == NO_LOG_PLACEHOLDER
    assert response["DATA"]["fabricData"]["bgpPassword"] == ND_SECRET


def test_rest_send_logs_parameter_names_only(caplog):
    caplog.set_level(logging.DEBUG)
    RestSend({"state": "merged", "config": [{"bgp_password": USER_SECRET}]})
    assert "config" in caplog.text
    _assert_clean(caplog.text)


def test_sender_logs_redacted_payload_and_sends_the_real_one(caplog):
    caplog.set_level(logging.DEBUG)
    module = SimpleNamespace(_socket_path="/tmp/nd-test-socket", params={}, no_log_values=set())
    get_redactor(module).add_keys({"bgpPassword"})
    connection = MagicMock()
    connection.send_request.return_value = {"RETURN_CODE": 200, "MESSAGE": "OK", "DATA": {}}
    sender = Sender()
    sender.ansible_module = module
    sender.path = "/vrfs"
    sender.verb = HttpVerbEnum.POST
    sender.payload = {"fabricData": {"bgpPassword": USER_SECRET}}

    with patch(CONNECTION, return_value=connection):
        sender.commit()

    connection.send_request.assert_called_once_with("POST", "/vrfs", json.dumps({"fabricData": {"bgpPassword": USER_SECRET}}))
    _assert_clean(caplog.text)


def test_opaque_container_values_scrub_diagnostics_without_registering_global_values():
    module = SimpleNamespace(no_log_values=set())
    redactor = get_redactor(module)
    redactor.add_sensitive_containers({"vrfTemplateConfig": frozenset({"nveId"})})
    observed = {"vrfTemplateConfig": {"customKnob": "1", "customMaterial": "TEST-OPAQUE-CANARY", "nveId": "456"}}

    redactor.register_secret_values(observed)
    diagnostic = {**observed, "vrfId": "50001", "MESSAGE": "Invalid template value TEST-OPAQUE-CANARY"}
    result = redactor.redact_diagnostics(diagnostic)
    assert result["vrfTemplateConfig"] == NO_LOG_PLACEHOLDER
    assert result["vrfId"] == "50001"
    assert "TEST-OPAQUE-CANARY" not in result["MESSAGE"]
    assert redactor.redact_text("Invalid template value TEST-OPAQUE-CANARY") == f"Invalid template value {NO_LOG_PLACEHOLDER}"
    assert redactor.redact_text("Public template nveId 456") == "Public template nveId 456"
    assert module.no_log_values == set()
    assert observed["vrfTemplateConfig"]["customKnob"] == "1"
