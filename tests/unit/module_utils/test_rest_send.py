# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@arobel) <arobel@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for rest_send.py

Tests the RestSend class for sending REST requests with retries
"""

# pylint: disable=disallowed-name,protected-access,too-many-lines

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import inspect
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.interface_performance_profile import InterfacePerformanceProfile
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest import rest_send as rest_send_module
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.legacy_response_strategy import LegacyStrategy
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


@pytest.mark.parametrize("verb", [HttpVerbEnum.POST, HttpVerbEnum.DELETE])
def test_max_attempts_preserves_first_failed_response_without_replay(verb, monkeypatch):
    responses = iter(
        [
            {"RETURN_CODE": 500, "MESSAGE": "Internal Server Error", "DATA": {"message": "uncertain"}},
            {"RETURN_CODE": 200, "MESSAGE": "OK", "DATA": {}},
        ]
    )
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(responses)
    instance = RestSend({"check_mode": False})
    instance.sender = sender
    instance.response_handler = ResponseHandler()
    instance.path = "/api/v1/test"
    instance.verb = verb
    instance.max_attempts = 1
    instance.performance_profile = InterfacePerformanceProfile()
    sleeps = []
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send.sleep", sleeps.append)
    instance.commit()
    assert instance.return_code == 500
    assert not instance.success
    assert len(instance.responses) == 1
    assert instance.mutation_attempt_count == 1
    assert instance.result_count == 1
    assert instance.performance_profile.to_dict()["requests"][f"unscoped:write:{verb.value}"]["count"] == 1
    assert sleeps == []
    # Only the first response was consumed; no retry was performed.
    assert next(responses)["RETURN_CODE"] == 200


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "1"])
def test_max_attempts_rejects_invalid_limits(value):
    with pytest.raises(ValueError, match="positive integer"):
        RestSend({}).max_attempts = value


def responses_rest_send(key: str):
    """
    Load fixture data for rest_send tests
    """
    return load_fixture("test_rest_send")[key]


@pytest.mark.parametrize("version", [None, "unknown", "4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("fails", [False, True])
def test_controller_version_caches_lookup_results_and_none_override(version, fails):
    """Connection failures and missing releases must not cause per-resource retries."""
    calls = []

    def get_version():
        calls.append(True)
        if fails:
            raise ValueError("unavailable")
        return version

    rest = RestSend({})
    rest._sender = SimpleNamespace(get_version=get_version)
    for _index in range(3):
        assert rest.controller_version == (None if fails else version)
    assert len(calls) == 1
    rest.controller_version = None
    assert rest.controller_version is None
    assert len(calls) == 1


# =============================================================================
# Test: RestSend initialization
# =============================================================================


def test_rest_send_00010():
    """
    # Summary

    Verify RestSend initialization with default values

    ## Test

    - Instance can be created with params dict
    - check_mode defaults to False
    - timeout defaults to 300
    - send_interval defaults to 5
    - unit_test defaults to False

    ## Classes and Methods

    - RestSend.__init__()
    """
    params = {"check_mode": False, "state": "merged"}
    with does_not_raise():
        instance = RestSend(params)
    assert instance.check_mode is False
    assert instance.timeout == 300
    assert instance.send_interval == 5
    assert instance.unit_test is False


def test_rest_send_00020():
    """
    # Summary

    Verify RestSend initialization with check_mode True

    ## Test

    - check_mode can be set via params

    ## Classes and Methods

    - RestSend.__init__()
    """
    params = {"check_mode": True, "state": "merged"}
    with does_not_raise():
        instance = RestSend(params)
    assert instance.check_mode is True


def test_rest_send_00030():
    """
    # Summary

    Verify RestSend raises TypeError for invalid check_mode

    ## Test

    - check_mode setter raises TypeError if not bool

    ## Classes and Methods

    - RestSend.check_mode
    """
    params = {"check_mode": False}
    instance = RestSend(params)
    match = r"RestSend\.check_mode:.*must be a boolean"
    with pytest.raises(TypeError, match=match):
        instance.check_mode = "invalid"  # type: ignore[assignment]


@pytest.mark.parametrize("result", ("4.3.1.175", None))
def test_controller_build_version_caches_success_and_unknown(result: str | None) -> None:
    """A sender version lookup, including a None result, is performed only once."""

    class VersionSender:
        def __init__(self):
            self.calls = 0

        def get_build_version(self):
            self.calls += 1
            return result

    instance = RestSend({"check_mode": False})
    sender = VersionSender()
    instance._sender = sender

    assert instance.controller_build_version == result
    assert instance.controller_build_version == result
    assert sender.calls == 1


def test_controller_build_version_caches_lookup_failure() -> None:
    """A failed connection version lookup is negatively cached for the session."""

    class VersionSender:
        def __init__(self):
            self.calls = 0

        def get_build_version(self):
            self.calls += 1
            raise RuntimeError("about endpoint unavailable")

    instance = RestSend({"check_mode": False})
    sender = VersionSender()
    instance._sender = sender

    assert instance.controller_build_version is None
    assert instance.controller_build_version is None
    assert sender.calls == 1


def test_controller_build_version_setter_bypasses_sender_lookup() -> None:
    """An explicitly injected version remains the unit-test and caller override."""

    class VersionSender:
        def get_build_version(self):
            raise AssertionError("sender lookup must not run")

    instance = RestSend({"check_mode": False})
    instance._sender = VersionSender()
    instance.controller_build_version = "4.2.1.10"

    assert instance.controller_build_version == "4.2.1.10"


def test_controller_product_version_is_cached_separately_from_build_version() -> None:
    class VersionSender:
        def __init__(self):
            self.build_calls = 0
            self.product_calls = 0

        def get_build_version(self):
            self.build_calls += 1
            return "4.3.1.235"

        def get_product_version(self):
            self.product_calls += 1
            return "4.3.1a"

    instance = RestSend({"check_mode": False})
    sender = VersionSender()
    instance._sender = sender

    assert instance.controller_build_version == "4.3.1.235"
    assert instance.controller_product_version == "4.3.1a"
    assert instance.controller_build_version == "4.3.1.235"
    assert instance.controller_product_version == "4.3.1a"
    assert sender.build_calls == 1
    assert sender.product_calls == 1


def test_controller_product_version_setter_bypasses_sender_lookup() -> None:
    class VersionSender:
        def get_product_version(self):
            raise AssertionError("sender lookup must not run")

    instance = RestSend({"check_mode": False})
    instance._sender = VersionSender()
    instance.controller_product_version = "4.3.1b"

    assert instance.controller_product_version == "4.3.1b"


# =============================================================================
# Test: RestSend property setters/getters
# =============================================================================


def test_rest_send_00100():
    """
    # Summary

    Verify path property getter/setter

    ## Test

    - path can be set and retrieved
    - ValueError raised if accessed before being set

    ## Classes and Methods

    - RestSend.path
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test ValueError when accessing before setting
    match = r"RestSend\.path:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        result = instance.path  # pylint: disable=pointless-statement

    # Test setter/getter
    with does_not_raise():
        instance.path = "/api/v1/test/endpoint"
        result = instance.path
    assert result == "/api/v1/test/endpoint"


def test_rest_send_00110():
    """
    # Summary

    Verify verb property getter/setter

    ## Test

    - verb can be set and retrieved with HttpVerbEnum
    - verb has default value of HttpVerbEnum.GET
    - TypeError raised if not HttpVerbEnum

    ## Classes and Methods

    - RestSend.verb
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test default value
    with does_not_raise():
        result = instance.verb
    assert result == HttpVerbEnum.GET

    # Test TypeError for invalid type
    match = r"RestSend\.verb:.*must be an instance of HttpVerbEnum"
    with pytest.raises(TypeError, match=match):
        instance.verb = "GET"  # type: ignore[assignment]

    # Test setter/getter with valid HttpVerbEnum
    with does_not_raise():
        instance.verb = HttpVerbEnum.POST
        result = instance.verb
    assert result == HttpVerbEnum.POST


def test_rest_send_00120():
    """
    # Summary

    Verify payload property getter/setter

    ## Test

    - payload can be set and retrieved
    - payload defaults to None
    - TypeError raised if not dict or list
    - a top-level JSON array (list) is accepted

    ## Classes and Methods

    - RestSend.payload
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test default value
    with does_not_raise():
        result = instance.payload
    assert result is None

    # Test TypeError for invalid type
    match = r"RestSend\.payload:.*must be a dict"
    with pytest.raises(TypeError, match=match):
        instance.payload = "invalid"  # type: ignore[assignment]

    # Test setter/getter with dict
    with does_not_raise():
        instance.payload = {"key": "value"}
        result = instance.payload
    assert result == {"key": "value"}

    # Test setter/getter with a top-level JSON array (list)
    with does_not_raise():
        instance.payload = [{"key": "value"}]
        result = instance.payload
    assert result == [{"key": "value"}]


def test_rest_send_00130():
    """
    # Summary

    Verify timeout property getter/setter

    ## Test

    - timeout can be set and retrieved
    - timeout defaults to 300
    - TypeError raised if not int

    ## Classes and Methods

    - RestSend.timeout
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test default value
    assert instance.timeout == 300

    # Test TypeError for boolean (bool is subclass of int)
    match = r"RestSend\.timeout:.*must be an integer"
    with pytest.raises(TypeError, match=match):
        instance.timeout = True  # type: ignore[assignment]

    # Test TypeError for string
    with pytest.raises(TypeError, match=match):
        instance.timeout = "300"  # type: ignore[assignment]

    # Test setter/getter with int
    with does_not_raise():
        instance.timeout = 600
    assert instance.timeout == 600


def test_rest_send_00140():
    """
    # Summary

    Verify send_interval property getter/setter

    ## Test

    - send_interval can be set and retrieved
    - send_interval defaults to 5
    - TypeError raised if not int

    ## Classes and Methods

    - RestSend.send_interval
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test default value
    assert instance.send_interval == 5

    # Test TypeError for boolean
    match = r"RestSend\.send_interval:.*must be an integer"
    with pytest.raises(TypeError, match=match):
        instance.send_interval = False  # type: ignore[assignment]

    # Test setter/getter with int
    with does_not_raise():
        instance.send_interval = 10
    assert instance.send_interval == 10


def test_rest_send_00150():
    """
    # Summary

    Verify unit_test property getter/setter

    ## Test

    - unit_test can be set and retrieved
    - unit_test defaults to False
    - TypeError raised if not bool

    ## Classes and Methods

    - RestSend.unit_test
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test default value
    assert instance.unit_test is False

    # Test TypeError for non-bool
    match = r"RestSend\.unit_test:.*must be a boolean"
    with pytest.raises(TypeError, match=match):
        instance.unit_test = "true"  # type: ignore[assignment]

    # Test setter/getter with bool
    with does_not_raise():
        instance.unit_test = True
    assert instance.unit_test is True


def test_rest_send_00160():
    """
    # Summary

    Verify sender property getter/setter

    ## Test

    - sender must be set before accessing
    - sender must implement SenderProtocol
    - ValueError raised if accessed before being set
    - TypeError raised if not SenderProtocol

    ## Classes and Methods

    - RestSend.sender
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test ValueError when accessing before setting
    match = r"RestSend\.sender:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        result = instance.sender  # pylint: disable=pointless-statement

    # Test TypeError for invalid type
    match = r"RestSend\.sender:.*must implement SenderProtocol"
    with pytest.raises(TypeError, match=match):
        instance.sender = "invalid"  # type: ignore[assignment]

    # Test setter/getter with valid Sender
    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET
    with does_not_raise():
        instance.sender = sender
        result = instance.sender
    assert result is sender


def test_rest_send_00170():
    """
    # Summary

    Verify response_handler property getter/setter

    ## Test

    - response_handler must be set before accessing
    - response_handler must implement ResponseHandlerProtocol
    - ValueError raised if accessed before being set
    - TypeError raised if not ResponseHandlerProtocol

    ## Classes and Methods

    - RestSend.response_handler
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Test ValueError when accessing before setting
    match = r"RestSend\.response_handler:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        result = instance.response_handler  # pylint: disable=pointless-statement

    # Test TypeError for invalid type
    match = r"RestSend\.response_handler:.*must implement ResponseHandlerProtocol"
    with pytest.raises(TypeError, match=match):
        instance.response_handler = "invalid"  # type: ignore[assignment]

    # Test setter/getter with valid ResponseHandler
    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET
    instance.sender = sender

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    with does_not_raise():
        instance.response_handler = response_handler
        result = instance.response_handler
    assert result is response_handler


# =============================================================================
# Test: RestSend save_settings() and restore_settings()
# =============================================================================


def test_rest_send_00200():
    """
    # Summary

    Verify save_settings() and restore_settings()

    ## Test

    - save_settings() saves current check_mode and timeout
    - restore_settings() restores saved values

    ## Classes and Methods

    - RestSend.save_settings()
    - RestSend.restore_settings()
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Set initial values
    instance.check_mode = False
    instance.timeout = 300

    # Save settings
    with does_not_raise():
        instance.save_settings()

    # Modify values
    instance.check_mode = True
    instance.timeout = 600

    # Verify modified values
    assert instance.check_mode is True
    assert instance.timeout == 600

    # Restore settings
    with does_not_raise():
        instance.restore_settings()

    # Verify restored values
    assert instance.check_mode is False
    assert instance.timeout == 300


def test_rest_send_00210():
    """
    # Summary

    Verify restore_settings() when save_settings() not called

    ## Test

    - restore_settings() does nothing if save_settings() not called

    ## Classes and Methods

    - RestSend.restore_settings()
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    # Set values without saving
    instance.check_mode = True
    instance.timeout = 600

    # Call restore_settings without prior save
    with does_not_raise():
        instance.restore_settings()

    # Values should remain unchanged
    assert instance.check_mode is True
    assert instance.timeout == 600


# =============================================================================
# Test: RestSend commit() in check mode
# =============================================================================


def test_rest_send_00300():
    """
    # Summary

    Verify commit() in check_mode for GET request bypasses simulation.

    ## Test

    - GET requests in check_mode go through normal mode (real controller call)
    - response_current contains actual controller data, not simulated data
    - result_current shows success

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    params = {"check_mode": True}

    def responses():
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/checkmode"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    # Verify real response (not simulated check_mode response)
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["METHOD"] == "GET"
    assert instance.response_current["DATA"]["status"] == "success"
    assert instance.response_current.get("CHECK_MODE") is None
    assert instance.result_current["success"] is True
    assert instance.result_current["found"] is True


def test_disabled_debug_does_not_serialize_full_response(monkeypatch):
    """Normal requests must not JSON-format a response when debug logging is off."""
    response = {"RETURN_CODE": 200, "METHOD": "GET", "MESSAGE": "OK", "DATA": {"interfaces": [{"interfaceName": "Ethernet1/1"}]}}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(iter((response,)))
    instance = RestSend({"check_mode": False})
    instance.sender = sender
    instance.response_handler = ResponseHandler()
    instance.path = "/api/v1/test/interfaces"
    instance.verb = HttpVerbEnum.GET
    monkeypatch.setattr(instance.log, "isEnabledFor", lambda _level: False)
    monkeypatch.setattr(
        rest_send_module, "json", SimpleNamespace(dumps=lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unexpected JSON formatting")))
    )

    instance.commit()

    assert instance.result_current["success"] is True


def test_profile_counts_actual_sender_attempt():
    """A successful GET contributes one categorized request, not just one logical commit."""
    response = {"RETURN_CODE": 200, "METHOD": "GET", "MESSAGE": "OK", "DATA": {"interfaces": []}}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(iter((response,)))
    instance = RestSend({"check_mode": False})
    instance.sender = sender
    instance.response_handler = ResponseHandler()
    instance.path = "/api/v1/manage/fabrics/F/switches/S/interfaces?max=500"
    instance.verb = HttpVerbEnum.GET
    instance.performance_profile = InterfacePerformanceProfile()

    with instance.performance_profile.phase("inventory"):
        instance.commit()

    result = instance.performance_profile.to_dict()
    assert result["requests"]["inventory:interface_inventory:GET"]["count"] == 1
    assert result["requests"]["inventory:interface_inventory:GET"]["response_json_bytes"] > 0


def test_profile_counts_sender_exception_attempt(monkeypatch):
    """A transport exception still counts as one attempted request."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    monkeypatch.setattr(sender, "commit", lambda: (_ for _ in ()).throw(RuntimeError("transport disconnected")))
    instance = RestSend({"check_mode": False})
    instance.sender = sender
    instance.response_handler = ResponseHandler()
    instance.path = "/api/v1/manage/fabrics/F/switches/S/interfaces?max=500"
    instance.verb = HttpVerbEnum.GET
    instance.performance_profile = InterfacePerformanceProfile()

    with pytest.raises(RuntimeError, match="transport disconnected"):
        with instance.performance_profile.phase("inventory"):
            instance.commit()

    result = instance.performance_profile.to_dict()
    assert result["requests"]["inventory:interface_inventory:GET"]["count"] == 1
    assert result["requests"]["inventory:interface_inventory:GET"]["response_json_bytes"] == 0


def test_rest_send_00310():
    """
    # Summary

    Verify commit() in check_mode for POST request

    ## Test

    - POST requests in check_mode return simulated success response
    - changed flag is True for write operations

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_check_mode()
    """
    params = {"check_mode": True}

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK", "DATA": {}}
        response_handler.verb = HttpVerbEnum.POST
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/create"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"name": "test"}
        instance.commit()

    # Verify check mode response for write operation
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["METHOD"] == HttpVerbEnum.POST
    assert instance.response_current["CHECK_MODE"] is True
    assert instance.result_current["success"] is True
    assert instance.result_current["changed"] is True


# =============================================================================
# Test: RestSend commit() in normal mode with successful responses
# =============================================================================


def test_rest_send_00400():
    """
    # Summary

    Verify commit() with successful GET request

    ## Test

    - GET request returns successful response
    - response_current and result_current are populated
    - response and result lists contain the responses

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/endpoint"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    # Verify response
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["METHOD"] == "GET"
    assert instance.response_current["DATA"]["status"] == "success"

    # Verify result (GET requests return "found", not "changed")
    assert instance.result_current["success"] is True
    assert instance.result_current["found"] is True

    # Verify response and result lists
    assert len(instance.responses) == 1
    assert len(instance.results) == 1


def test_rest_send_00410():
    """
    # Summary

    Verify commit() with successful POST request

    ## Test

    - POST request with payload returns successful response
    - changed flag is True for write operations

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/create"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"name": "test"}
        instance.commit()

    # Verify response
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["DATA"]["status"] == "created"

    # Verify result
    assert instance.result_current["success"] is True
    assert instance.result_current["changed"] is True


def test_rest_send_00420():
    """
    # Summary

    Verify commit() with successful PUT request

    ## Test

    - PUT request returns successful response

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/update/12345"
        instance.verb = HttpVerbEnum.PUT
        instance.payload = {"status": "updated"}
        instance.commit()

    # Verify response
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["DATA"]["status"] == "updated"

    # Verify result
    assert instance.result_current["success"] is True
    assert instance.result_current["changed"] is True


def test_rest_send_00430():
    """
    # Summary

    Verify commit() with successful DELETE request

    ## Test

    - DELETE request returns successful response

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.path = "/api/v1/test/delete/12345"
        instance.verb = HttpVerbEnum.DELETE
        instance.commit()

    # Verify response
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["DATA"]["status"] == "deleted"

    # Verify result
    assert instance.result_current["success"] is True
    assert instance.result_current["changed"] is True


# =============================================================================
# Test: RestSend commit() with failed responses
# =============================================================================


def test_rest_send_00500():
    """
    # Summary

    Verify commit() with 404 Not Found response

    ## Test

    - Failed GET request returns 404 response
    - result shows success=False

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 1
        instance.path = "/api/v1/test/notfound"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    # Verify error response (GET with 404 returns "found": False)
    assert instance.response_current["RETURN_CODE"] == 404
    assert instance.result_current["success"] is True
    assert instance.result_current["found"] is False


def test_rest_send_00510():
    """
    # Summary

    Verify commit() with 400 Bad Request response

    ## Test

    - Failed POST request returns 400 response
    - The deterministic 400 is terminal and is submitted exactly once
    - A following sentinel 200 response is not consumed

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    - ResponseHandler._is_terminal_client_error()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 5
        instance.path = "/api/v1/test/badrequest"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"invalid": "data"}
        instance.commit()

    # One submission: the terminal 400 is final; the sentinel 200 was never consumed.
    assert instance.response_current["RETURN_CODE"] == 400
    assert instance.result_current["success"] is False
    assert instance.result_current["retryable"] is False


def test_rest_send_00520():
    """
    # Summary

    Verify commit() with 500 Internal Server Error response

    ## Test

    - Failed GET request returns 500 response
    - Loop retries until timeout is exhausted

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide responses for multiple retry attempts (60 retries * 5 second interval = 300 seconds)
        for _ in range(60):
            yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 5
        instance.path = "/api/v1/test/servererror"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    # Verify error response
    assert instance.response_current["RETURN_CODE"] == 500
    assert instance.result_current["success"] is False


# =============================================================================
# Test: RestSend commit() with retry logic
# =============================================================================


def test_rest_send_00600():
    """
    # Summary

    Verify commit() retries on failure then succeeds

    ## Test

    - First response is 500 error
    - Second response is 200 success
    - Final result is success

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        # Retry test sequence: error then success
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 1
        instance.path = "/api/v1/test/retry"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    # Verify final successful response
    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.response_current["DATA"]["status"] == "success"
    assert instance.result_current["success"] is True


# =============================================================================
# Test: RestSend multiple sequential commits
# =============================================================================


def test_rest_send_00700():
    """
    # Summary

    Verify multiple sequential commit() calls

    ## Test

    - Multiple commits append to response and result lists
    - Each commit populates response_current and result_current

    ## Classes and Methods

    - RestSend.commit()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        # 3 sequential commits
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")
        yield responses_rest_send(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    instance = RestSend(params)
    instance.sender = sender
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.unit_test = True

    # First commit - GET
    with does_not_raise():
        instance.path = "/api/v1/test/multi/1"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    assert instance.response_current["DATA"]["id"] == 1
    assert len(instance.responses) == 1
    assert len(instance.results) == 1

    # Second commit - GET
    with does_not_raise():
        instance.path = "/api/v1/test/multi/2"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    assert instance.response_current["DATA"]["id"] == 2
    assert len(instance.responses) == 2
    assert len(instance.results) == 2

    # Third commit - POST
    with does_not_raise():
        instance.path = "/api/v1/test/multi/create"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"name": "third"}
        instance.commit()

    assert instance.response_current["DATA"]["id"] == 3
    assert instance.response_current["DATA"]["status"] == "created"
    assert len(instance.responses) == 3
    assert len(instance.results) == 3


# =============================================================================
# Test: RestSend error conditions
# =============================================================================


def test_rest_send_00800():
    """
    # Summary

    Verify commit() raises ValueError when path not set

    ## Test

    - commit() raises ValueError if path not set

    ## Classes and Methods

    - RestSend.commit()
    """
    params = {"check_mode": False}

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    instance = RestSend(params)
    instance.sender = sender
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.verb = HttpVerbEnum.GET

    # Don't set path - should raise ValueError
    match = r"RestSend\.path:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        instance.commit()


def test_rest_send_00810():
    """
    # Summary

    Verify commit() raises ValueError when verb not set

    ## Test

    - commit() raises ValueError if verb not set

    ## Classes and Methods

    - RestSend.commit()
    """
    params = {"check_mode": False}

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    instance = RestSend(params)
    instance.sender = sender
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.path = "/api/v1/test"

    # Reset verb to None to test ValueError
    instance._verb = None  # type: ignore[assignment]

    match = r"RestSend\.verb:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        instance.commit()


def test_rest_send_00820():
    """
    # Summary

    Verify commit() raises ValueError when sender not set

    ## Test

    - commit() raises ValueError if sender not set

    ## Classes and Methods

    - RestSend.commit()
    """
    params = {"check_mode": False}

    instance = RestSend(params)
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.path = "/api/v1/test"
    instance.verb = HttpVerbEnum.GET

    # Don't set sender - should raise ValueError
    match = r"RestSend\.sender:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        instance.commit()


def test_rest_send_00830():
    """
    # Summary

    Verify commit() raises ValueError when response_handler not set

    ## Test

    - commit() raises ValueError if response_handler not set

    ## Classes and Methods

    - RestSend.commit()
    """
    params = {"check_mode": False}

    def responses():
        # Stub responses (not consumed in this test)
        yield {}
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    instance = RestSend(params)
    instance.sender = sender
    instance.path = "/api/v1/test"
    instance.verb = HttpVerbEnum.GET

    # Don't set response_handler - should raise ValueError
    match = r"RestSend\.response_handler:.*must be set before accessing"
    with pytest.raises(ValueError, match=match):
        instance.commit()


# =============================================================================
# Test: RestSend response and result properties
# =============================================================================


def test_rest_send_00900():
    """
    # Summary

    Verify response and result properties return copies

    ## Test

    - response returns deepcopy of response list
    - result returns deepcopy of result list
    - Modifying returned values doesn't affect internal state

    ## Classes and Methods

    - RestSend.response
    - RestSend.result
    - RestSend.response_current
    - RestSend.result_current
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        # Provide an extra response entry for potential retry scenarios
        yield responses_rest_send(key)
        yield responses_rest_send(key)

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    instance = RestSend(params)
    instance.sender = sender
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.unit_test = True
    instance.path = "/api/v1/test/endpoint"
    instance.verb = HttpVerbEnum.GET
    instance.commit()

    # Get response and result
    response_copy = instance.responses
    result_copy = instance.results
    response_current_copy = instance.response_current
    result_current_copy = instance.result_current

    # Modify copies
    response_copy[0]["MODIFIED"] = True
    result_copy[0]["MODIFIED"] = True
    response_current_copy["MODIFIED"] = True
    result_current_copy["MODIFIED"] = True

    # Verify original values unchanged
    assert "MODIFIED" not in instance._response[0]
    assert "MODIFIED" not in instance._result[0]
    assert "MODIFIED" not in instance._response_current
    assert "MODIFIED" not in instance._result_current


def test_rest_send_00910():
    """
    # Summary

    Verify failed_result property

    ## Test

    - failed_result returns a failure dict with changed=False

    ## Classes and Methods

    - RestSend.failed_result
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    with does_not_raise():
        result = instance.failed_result

    assert result["failed"] is True
    assert result["changed"] is False


# =============================================================================
# Test: RestSend with sender exception simulation
# =============================================================================


def test_rest_send_01000():
    """
    # Summary

    Verify commit() handles sender exceptions

    ## Test

    - Sender.commit() can raise exceptions
    - RestSend.commit() propagates the exception

    ## Classes and Methods

    - RestSend.commit()
    - Sender.commit()
    - Sender.raise_exception
    - Sender.raise_method
    """
    params = {"check_mode": False}

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses
    sender.path = "/api/v1/test"
    sender.verb = HttpVerbEnum.GET

    # Configure sender to raise exception
    sender.raise_method = "commit"
    sender.raise_exception = ValueError("Simulated sender error")

    instance = RestSend(params)
    instance.sender = sender
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    instance.response_handler = response_handler
    instance.path = "/api/v1/test"
    instance.verb = HttpVerbEnum.GET

    # commit() should raise ValueError
    match = r"Simulated sender error"
    with pytest.raises(ValueError, match=match):
        instance.commit()


def test_rest_send_01100():
    """
    # Summary

    Verify a terminal per-item failure on a success code is submitted exactly once.

    ## Test

    - POST returns 207 with a mixed success/failed results[] body (retryable=False from ResponseHandler)
    - timeout (10) exceeds send_interval (1), so the loop COULD retry ~10 times
    - The loop breaks after one submission: the sentinel success response in fixture 01100b is never consumed
    - Final result is the 207 terminal failure, not the sentinel 200

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 1
        instance.path = "/api/v1/test/multistatus"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"acls": ["acl_new", "acl_seed"]}
        instance.commit()

    # One submission: the terminal 207 is the final response; the sentinel 200 was never consumed.
    assert instance.response_current["RETURN_CODE"] == 207
    assert instance.result_current["success"] is False
    assert instance.result_current["retryable"] is False


def test_rest_send_01110():
    """
    # Summary

    Verify a transient non-success failure still retries (guards against over-suppressing retries).

    ## Test

    - POST returns 500 (retryable=True), then 200 on the retry
    - timeout (10) and send_interval (5) allow exactly two submissions
    - The loop consumes both responses and the final result is the successful 200

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 5
        instance.path = "/api/v1/test/transient"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"acls": ["acl_new"]}
        instance.commit()

    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.result_current["success"] is True


def test_rest_send_01120():
    """
    # Summary

    Verify a GET failing with 409 (Conflict) retries and consumes the recovery response: the ND OpenAPI documents
    409 on safe GETs (e.g. /links) where the conflict is with the resource's current state (e.g. topology
    reconciliation) and can clear on its own.

    ## Test

    - GET returns 409 (retryable=True), then 200 on the retry
    - timeout (10) and send_interval (5) allow exactly two submissions
    - The loop consumes both responses and the final result is the successful 200

    ## Classes and Methods

    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 5
        instance.path = "/api/v1/manage/links"
        instance.verb = HttpVerbEnum.GET
        instance.commit()

    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.result_current["success"] is True
    assert instance.result_current["found"] is True


def test_rest_send_01130():
    """
    # Summary

    Verify the end-to-end compatibility path for a legacy injected strategy (pre-#502 protocol, no
    is_terminal_client_error()): RestSend accepts the handler carrying it, and a POST failing with 400 keeps the
    historical retry behavior — the loop retries and consumes the recovery response instead of terminalizing.

    ## Test

    - A legacy structural strategy is injected into the ResponseHandler without TypeError
    - POST returns 400 (retryable=True under the legacy strategy), then 200 on the retry
    - timeout (10) and send_interval (5) allow exactly two submissions
    - The loop consumes both responses and the final result is the successful 200

    ## Classes and Methods

    - ResponseHandler.validation_strategy (setter)
    - ResponseHandler._is_terminal_client_error()
    - RestSend.commit()
    - RestSend._commit_normal_mode()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_rest_send(f"{method_name}a")
        yield responses_rest_send(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())

    params = {"check_mode": False}
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    with does_not_raise():
        instance = RestSend(params)
        instance.sender = sender
        response_handler = ResponseHandler()
        response_handler.validation_strategy = LegacyStrategy()
        response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
        response_handler.verb = HttpVerbEnum.GET
        response_handler.commit()
        instance.response_handler = response_handler
        instance.unit_test = True
        instance.timeout = 10
        instance.send_interval = 5
        instance.path = "/api/v1/test/legacy"
        instance.verb = HttpVerbEnum.POST
        instance.payload = {"name": "item"}
        instance.commit()

    assert instance.response_current["RETURN_CODE"] == 200
    assert instance.result_current["success"] is True
    assert instance.result_current["retryable"] is False


# =============================================================================
# Test: RestSend.add_response()
# =============================================================================


def test_rest_send_add_response_success():
    """
    # Summary

    Verify add_response() appends a valid dict to the response list.

    ## Test

    - add_response() with a valid dict appends to the response list

    ## Classes and Methods

    - RestSend.add_response
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    with does_not_raise():
        instance.add_response({"RETURN_CODE": 200})
        instance.add_response({"RETURN_CODE": 404})

    assert len(instance.responses) == 2
    assert instance.responses[0] == {"RETURN_CODE": 200}
    assert instance.responses[1] == {"RETURN_CODE": 404}


def test_rest_send_add_response_type_error():
    """
    # Summary

    Verify add_response() raises TypeError for non-dict value.

    ## Test

    - add_response() raises TypeError if value is not a dict

    ## Classes and Methods

    - RestSend.add_response
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    match = r"RestSend\.add_response:.*value must be a dict"
    with pytest.raises(TypeError, match=match):
        instance.add_response("invalid")  # type: ignore[arg-type]


# =============================================================================
# Test: RestSend.response_count
# =============================================================================


def test_rest_send_response_count():
    """
    # Summary

    Verify `response_count` reports the number of accumulated responses without copying them: it is the cheap freshness token the
    orchestrators snapshot before a request and compare after (issue #554, PR #563 review), so it must track `add_response` exactly.

    ## Test

    - A fresh instance reports 0
    - Each `add_response()` increments it by one and it matches `len(responses)`
    - Reading it does not go through the deep-copying `responses` property

    ## Classes and Methods

    - RestSend.response_count
    - RestSend.add_response
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    assert instance.response_count == 0

    instance.add_response({"RETURN_CODE": 200})
    assert instance.response_count == 1
    instance.add_response({"RETURN_CODE": 404})
    assert instance.response_count == 2
    assert instance.response_count == len(instance.responses)

    def _no_copy(self):  # pylint: disable=unused-argument
        raise AssertionError("response_count must not read the deep-copying responses property")

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(RestSend, "responses", property(_no_copy))
        assert instance.response_count == 2


def test_rest_send_result_count():
    """`result_count` tracks results without reading the deep-copying public history."""
    instance = RestSend({"check_mode": False})

    assert instance.result_count == 0
    instance.add_result({"success": True})
    instance.add_result({"success": False})
    assert instance.result_count == 2

    def _no_copy(self):  # pylint: disable=unused-argument
        raise AssertionError("result_count must not read the deep-copying results property")

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(RestSend, "results", property(_no_copy))
        assert instance.result_count == 2


def test_history_since_copies_only_new_records(monkeypatch) -> None:
    """The workflow can inspect a fresh write without cloning old inventory pages."""
    instance = RestSend({"check_mode": False})
    instance.add_response({"DATA": {"old": [1]}})
    instance.add_result({"success": True, "old": [1]})
    response_start, result_start = instance.response_count, instance.result_count
    instance.add_response({"DATA": {"new": [2]}})
    instance.add_result({"success": True, "new": [2]})

    def no_full_history(_self):
        raise AssertionError("full history getter must not be used")

    monkeypatch.setattr(RestSend, "responses", property(no_full_history))
    monkeypatch.setattr(RestSend, "results", property(no_full_history))
    responses, results = instance.history_since(response_start, result_start)
    assert responses == [{"DATA": {"new": [2]}}]
    assert results == [{"success": True, "new": [2]}]
    responses[0]["DATA"]["new"].append(3)
    assert instance._response[-1]["DATA"]["new"] == [2]


# =============================================================================
# Test: RestSend.add_result()
# =============================================================================


def test_rest_send_add_result_success():
    """
    # Summary

    Verify add_result() appends a valid dict to the result list.

    ## Test

    - add_result() with a valid dict appends to the result list

    ## Classes and Methods

    - RestSend.add_result
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    with does_not_raise():
        instance.add_result({"changed": True})
        instance.add_result({"changed": False})

    assert len(instance.results) == 2
    assert instance.results[0] == {"changed": True}
    assert instance.results[1] == {"changed": False}


def test_rest_send_add_result_type_error():
    """
    # Summary

    Verify add_result() raises TypeError for non-dict value.

    ## Test

    - add_result() raises TypeError if value is not a dict

    ## Classes and Methods

    - RestSend.add_result
    """
    params = {"check_mode": False}
    instance = RestSend(params)

    match = r"RestSend\.add_result:.*value must be a dict"
    with pytest.raises(TypeError, match=match):
        instance.add_result("invalid")  # type: ignore[arg-type]


def test_verification_get_uses_empty_payload_after_lost_mutation_response(monkeypatch):
    from ansible_collections.cisco.nd.plugins.module_utils.rest.exceptions import RestTransportError

    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(iter([{"RETURN_CODE": 200, "MESSAGE": "OK", "DATA": {}}]))
    transport = RestSend({})
    transport.sender = sender
    transport.response_handler = ResponseHandler()
    transport.path = "/api/v1/test"
    wire_requests = []
    sleeps = []

    def dispatch():
        wire_requests.append((sender.verb, sender.payload))
        if len(wire_requests) < 3:
            raise RestTransportError("Lost response")

    monkeypatch.setattr(sender, "commit", dispatch)
    monkeypatch.setattr(rest_send_module, "sleep", sleeps.append)
    transport.verb = HttpVerbEnum.POST
    transport.payload = {"body": "mutation"}
    with pytest.raises(ValueError, match="Lost response"):
        transport.commit()

    with transport.verification_gets(2, 1):
        transport.verb = HttpVerbEnum.GET
        transport.commit()

    assert wire_requests == [(HttpVerbEnum.POST, {"body": "mutation"}), (HttpVerbEnum.GET, None), (HttpVerbEnum.GET, None)]
    assert sleeps == [1]
    assert transport.mutation_attempt_count == 1
    assert transport.success
