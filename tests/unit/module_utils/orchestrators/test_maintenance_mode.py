# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `MaintenanceModeOrchestrator`.

Verifies that the orchestrator drives `RestSend` correctly for the changeSystemMode switch action:
per-switch GET fan-out and snapshot construction in `query_all`, migration hard-fail, idempotency
filtering in `update`, and per-switch 207-failure parsing.

Scope: methods defined in `maintenance_mode.py`, plus the merged path through `NDStateMachine` (tests 00500+,
issue #653) because that is where the shared interface preflight runs. Inherited `FabricContext` plumbing is
exercised through `query_all` but tested in detail by `test_fabric_context.py`.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines
# pylint: disable=use-implicit-booleaness-not-comparison

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import inspect
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.maintenance_mode.maintenance_mode import MaintenanceModeModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.maintenance_mode import MaintenanceModeOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_maintenance_mode(key: str):
    """Load fixture data for test_maintenance_mode tests."""
    return load_fixture("test_maintenance_mode")[key]


def _build_rest_send(gen_responses: ResponseGenerator, config: list | None = None) -> RestSend:
    """Build a `RestSend` wired to a file-based `Sender` and `ResponseHandler`."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    params = {"check_mode": False, "fabric_name": "SITE1", "config": config or []}
    rest_send = RestSend(params)
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


# =============================================================================
# Test: initialization
# =============================================================================


def test_maintenance_mode_00010() -> None:
    """
    # Summary

    Verify `MaintenanceModeOrchestrator` instantiates and exposes expected ClassVars.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.__init__
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    assert instance.model_class is MaintenanceModeModel
    assert instance.supports_bulk_create is False
    assert instance.supports_bulk_delete is False
    assert instance.fabric_name == "SITE1"


# =============================================================================
# Test: _user_switches helper
# =============================================================================


def test_maintenance_mode_00020() -> None:
    """
    # Summary

    `_user_switches` returns the switches list from the wrapped config dict.

    ## Classes and Methods

    - MaintenanceModeOrchestrator._user_switches
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    assert instance._user_switches() == [{"switch_ip": "192.168.12.131"}]


def test_maintenance_mode_00030() -> None:
    """
    # Summary

    `_user_switches` returns [] when config is empty or malformed.

    ## Classes and Methods

    - MaintenanceModeOrchestrator._user_switches
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, config=[])
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    assert instance._user_switches() == []


# =============================================================================
# Test: query_all
# =============================================================================


def test_maintenance_mode_00100() -> None:
    """
    # Summary

    Verify `query_all` returns a singleton snapshot with per-switch `intendedSystemMode`.

    ## Test

    - 2 switches in config
    - Fabric summary and one bulk /switches GET are consumed in order
    - Snapshot contains both IPs with their current `intendedSystemMode`

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # fabric summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET

    gen_responses = ResponseGenerator(responses())
    config = [
        {
            "mode": "maintenance",
            "switches": [
                {"switch_ip": "192.168.12.131"},
                {"switch_ip": "192.168.12.151"},
            ],
        }
    ]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    snapshot = result[0]
    assert snapshot["switch_modes"] == {
        "192.168.12.131": "normal",
        "192.168.12.151": "maintenance",
    }
    assert {s["switch_ip"] for s in snapshot["switches"]} == {"192.168.12.131", "192.168.12.151"}


def test_maintenance_mode_00110() -> None:
    """
    # Summary

    Verify `query_all` hard-fails with the remediation message when any switch is in migration mode.

    ## Test

    - 1 switch in config
    - Switch's discoveredSystemMode is `migration`
    - `RuntimeError` raised; message contains exact remediation text and the switch IP

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch in migration)

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    match = r"Switch\(es\) are in 'migration' mode:.*192\.168\.12\.131.*Recalculate and Deploy"
    with pytest.raises(RuntimeError, match=match):
        instance.query_all()


def test_maintenance_mode_00120() -> None:
    """
    # Summary

    Verify `query_all` raises when a user-supplied switch_ip is not found in the fabric.

    ## Test

    - 1 switch in config with IP not in the switches list
    - `RuntimeError` raised with FabricContext-style message

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET with different IP

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    match = r"No switch found with fabricManagementIp '192\.168\.12\.131'"
    with pytest.raises(RuntimeError, match=match):
        instance.query_all()


def test_maintenance_mode_00130() -> None:
    """
    # Summary

    Verify `query_all` returns an empty snapshot when config has no switches (defensive path; argspec
    normally prevents this).

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    """

    def responses():
        yield responses_maintenance_mode("summary_ok")  # only summary is consumed

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, config=[])
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == [{"switches": [], "switch_modes": {}}]


def test_maintenance_mode_00140() -> None:
    """
    # Summary

    Verify the orchestrator's list-type guard on the bulk `/switches` response. If ND returns
    `switches` as a non-list (here: an int), `_parse_switch_rows` must not be invoked over a
    non-iterable. The guard collapses the bad value to `[]`, so the user gets the standard
    "No switch found" error rather than a `TypeError` blowing up the module.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # fabric summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk /switches with malformed shape

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    match = r"No switch found with fabricManagementIp '192\.168\.12\.131'"
    with pytest.raises(RuntimeError, match=match):
        instance.query_all()


# =============================================================================
# Test: update
# =============================================================================


def test_maintenance_mode_00200() -> None:
    """
    # Summary

    Verify `update` resolves IPs, filters to switches needing change, sets query params, and POSTs.

    ## Test

    - 1 switch in config with desired mode=maintenance, currently normal
    - POST issued to /switchActions/changeSystemMode with switchIds=[serial]
    - Query params deploy/blocking/ticketId appended

    ## Classes and Methods

    - MaintenanceModeOrchestrator.update
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 success

    gen_responses = ResponseGenerator(responses())
    config = [
        {
            "mode": "maintenance",
            "deploy": True,
            "blocking": True,
            "ticket_id": "CHG-1",
            "switches": [{"switch_ip": "192.168.12.131"}],
        }
    ]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        instance.update(model)

    assert rest_send.verb == HttpVerbEnum.POST.value
    assert "switchActions/changeSystemMode" in rest_send.path
    assert "deploy=true" in rest_send.path
    assert "blocking=true" in rest_send.path
    assert "ticketId=CHG-1" in rest_send.path

    body = rest_send.committed_payload
    assert body == {"mode": "maintenance", "switchIds": ["9UOJ3E8A6O9"]}


def test_maintenance_mode_00210() -> None:
    """
    # Summary

    Verify `update` short-circuits (no POST) when every switch already has the desired intent.

    ## Test

    - Snapshot says switch is already in maintenance, model requests maintenance
    - No POST is issued; only the snapshot GETs are consumed

    ## Classes and Methods

    - MaintenanceModeOrchestrator.update
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A already maintenance)

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        result = instance.update(model)

    assert result == {}
    # If a POST had been issued we'd see verb=POST; instead the last call was the bulk switches GET.
    assert rest_send.verb == HttpVerbEnum.GET.value


def test_maintenance_mode_00220() -> None:
    """
    # Summary

    Verify `update` raises with switch IPs when the 207 body contains per-switch failures.

    ## Test

    - POST returns 207 with one item status=failed
    - `RuntimeError` raised; message names the offending switch IP (resolved from switchId)

    ## Classes and Methods

    - MaintenanceModeOrchestrator.update
    - MaintenanceModeOrchestrator._raise_on_207_failures
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 with failure

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    model = MaintenanceModeModel.from_config(config[0])

    match = r"changeSystemMode reported per-switch failures:.*192\.168\.12\.131.*deploy aborted"
    with pytest.raises(RuntimeError, match=match):
        instance.update(model)


def test_maintenance_mode_00230() -> None:
    """
    # Summary

    `update` returns early when the model has no mode or no switches (defensive — argspec normally
    rejects both).

    ## Classes and Methods

    - MaintenanceModeOrchestrator.update
    """

    def responses():
        # Only the fabric-summary call from validate_prerequisites is consumed before the early-return.
        yield responses_maintenance_mode("summary_ok")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, config=[{"mode": None, "switches": []}])
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    model = MaintenanceModeModel()  # mode=None, switches=[]

    with does_not_raise():
        result = instance.update(model)

    assert result == {}


def test_maintenance_mode_00240() -> None:
    """
    # Summary

    Verify that `update` reuses the snapshot cached by `query_all` and does NOT re-issue per-switch
    GETs when called after `query_all`. Together they should consume exactly one snapshot pass
    (summary + switches list + per-switch GET) and one POST.

    ## Test

    - Call `query_all` first (consumes summary and the bulk /switches GET).
    - Call `update`. Fixture generator yields only the POST next; if `update` re-queried, the
      generator would underflow and raise.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_all
    - MaintenanceModeOrchestrator.update
    """
    # Reuse 00200's response sequence: summary, bulk /switches GET, POST.
    method_name = "test_maintenance_mode_00200"

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 success

    gen_responses = ResponseGenerator(responses())
    config = [
        {
            "mode": "maintenance",
            "deploy": True,
            "blocking": True,
            "ticket_id": "CHG-1",
            "switches": [{"switch_ip": "192.168.12.131"}],
        }
    ]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        instance.query_all()
        instance.update(model)

    assert rest_send.verb == HttpVerbEnum.POST.value
    assert "switchActions/changeSystemMode" in rest_send.path
    assert rest_send.committed_payload == {"mode": "maintenance", "switchIds": ["9UOJ3E8A6O9"]}


def test_maintenance_mode_00250() -> None:
    """
    # Summary

    Verify `update` does NOT emit `deploy=false` / `blocking=false` on the URL when the user did
    not opt into them. The model defaults both fields to `False`; the endpoint's `to_query_string`
    excludes None but not False, so an unconditional push would put `?deploy=false&blocking=false`
    on every request.

    ## Test

    - Config with mode only (no deploy, no blocking, no ticket_id)
    - POST URL must not contain any query string at all

    ## Classes and Methods

    - MaintenanceModeOrchestrator.update
    """
    # Reuse 00200's response sequence: summary, bulk switches GET, POST.
    method_name = "test_maintenance_mode_00200"

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 success

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        instance.update(model)

    assert rest_send.verb == HttpVerbEnum.POST.value
    assert "deploy" not in rest_send.path
    assert "blocking" not in rest_send.path
    assert "?" not in rest_send.path


# =============================================================================
# Test: create / delete / query_one delegation
# =============================================================================


def test_maintenance_mode_00300() -> None:
    """
    # Summary

    `create` delegates to `update`.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.create
    """
    method_name = "test_maintenance_mode_00200"  # reuse 00200's response sequence (create == update)

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")
        yield responses_maintenance_mode(f"{method_name}b")
        yield responses_maintenance_mode(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    config = [
        {
            "mode": "maintenance",
            "deploy": True,
            "blocking": True,
            "ticket_id": "CHG-1",
            "switches": [{"switch_ip": "192.168.12.131"}],
        }
    ]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        instance.create(model)

    assert rest_send.verb == HttpVerbEnum.POST.value


def test_maintenance_mode_00310() -> None:
    """
    # Summary

    `delete` always raises `NotImplementedError`.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.delete
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    # switches is required when mode is set (see MaintenanceModeModel validator); the value here is
    # arbitrary — this test only exercises the unconditional NotImplementedError from delete().
    model = MaintenanceModeModel(mode="normal", switches=[{"switch_ip": "192.168.12.131"}])

    match = r"state 'deleted' is not supported"
    with pytest.raises(NotImplementedError, match=match):
        instance.delete(model)


def test_maintenance_mode_00320() -> None:
    """
    # Summary

    `query_one` delegates to `query_all`.

    ## Classes and Methods

    - MaintenanceModeOrchestrator.query_one
    """
    method_name = "test_maintenance_mode_00100"  # reuse the query_all happy-path fixtures

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")
        yield responses_maintenance_mode(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    config = [
        {
            "mode": "maintenance",
            "switches": [{"switch_ip": "192.168.12.131"}, {"switch_ip": "192.168.12.151"}],
        }
    ]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    model = MaintenanceModeModel.from_config(config[0])

    with does_not_raise():
        result = instance.query_one(model)

    assert isinstance(result, list)
    assert len(result) == 1


# =============================================================================
# Test: 207 parser helper (direct)
# =============================================================================


@pytest.mark.parametrize(
    "body,should_raise",
    [
        ({"items": [{"status": "success", "switchId": "X"}]}, False),
        ({"items": []}, False),
        ({"items": [{"status": "SUCCESS", "switchId": "X"}]}, False),  # case-insensitive success
        ({"unrelated": "no items key"}, False),
        ("not a dict", False),
        (None, False),
        # Denylist semantics: only explicit failure tokens raise; everything else is tolerated.
        ({"items": [{"switchId": "X"}]}, False),  # missing status
        ({"items": [{"status": "", "switchId": "X"}]}, False),  # empty status
        ({"items": [{"status": "pending", "switchId": "X"}]}, False),  # progress
        ({"items": [{"status": "warning", "switchId": "X", "message": "noop"}]}, False),  # informational
        ({"items": [{"status": "failed", "switchId": "X", "message": "boom"}]}, True),
        ({"items": [{"status": "FAILURE", "switchId": "X", "message": "boom"}]}, True),  # case-insensitive
        ({"items": [{"status": "error", "switchId": "X", "message": "boom"}]}, True),
    ],
    ids=[
        "all-success",
        "empty-items",
        "case-insensitive",
        "missing-items-key",
        "non-dict",
        "none",
        "missing-status",
        "empty-status",
        "pending-progress",
        "warning-info",
        "failed-raises",
        "failure-case-insensitive",
        "error-raises",
    ],
)
def test_maintenance_mode_00400(body, should_raise: bool) -> None:
    """
    # Summary

    Verify `_raise_on_207_failures` raises ONLY on explicit failure tokens
    (`failed` / `failure` / `error`, case-insensitive) and tolerates anything else --
    success, missing/empty status, progress/info tokens like `pending` / `warning`.

    ## Classes and Methods

    - MaintenanceModeOrchestrator._raise_on_207_failures
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)

    if should_raise:
        with pytest.raises(RuntimeError):
            instance._raise_on_207_failures(body, ["1.1.1.1"], ["X"])
    else:
        with does_not_raise():
            instance._raise_on_207_failures(body, ["1.1.1.1"], ["X"])


# =============================================================================
# Tests: NDStateMachine end to end (issue #653)
# =============================================================================
#
# The orchestrator-only tests above never reach `NDStateMachine.manage_state`, which runs the
# shared interface preflight before every merged mutation. That preflight is where issue #653
# surfaced (`'MaintenanceModeModel' object has no attribute 'switch_ip'`), so these tests drive the
# whole merged path exactly as `nd_maintenance_mode` does.


def _state_machine(config: list, gen_responses: ResponseGenerator, check_mode: bool = False, controller_version: str | None = None) -> NDStateMachine:
    """Build an `NDStateMachine` over a `MaintenanceModeOrchestrator` wired to the file-based `Sender`."""
    rest_send = _build_rest_send(gen_responses, config=config)
    rest_send.params["state"] = "merged"
    rest_send.params["check_mode"] = check_mode
    rest_send.check_mode = check_mode
    if controller_version is not None:
        rest_send.controller_version = controller_version
    orchestrator = MaintenanceModeOrchestrator(rest_send=rest_send)
    params = {"state": "merged", "fabric_name": "SITE1", "config": config, "output_level": "normal"}
    return NDStateMachine(module=SimpleNamespace(params=params, check_mode=check_mode), model_orchestrator=orchestrator)


def test_maintenance_mode_00500() -> None:
    """
    # Summary

    Verify a merged run through `NDStateMachine` with two switches already in the requested mode completes as a no-op.

    ## Test

    - Both switches report intendedSystemMode normal; config requests normal for both
    - `manage_state` does not raise (issue #653 regression: the shared preflight must not read `switch_ip`)
    - No POST is issued and the run reports `changed: false`

    ## Classes and Methods

    - NDStateMachine.manage_state
    - MaintenanceModeOrchestrator.preflight
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (both normal)

    config = [{"mode": "normal", "switches": [{"switch_ip": "192.168.12.131"}, {"switch_ip": "192.168.12.151"}]}]
    state_machine = _state_machine(config, ResponseGenerator(responses()))

    with does_not_raise():
        state_machine.manage_state()

    assert state_machine.output.format()["changed"] is False
    assert state_machine.model_orchestrator.rest_send.verb == HttpVerbEnum.GET.value


def test_maintenance_mode_00510() -> None:
    """
    # Summary

    Verify a merged run through `NDStateMachine` with one switch that needs a mode change POSTs for that switch.

    ## Test

    - Switch A reports normal; config requests maintenance
    - `manage_state` does not raise (issue #653 regression)
    - POST changeSystemMode carries only switch A's switchId and the run reports `changed: true`

    ## Classes and Methods

    - NDStateMachine.manage_state
    - MaintenanceModeOrchestrator.preflight
    - MaintenanceModeOrchestrator.update
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 success

    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    state_machine = _state_machine(config, ResponseGenerator(responses()))

    with does_not_raise():
        state_machine.manage_state()

    rest_send = state_machine.model_orchestrator.rest_send
    assert rest_send.verb == HttpVerbEnum.POST.value
    assert "switchActions/changeSystemMode" in rest_send.path
    assert rest_send.committed_payload == {"mode": "maintenance", "switchIds": ["9UOJ3E8A6O9"]}
    assert state_machine.output.format()["changed"] is True


def test_maintenance_mode_00520() -> None:
    """
    # Summary

    Verify a merged check-mode run through `NDStateMachine` passes preflight and issues no POST.

    ## Test

    - Switch A normal, switch B maintenance; config requests normal for both
    - `manage_state` in check mode does not raise (issue #653: preflight also runs in check mode)
    - Only the two snapshot GETs are consumed; no POST is issued

    ## Classes and Methods

    - NDStateMachine.manage_state
    - MaintenanceModeOrchestrator.preflight
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (A normal, B maintenance)

    config = [{"mode": "normal", "switches": [{"switch_ip": "192.168.12.131"}, {"switch_ip": "192.168.12.151"}]}]
    state_machine = _state_machine(config, ResponseGenerator(responses()), check_mode=True)

    with does_not_raise():
        state_machine.manage_state()

    assert state_machine.model_orchestrator.rest_send.verb == HttpVerbEnum.GET.value


def test_maintenance_mode_00530() -> None:
    """
    # Summary

    Verify `preflight` rejects a switch that is absent from the snapshot `query_all` built, naming the IP.

    ## Test

    - `query_all` snapshots a fabric that contains only switch A
    - `preflight` is handed a model naming switch A and an unknown IP
    - `RuntimeError` names the unknown IP and the fabric; no additional request is issued

    ## Classes and Methods

    - MaintenanceModeOrchestrator.preflight
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A only)

    gen_responses = ResponseGenerator(responses())
    config = [{"mode": "normal", "switches": [{"switch_ip": "192.168.12.131"}]}]
    rest_send = _build_rest_send(gen_responses, config=config)
    instance = MaintenanceModeOrchestrator(rest_send=rest_send)
    instance.query_all()

    model = MaintenanceModeModel.from_config({"mode": "normal", "switches": [{"switch_ip": "192.168.12.131"}, {"switch_ip": "10.99.99.99"}]})

    with pytest.raises(RuntimeError, match=r"Cannot resolve switch_ip to switchId in fabric 'SITE1' for: 10\.99\.99\.99\."):
        instance.preflight([model])


def test_maintenance_mode_00540() -> None:
    """
    # Summary

    Verify a merged run through `NDStateMachine` against an ND 4.3.1 controller still POSTs changeSystemMode for a switch that
    needs a mode change.

    ## Test

    - `controller_version` is 4.3.1, which enables the shared interface bulk-modify update path in `NDStateMachine`
    - Switch A reports normal; config requests maintenance
    - `manage_state` does not raise (issue #653: the bulk-modify prepare hook must not read interface fields on this model)
    - POST changeSystemMode carries switch A's switchId and the run reports `changed: true`

    ## Classes and Methods

    - NDStateMachine.manage_state
    - MaintenanceModeOrchestrator.prepare_bulk_description_update
    - MaintenanceModeOrchestrator.update
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_maintenance_mode(f"{method_name}a")  # summary
        yield responses_maintenance_mode(f"{method_name}b")  # bulk switches GET (switch A normal)
        yield responses_maintenance_mode(f"{method_name}c")  # POST 207 success

    config = [{"mode": "maintenance", "switches": [{"switch_ip": "192.168.12.131"}]}]
    state_machine = _state_machine(config, ResponseGenerator(responses()), controller_version="4.3.1.175")

    with does_not_raise():
        state_machine.manage_state()

    rest_send = state_machine.model_orchestrator.rest_send
    assert rest_send.verb == HttpVerbEnum.POST.value
    assert "switchActions/changeSystemMode" in rest_send.path
    assert rest_send.committed_payload == {"mode": "maintenance", "switchIds": ["9UOJ3E8A6O9"]}
    assert state_machine.output.format()["changed"] is True


# =============================================================================
# Tests: Gathered
# =============================================================================


@pytest.mark.parametrize("pagination", ["counts", "links", "no-metadata"])
def test_maintenance_mode_00600(pagination: str) -> None:
    """Gather intended switch modes across both pages using only GET requests."""

    def responses():
        yield responses_maintenance_mode("summary_ok")
        inventory = responses_maintenance_mode("test_maintenance_mode_00520b")
        switches = inventory["DATA"]["switches"]
        total = len(switches)
        for index, switch in enumerate(switches):
            remaining = total - index - 1
            data = {"switches": [switch]}
            if pagination == "counts":
                data["meta"] = {"counts": {"total": total, "remaining": remaining}}
            elif pagination == "links" and remaining:
                data["meta"] = {"links": {"next": f"https://nd.example/api/v1/manage/fabrics/SITE1/switches?offset={index + 1}"}}
            yield {**inventory, "DATA": data}
        if pagination != "counts":
            yield {**inventory, "DATA": {"switches": []}}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.params["state"] = "gathered"
    state_machine = NDStateMachine(
        module=SimpleNamespace(params=rest_send.params, check_mode=False),
        model_orchestrator=MaintenanceModeOrchestrator(rest_send=rest_send),
    )

    state_machine.manage_state()

    assert state_machine.output.format()["changed"] is False
    snapshot = next(iter(state_machine.existing))
    assert snapshot.switch_modes == {
        "192.168.12.131": "normal",
        "192.168.12.151": "maintenance",
    }
    offsets = ["0", "1"] if pagination == "counts" else ["0", "1", "2"]
    assert state_machine.results.verb == [HttpVerbEnum.GET.value] * len(offsets)
    urls = [urlsplit(path) for path in state_machine.results.path]
    assert all(url.path == "/api/v1/manage/fabrics/SITE1/switches" and not url.netloc for url in urls)
    assert [parse_qs(url.query)["offset"] for url in urls] == [[offset] for offset in offsets]


def test_maintenance_mode_00610() -> None:
    """Reject a switch ID repeated on a later gathered inventory page."""

    def responses():
        yield responses_maintenance_mode("summary_ok")
        switch = {
            "switchId": "SW1",
            "fabricManagementIp": "192.0.2.10",
            "additionalData": {"intendedSystemMode": "normal"},
        }
        for remaining in (1, 0):
            yield {
                "RETURN_CODE": 200,
                "METHOD": "GET",
                "MESSAGE": "OK",
                "DATA": {
                    "switches": [switch],
                    "meta": {"counts": {"total": 2, "remaining": remaining}},
                },
            }

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.params["state"] = "gathered"
    orchestrator = MaintenanceModeOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match="repeated switch ID"):
        orchestrator.query_all()


def test_maintenance_mode_00620() -> None:
    """Reject an empty page after the controller advertises more inventory."""

    def responses():
        yield responses_maintenance_mode("summary_ok")
        yield {
            "RETURN_CODE": 200,
            "METHOD": "GET",
            "MESSAGE": "OK",
            "DATA": {
                "switches": [
                    {
                        "switchId": "SW1",
                        "fabricManagementIp": "192.0.2.10",
                        "additionalData": {"intendedSystemMode": "normal"},
                    },
                ],
                "meta": {"links": {"next": "/api/v1/manage/fabrics/SITE1/switches?offset=1"}},
            },
        }
        yield {
            "RETURN_CODE": 200,
            "METHOD": "GET",
            "MESSAGE": "OK",
            "DATA": {"switches": []},
        }

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.params["state"] = "gathered"
    orchestrator = MaintenanceModeOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match="empty page after advertising a next page"):
        orchestrator.query_all()


@pytest.mark.parametrize("next_query", ["offset=0", "offset=2", "max=500", "offset=1&offset=1"])
def test_maintenance_mode_00630(next_query: str) -> None:
    """Reject a contradictory next link before requesting another page."""

    def responses():
        yield responses_maintenance_mode("summary_ok")
        inventory = responses_maintenance_mode("test_maintenance_mode_00520b")
        first, second = inventory["DATA"]["switches"]
        yield {
            **inventory,
            "DATA": {
                "switches": [first],
                "meta": {"links": {"next": f"/api/v1/manage/fabrics/SITE1/switches?{next_query}"}},
            },
        }
        yield {
            **inventory,
            "DATA": {
                "switches": [second],
                "meta": {"counts": {"total": 2, "remaining": 0}},
            },
        }

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.params["state"] = "gathered"
    orchestrator = MaintenanceModeOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match="next-page link must specify offset 1 exactly once"):
        orchestrator.query_all()

    assert parse_qs(urlsplit(rest_send.path).query)["offset"] == ["0"]
