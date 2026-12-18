# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Test publication of post-write controller observations."""

from __future__ import annotations

from logging import getLogger
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ansible_collections.cisco.nd.plugins.module_utils import module_failure
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError, NDVerificationError
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vpc_pair.vpc_pair_model import VpcPairModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


def _machine(*, state="merged", check_mode=False, verify=None, changed=True):
    machine = object.__new__(NDStateMachine)
    machine.check_mode = check_mode
    machine.state = state
    machine.model_class = VpcPairModel
    machine._verification = machine._verification_settings(verify)
    machine._verification_started = False
    machine._verification_attempt_baseline = 0
    machine._verification_response_baseline = 0
    machine.module = SimpleNamespace(params={"state": state, "verify": verify})
    machine.before = NDConfigCollection(model_class=VpcPairModel)
    machine.existing = machine.before.copy()
    machine.output = NDOutput("normal", state)
    machine.output.assign(before=machine.before, after=machine.existing)
    machine.output.set_changed(changed)
    rest_send = RestSend({})
    machine.model_orchestrator = SimpleNamespace(
        rest_send=rest_send,
        query_final_state=Mock(return_value=[{"switchId": "SER-A", "peerSwitchId": "SER-B", "useVirtualPeerLink": True}]),
        supports_mutation_outcomes=False,
    )
    return machine


def test_verification_publishes_complete_snapshot_and_keeps_operation_state():
    machine = _machine(verify={"enabled": True})

    machine.finalize_result()
    machine.finalize_result()

    machine.model_orchestrator.query_final_state.assert_called_once()
    output = machine.output.format()
    assert output["after"][0]["use_virtual_peer_link"] is True
    assert output["after_status"] == "observed"
    assert output["changed"] is True
    assert output["diff"]["after"] == output["after"]
    assert len(machine.existing) == 0


@pytest.mark.parametrize(
    ("verify", "state", "check_mode", "changed"),
    [
        (None, "merged", False, True),
        ({}, "merged", False, True),
        ({"enabled": True}, "gathered", False, True),
        ({"enabled": True}, "merged", True, True),
        ({"enabled": True}, "merged", False, False),
    ],
)
def test_verification_skip_paths_do_not_read(verify, state, check_mode, changed):
    machine = _machine(state=state, check_mode=check_mode, verify=verify, changed=changed)

    machine.finalize_result()

    machine.model_orchestrator.query_final_state.assert_not_called()


def test_verification_read_of_stale_baseline_keeps_changed():
    machine = _machine(verify={"enabled": True})
    machine.model_orchestrator.query_final_state.return_value = []

    machine.finalize_result()

    assert machine.output.format()["after"] == []
    assert machine.output.format()["changed"] is True


class _FailureResult(Exception):
    def __init__(self, result):
        super().__init__(result)
        self.result = result


@pytest.mark.parametrize("read_failed", [False, True])
def test_mutation_failure_keeps_primary_error_and_reads_after_cleanup(monkeypatch, read_failed):
    machine = _machine(verify={"enabled": True}, changed=False)
    transport = machine.model_orchestrator.rest_send
    transport.mutation_attempt_count = 1
    transport.add_response({"METHOD": "POST", "REQUEST_PATH": "/example"})
    transport.add_result({"changed": True})
    order = []

    def fail_json(**result):
        raise _FailureResult(result)

    def cleanup(*_):
        order.append("deploy")
        return " Accepted intent was deployed."

    def read():
        order.append("read")
        if read_failed:
            raise RuntimeError("read unavailable")
        return [
            {"switchId": "SER-A1", "peerSwitchId": "SER-A2"},
            {"switchId": "SER-C1", "peerSwitchId": "SER-C2"},
        ]

    machine.module.check_mode = False
    machine.module.fail_json = fail_json
    machine.reconcile_after_failure = lambda: order.append("reconcile")
    machine.model_orchestrator.query_final_state.side_effect = read
    monkeypatch.setattr(module_failure, "finalize_accepted_intent", cleanup)

    with pytest.raises(_FailureResult) as exc:
        try:
            raise NDStateMachineError("B was rejected")
        except NDStateMachineError as error:
            module_failure.fail_from_exception(machine.module, getLogger(__name__), machine, error)

    assert order == ["reconcile", "deploy", "read"]
    result = exc.value.result
    assert "B was rejected" in result["msg"]
    assert result["changed"] is True
    if read_failed:
        assert result["verification_failed"] is True
        assert result["after_status"] == "projected"
        assert result["after"] == []
    else:
        assert result["after_status"] == "observed"
        assert [row["switch_id"] for row in result["after"]] == ["SER-A1", "SER-C1"]


def test_failure_before_dispatch_does_not_read():
    machine = _machine(verify={"enabled": True}, changed=False)

    machine.finalize_result(after_failure=True)

    machine.model_orchestrator.query_final_state.assert_not_called()


def test_verification_only_error_does_not_repeat_cleanup(monkeypatch):
    machine = _machine(verify={"enabled": True})
    cleanup = Mock()
    monkeypatch.setattr(module_failure, "finalize_accepted_intent", cleanup)
    machine.module.check_mode = False
    machine.module.fail_json = Mock(side_effect=RuntimeError("fail_json"))
    machine.model_orchestrator.query_final_state.return_value = {"unexpected": []}
    machine.reconcile_after_failure = Mock()

    with pytest.raises(RuntimeError, match="fail_json"):
        try:
            machine.finalize_result()
        except NDVerificationError as error:
            module_failure.fail_from_exception(machine.module, getLogger(__name__), machine, error)

    machine.model_orchestrator.query_final_state.assert_called_once()
    machine.reconcile_after_failure.assert_not_called()
    cleanup.assert_not_called()
    assert machine.module.fail_json.call_args.kwargs["changed"] is True
    assert machine.module.fail_json.call_args.kwargs["verification_failed"] is True


@pytest.mark.parametrize("field, value", [("attempts", 0), ("interval", -1)])
def test_invalid_verification_settings(field, value):
    with pytest.raises(NDStateMachineError, match=f"verify.{field}"):
        NDStateMachine._verification_settings({"enabled": True, field: value})
