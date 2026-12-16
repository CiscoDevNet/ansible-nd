from copy import deepcopy
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import Mock

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.models.l3out.l3out import L3OutModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_l3out import L3OutOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.modules.nd_manage_l3out import _handle_attachments


@pytest.mark.parametrize(
    "before, desired, expected",
    [
        (True, True, False),
        (False, False, False),
        (False, True, True),
        (True, False, True),
        (None, True, True),
        (True, None, False),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
def test_attachment_comparison(before, desired, expected, check_mode):
    orchestrator = SimpleNamespace(attach_l3outs=Mock(return_value={}))
    machine = SimpleNamespace(
        before=NDConfigCollection(L3OutModel, [L3OutModel(name="l3out", attach=before)]),
        proposed=NDConfigCollection(L3OutModel, [L3OutModel(name="l3out", attach=desired)]),
        sent=NDConfigCollection(L3OutModel),
        model_orchestrator=orchestrator,
    )

    result = _handle_attachments(machine, check_mode)

    assert result == {"attachment_changed": expected, "attachment_failures": []}
    if expected and not check_mode:
        orchestrator.attach_l3outs.assert_called_once_with([{"name": "l3out", "attach": desired}])
    else:
        orchestrator.attach_l3outs.assert_not_called()


def test_attachment_is_requested_for_new_l3out():
    orchestrator = SimpleNamespace(attach_l3outs=Mock(return_value={}))
    machine = SimpleNamespace(
        before=NDConfigCollection(L3OutModel),
        proposed=NDConfigCollection(L3OutModel, [L3OutModel(name="new", attach=True)]),
        sent=NDConfigCollection(L3OutModel),
        model_orchestrator=orchestrator,
    )

    assert _handle_attachments(machine, False)["attachment_changed"] is True
    orchestrator.attach_l3outs.assert_called_once_with([{"name": "new", "attach": True}])


def test_only_updated_items_are_reattached():
    orchestrator = SimpleNamespace(attach_l3outs=Mock(return_value={}))
    items = [L3OutModel(name="updated", attach=True), L3OutModel(name="unchanged", attach=True)]
    machine = SimpleNamespace(
        before=NDConfigCollection(L3OutModel, items),
        proposed=NDConfigCollection(L3OutModel, items),
        sent=NDConfigCollection(L3OutModel, [items[0]]),
        model_orchestrator=orchestrator,
    )

    assert _handle_attachments(machine, False)["attachment_changed"] is True
    orchestrator.attach_l3outs.assert_called_once_with([{"name": "updated", "attach": True}])


class UpdatingL3OutOrchestrator(L3OutOrchestrator):
    model_class: ClassVar[type] = L3OutModel
    _controller: dict = {}
    _calls: list = []

    def query_all(self, **kwargs):
        return [deepcopy(self._controller)]

    def update(self, model_instance, **kwargs):
        self._calls.append("update")
        self._controller.clear()
        self._controller.update(model_instance.to_payload(), attach=False)

    def attach_l3outs(self, attachments, **kwargs):
        self._calls.append("attach")
        self._controller["attach"] = attachments[0]["attach"]
        return {}


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_update_reattaches_and_next_run_is_idempotent(state):
    original = {
        "name": "l3out",
        "attach": True,
        "routing_details": {"routing_protocol": "bgp", "bgp": {"hold_interval": 180}},
    }
    desired = deepcopy(original)
    desired["routing_details"]["bgp"]["hold_interval"] = 240
    controller = L3OutModel.from_config(original).to_payload()
    controller["attach"] = True
    orchestrator = UpdatingL3OutOrchestrator(rest_send=RestSend({}))
    orchestrator._controller = controller
    orchestrator._calls = []

    def run(check_mode):
        module = SimpleNamespace(params={"state": state, "config": [desired]}, check_mode=check_mode)
        machine = NDStateMachine(module, orchestrator)
        machine.manage_state()
        attachment = _handle_attachments(machine, check_mode)
        return machine.output.format()["changed"] or attachment["attachment_changed"]

    assert run(True)
    assert orchestrator._calls == []
    assert run(False)
    assert orchestrator._calls == ["update", "attach"]
    assert controller["attach"] is True
    assert not run(True)
    assert not run(False)
    assert orchestrator._calls == ["update", "attach"]


@pytest.mark.parametrize("omitted", ["all", "ipv4_route_map_in", "ipv4_route_map_out"])
def test_replacement_removes_omitted_bgp_options_but_merge_preserves_them(omitted):
    original = {
        "name": "l3out",
        "routing_details": {
            "routing_protocol": "bgp",
            "bgp": {
                "fabric1_details": {
                    "local_asn": "65001",
                    "advertise_default_route": True,
                    "ipv4_peering_details": {"ipv4_route_map_in": "rm-in", "ipv4_route_map_out": "rm-out"},
                }
            },
        },
    }
    desired = deepcopy(original)
    desired_fabric = desired["routing_details"]["bgp"]["fabric1_details"]
    if omitted == "all":
        del desired_fabric["advertise_default_route"]
        del desired_fabric["ipv4_peering_details"]
    else:
        del desired_fabric["ipv4_peering_details"][omitted]
    orchestrator = UpdatingL3OutOrchestrator(rest_send=RestSend({}))
    orchestrator._controller = L3OutModel.from_config(original).to_payload()
    orchestrator._calls = []
    original_fabric = deepcopy(orchestrator._controller["routingDetails"]["fabric1Details"])
    expected_fabric = deepcopy(original_fabric)
    if omitted == "all":
        del expected_fabric["advertiseDefaultRoute"]
        del expected_fabric["ipv4PeeringDetails"]
    else:
        wire_field = "ipv4RouteMapIn" if omitted == "ipv4_route_map_in" else "ipv4RouteMapOut"
        del expected_fabric["ipv4PeeringDetails"][wire_field]

    def run(state):
        module = SimpleNamespace(params={"state": state, "config": [desired]}, check_mode=False)
        machine = NDStateMachine(module, orchestrator)
        machine.manage_state()
        return machine.output.format()["changed"]

    assert not run("merged")
    assert orchestrator._controller["routingDetails"]["fabric1Details"] == original_fabric
    assert run("replaced")
    assert orchestrator._controller["routingDetails"]["fabric1Details"] == expected_fabric
    assert not run("replaced")
    assert orchestrator._calls == ["update"]
