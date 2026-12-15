# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for ethernet_access_interface orchestrator.

Verifies that `EthernetAccessInterfaceOrchestrator` correctly:
- declares the right `model_class` and `_managed_policy_types`
- inherits bulk-support flags from `EthernetBaseOrchestrator`
- filters `query_all` results down to accessHost interfaces across multiple switches
- propagates `RuntimeError` from the inherited `validate_prerequisites` path

Uses the file-based `Sender` from `tests/unit/module_utils/sender_file.py` as the
`sender` dependency injected into a real `RestSend`. Responses are read from
`tests/unit/module_utils/fixtures/fixture_data/test_ethernet_access_interface.json`.
"""

# pylint: disable=line-too-long
# pylint: disable=protected-access
# pylint: disable=redefined-outer-name
# pylint: disable=too-many-lines
# pylint: disable=use-implicit-booleaness-not-comparison

from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_access_interface import (
    EthernetAccessConfigDataModel,
    EthernetAccessInterfaceModel,
    EthernetAccessNetworkOSModel,
    EthernetAccessPolicyModel,
    XeEthernetAccessNetworkOSModel,
    XeEthernetAccessPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_access_interface import (
    EthernetAccessInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_access(key: str):
    """Load fixture data for the orchestrator's test_ethernet_access_interface.json file."""
    return load_fixture("test_ethernet_access_interface")[key]


def _build_rest_send(gen_responses: ResponseGenerator, fabric_name: str = "fabric_1", params: dict | None = None) -> RestSend:
    """Build a RestSend wired to the file-based Sender and the real ResponseHandler.

    `params` is merged into the RestSend params so tests can supply `state` and `config`,
    which `query_all` reads via `_switches_to_query` to scope the switches it queries.
    """
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    rest_send_params = {"check_mode": False, "fabric_name": fabric_name}
    if params:
        rest_send_params.update(params)
    rest_send = RestSend(rest_send_params)
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


def _build_orchestrator(gen_responses: ResponseGenerator, fabric_name: str = "fabric_1", params: dict | None = None) -> EthernetAccessInterfaceOrchestrator:
    """Construct an orchestrator with the file-based RestSend injected."""
    rest_send = _build_rest_send(gen_responses, fabric_name=fabric_name, params=params)
    return EthernetAccessInterfaceOrchestrator(rest_send=rest_send)


def _build_access_model(policy_kwargs: dict, interface_name: str = "Ethernet1/1", switch_ip: str = "192.168.1.1") -> EthernetAccessInterfaceModel:
    """Build an `EthernetAccessInterfaceModel` whose policy carries exactly `policy_kwargs`."""
    return EthernetAccessInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=EthernetAccessConfigDataModel(
            network_os=EthernetAccessNetworkOSModel(
                policy=EthernetAccessPolicyModel(**policy_kwargs),
            ),
        ),
    )


def _seed_inventory(orchestrator, switch_id: str, inventory: dict) -> None:
    """Preload the shared snapshot used by current-state safety checks."""
    # These tests bypass switch resolution, so no switch inventory is served: an identity-only context reports no switch role and every
    # reset target is the trunk default.
    if orchestrator.fabric_context._switch_map is None:
        orchestrator.fabric_context._switch_map = {}
    snapshot = orchestrator.state_snapshot
    snapshot._interfaces_by_switch[switch_id] = deepcopy(inventory)
    snapshot._original_interfaces_by_switch[switch_id] = deepcopy(inventory)
    snapshot._revisions_by_switch[switch_id] = 1


@pytest.mark.parametrize("policy_overrides", [{"description": "foreign trunk"}, {"adminState": False}, {"ptp": "true"}, {"unrecognizedField": 1}])
def test_absent_access_delete_cannot_replay_configured_foreign_trunk(monkeypatch, policy_overrides: dict) -> None:
    """The access module cannot deploy pending intent owned by a configured trunk policy."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())))
    orchestrator.deploy = True
    monkeypatch.setattr(EthernetAccessInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    orchestrator._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/13": {
            "interfaceType": "ethernet",
            "configData": {
                "mode": "trunk",
                "networkOS": {
                    "networkOSType": "nx-os",
                    "policy": {"policyType": "trunkHost", "allowedVlans": "none", **policy_overrides},
                },
            },
        }
    }
    _seed_inventory(orchestrator, "FDO12345ABC", orchestrator._switch_interfaces_cache["FDO12345ABC"])

    absent_access = SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/13")
    assert orchestrator.reconcile_absent_deletes([absent_access]) is False
    assert orchestrator._pending_deploys == []
    assert orchestrator.rest_send.response_count == 0


@pytest.mark.parametrize("outcome", ["reset", "stale_trunk", "fabric_link", "retired", "stale_membership", "different_channel"])
@pytest.mark.parametrize("fabric_type", ["aimlVxlanEbgp", "aimlVxlanIbgp"])
def test_ai_vxlan_reset_waits_for_scoped_preview_after_typed_put(monkeypatch, fabric_type, outcome) -> None:
    """An accepted typed reset cannot deploy until the preview removes stale trunk configuration."""
    interface_name, switch_id, switch_ip = "Ethernet1/40", "FDO12345ABC", "192.0.2.10"
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())))
    context = orchestrator.fabric_context
    context._switch_map = {switch_ip: switch_id}
    context._switch_map_by_id = {switch_id: switch_ip}
    context._switch_records_by_id = {
        switch_id: {
            "switchId": switch_id,
            "fabricManagementIp": switch_ip,
            "fabricName": "fabric_1",
            "fabricType": fabric_type,
            "switchRole": "leaf",
            "additionalData": {"platformType": "nx-os"},
        }
    }
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216}}
    current = {
        "interfaceName": interface_name,
        "interfaceType": "ethernet",
        "switchId": switch_id,
        "operData": {"mode": "trunk", "portChannelId": -1},
        "configData": {"mode": "trunk", "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "trunkHost", "allowedVlans": "none"}}},
    }
    expected_policy = {
        "policyType": "accessHost",
        "adminState": True,
        "bpduFilter": "default",
        "bpduGuard": "enable",
        "linkType": "auto",
        "mtu": "jumbo",
        "netflow": False,
        "portTypeEdgeTrunk": True,
        "speed": "auto",
    }
    events = []
    staged = dict(current)
    retired = outcome in {"retired", "stale_membership", "different_channel"}

    def request(*, path, verb, data):
        if verb == HttpVerbEnum.PUT:
            events.append("put")
            assert path.endswith(f"switches/{switch_id}/interfaces/Ethernet1%2F40")
            assert data == {
                "interfaceName": interface_name,
                "interfaceType": "ethernet",
                "switchId": switch_id,
                "configData": {"mode": "access", "networkOS": {"networkOSType": "nx-os", "policy": expected_policy}},
            }
            staged.update(deepcopy(data))
            return {}
        events.append("preview")
        assert verb == HttpVerbEnum.POST
        assert "switchActions/preview?forceShowRun=true&recompute=true&showBrief=false" in path
        assert data == {"switchIds": [switch_id]}
        running = [f"interface {interface_name}", "  switchport mode trunk", "  switchport trunk allowed vlan none"]
        pending = [f"interface {interface_name}", "  no switchport mode trunk", "  switchport mode access"]
        if outcome != "stale_trunk":
            pending.append("  no switchport trunk allowed vlan none")
        if retired:
            running.append(f"  channel-group {17 if outcome == 'different_channel' else 16} mode active")
        if outcome == "retired":
            pending.append("  no channel-group 16 force mode active")
        return {
            "items": [
                {
                    "switchId": switch_id,
                    "switchIp": switch_ip,
                    "fabricName": "fabric_1",
                    "status": "outOfSync",
                    "runningConfigs": running,
                    "expectedConfigs": [f"interface {interface_name}", "  switchport mode access"],
                    "pendingConfigs": pending,
                }
            ]
        }

    def refresh(switch_ids):
        events.append("refresh")
        assert switch_ids == {switch_id}
        return {switch_id: {interface_name.casefold(): staged}}

    monkeypatch.setattr(orchestrator, "_request", request)
    monkeypatch.setattr(orchestrator.state_snapshot, "refresh", refresh)
    links = {(switch_id, interface_name.casefold()): {}} if outcome == "fabric_link" else {}
    monkeypatch.setattr(orchestrator, "_fabric_link_endpoints", lambda *, include_discovered: links if include_discovered else {})
    if retired:
        staged["configData"] = {"mode": "access", "networkOS": {"networkOSType": "nx-os", "policy": expected_policy}}
        staged["operData"] = {"mode": "trunk", "portChannelId": 16}
        retired_channels = {(interface_name.casefold(), switch_id): 16}
        if outcome == "retired":
            orchestrator.verify_ai_ebgp_resets([(interface_name, switch_id)], retired_channels=retired_channels)
        else:
            with pytest.raises(RuntimeError, match="preview does not remove the old channel group"):
                orchestrator.verify_ai_ebgp_resets([(interface_name, switch_id)], retired_channels=retired_channels)
        assert events == ["refresh", "preview"]
        return
    _seed_inventory(orchestrator, switch_id, {interface_name.casefold(): current})
    orchestrator._queue_reset(interface_name, switch_id)

    if outcome == "fabric_link":
        with pytest.raises(RuntimeError, match="observed fabric link endpoint"):
            orchestrator.remove_pending()
        assert not events
        return
    if outcome == "reset":
        orchestrator.remove_pending()
        assert orchestrator.reset_auto_negotiation_deploy_blocks == ()
    else:
        with pytest.raises(RuntimeError, match="preview still carries old switchport intent"):
            orchestrator.remove_pending()
        assert orchestrator.reset_auto_negotiation_deploy_blocks == ((switch_id, interface_name.casefold()),)
    assert events == ["put", "refresh", "preview"]


def test_absent_access_delete_can_replay_exact_reset_target(monkeypatch) -> None:
    """A defaults-only trunk echo remains eligible to finish a staged access deletion."""

    def responses():
        yield {
            "RETURN_CODE": 207,
            "METHOD": "POST",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/preview",
            "MESSAGE": "Multi-Status",
            "DATA": {
                "configurationDiffs": [
                    {
                        "interfaceName": "Ethernet1/13",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                        "combinedConfigs": [{"configType": "pending", "lines": 1}],
                    }
                ]
            },
        }

    orchestrator = _build_orchestrator(ResponseGenerator(responses()))
    orchestrator.deploy = True
    monkeypatch.setattr(EthernetAccessInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    orchestrator._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/13": {
            "interfaceType": "ethernet",
            "configData": {
                "mode": "trunk",
                "networkOS": {
                    "networkOSType": "nx-os",
                    "policy": {
                        "policyType": "trunkHost",
                        "allowedVlans": "none",
                        "adminState": True,
                        "accessVlan": "1",
                        "ptp": "false",
                    },
                },
            },
        }
    }
    _seed_inventory(orchestrator, "FDO12345ABC", orchestrator._switch_interfaces_cache["FDO12345ABC"])

    absent_access = SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/13")
    assert orchestrator.reconcile_absent_deletes([absent_access]) is True
    assert orchestrator._pending_deploys == [("Ethernet1/13", "FDO12345ABC")]


_DEFAULT_ROUTED_POLICY = {
    "policyType": "routedHost",
    "adminState": True,
    "fec": "auto",
    "ipRedirects": False,
    "mtu": 9216,
    "netflow": False,
    "pfc": False,
    "pimSparse": False,
    "ptp": "false",
    "qos": False,
    "speed": "auto",
}
_DEFAULT_TRUNK_POLICY = {"policyType": "trunkHost", "allowedVlans": "none", "adminState": True, "accessVlan": "1", "ptp": "false"}


def _absent_delete_orchestrator(monkeypatch, role: str | None, mode: str, policy: dict, pending_lines: int | None):
    """Build an access orchestrator whose one cached port sits on a switch with `role`; serve one preview when `pending_lines` is set."""

    def responses():
        if pending_lines is None:
            return
        yield {
            "RETURN_CODE": 207,
            "METHOD": "POST",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/preview",
            "MESSAGE": "Multi-Status",
            "DATA": {
                "configurationDiffs": [
                    {
                        "interfaceName": "Ethernet1/13",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                        "combinedConfigs": [{"configType": "pending", "lines": pending_lines}],
                    }
                ]
            },
        }

    orchestrator = _build_orchestrator(ResponseGenerator(responses()))
    orchestrator.deploy = True
    monkeypatch.setattr(EthernetAccessInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    orchestrator.fabric_context._switch_map = {"192.0.2.10": "FDO12345ABC"}
    orchestrator.fabric_context._switch_records_by_id = {"FDO12345ABC": {"switchId": "FDO12345ABC", "switchRole": role}}
    orchestrator._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/13": {
            "interfaceName": "Ethernet1/13",
            "interfaceType": "ethernet",
            "switchId": "FDO12345ABC",
            "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": dict(policy)}},
        }
    }
    _seed_inventory(orchestrator, "FDO12345ABC", orchestrator._switch_interfaces_cache["FDO12345ABC"])
    return orchestrator


def test_absent_delete_replays_a_routed_default_on_a_border_gateway(monkeypatch) -> None:
    """On a routed-default role, a defaults-only routed port with pending lines is the staged reset to finish (issue #723)."""
    orchestrator = _absent_delete_orchestrator(monkeypatch, "borderGateway", "routed", _DEFAULT_ROUTED_POLICY, pending_lines=1)

    absent = SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/13")
    assert orchestrator.reconcile_absent_deletes([absent]) is True
    assert orchestrator._pending_deploys == [("Ethernet1/13", "FDO12345ABC")]


def test_absent_delete_leaves_a_clean_routed_default_on_a_border_gateway(monkeypatch) -> None:
    """A routed default with nothing pending is an untouched port: the preview is read and nothing is deployed."""
    orchestrator = _absent_delete_orchestrator(monkeypatch, "borderGateway", "routed", _DEFAULT_ROUTED_POLICY, pending_lines=0)

    absent = SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/13")
    assert orchestrator.reconcile_absent_deletes([absent]) is False
    assert orchestrator._pending_deploys == []


@pytest.mark.parametrize(
    ("role", "mode", "policy"),
    [
        ("borderGateway", "trunk", _DEFAULT_TRUNK_POLICY),
        ("spine", "trunk", _DEFAULT_TRUNK_POLICY),
        ("leaf", "routed", _DEFAULT_ROUTED_POLICY),
        (None, "routed", _DEFAULT_ROUTED_POLICY),
    ],
    ids=["trunk-default-on-border-gateway", "trunk-default-on-spine", "routed-default-on-leaf", "routed-default-without-role"],
)
def test_absent_delete_never_replays_the_other_modes_default(monkeypatch, role, mode, policy) -> None:
    """A defaults-only port of the wrong mode for the switch role is not a completed reset: no preview, no deploy."""
    orchestrator = _absent_delete_orchestrator(monkeypatch, role, mode, policy, pending_lines=None)

    absent = SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/13")
    assert orchestrator.reconcile_absent_deletes([absent]) is False
    assert orchestrator._pending_deploys == []
    assert orchestrator.rest_send.response_count == 0


# =============================================================================
# Test: ClassVar / model_class
# =============================================================================


def test_ethernet_access_orchestrator_00010() -> None:
    """
    # Summary

    Verify `model_class` points to `EthernetAccessInterfaceModel`.

    ## Test

    - model_class is EthernetAccessInterfaceModel

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator.model_class
    """
    assert EthernetAccessInterfaceOrchestrator.model_class is EthernetAccessInterfaceModel


def test_ethernet_access_orchestrator_00020() -> None:
    """
    # Summary

    Verify bulk-support flags inherited from `EthernetBaseOrchestrator`.

    ## Test

    - supports_bulk_create is True
    - supports_bulk_delete is True

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator
    """
    assert EthernetAccessInterfaceOrchestrator.supports_bulk_create is True
    assert EthernetAccessInterfaceOrchestrator.supports_bulk_delete is True


# =============================================================================
# Test: _managed_policy_types
# =============================================================================


def test_ethernet_access_orchestrator_00100() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns the single `"accessHost"` API value.

    ## Test

    - Returned set contains exactly "accessHost"

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    assert orchestrator._managed_policy_types() == {"accessHost", "iosXeAccess"}


def test_ethernet_access_orchestrator_00110() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns a set (supports set membership for `in` checks).

    ## Test

    - Return type is set

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    result = orchestrator._managed_policy_types()
    assert isinstance(result, set)
    assert "accessHost" in result


# =============================================================================
# Test: query_all — happy path with filtering
# =============================================================================


def test_ethernet_access_orchestrator_00400() -> None:
    """
    # Summary

    Verify `query_all` validates the fabric, iterates the switches named in the config, filters to accessHost
    interfaces only, and injects `switchIp` onto each kept interface.

    ## Test

    - state is `merged`; config references both switches in the fabric
    - Fabric summary (validate_prerequisites) returns 200
    - Switches list returns two switches
    - Switch 1 returns: accessHost + trunkHost (the trunkHost should be filtered out)
    - Switch 2 returns: one accessHost
    - Result contains exactly the two accessHost interfaces
    - Each has switchIp injected with the fabricManagementIp

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator._managed_policy_types()
    - EthernetBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_access("test_query_all_happy_path_00400a")
        yield responses_access("test_query_all_happy_path_00400b")
        yield responses_access("test_query_all_happy_path_00400c")
        yield responses_access("test_query_all_happy_path_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "merged", "config": [{"switch_ip": "192.168.1.1"}, {"switch_ip": "192.168.1.2"}]},
        )
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 2

    by_name = {iface["interfaceName"]: iface for iface in result}
    assert set(by_name) == {"Ethernet1/1", "Ethernet2/1"}

    # switchIp is injected by the base query_all
    assert by_name["Ethernet1/1"]["switchIp"] == "192.168.1.1"
    assert by_name["Ethernet2/1"]["switchIp"] == "192.168.1.2"

    # Filtered out: the trunkHost interface on switch 1
    assert "Ethernet1/2" not in by_name


def test_ethernet_access_orchestrator_00410() -> None:
    """
    # Summary

    Verify `query_all` skips fabric switches absent from the user config for non-overridden states, so the
    interface-list request count scales with config size, not fabric size.

    ## Test

    - state is `merged`; config references only switch 192.168.1.10
    - Fabric summary returns 200; switches list returns two switches (192.168.1.10 and 192.168.1.11)
    - Only switch 192.168.1.10 is queried for interfaces; 192.168.1.11 is never requested
    - Result contains only the accessHost interface on 192.168.1.10

    ## Classes and Methods

    - EthernetBaseOrchestrator._switches_to_query()
    - EthernetBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_access("test_query_all_config_scoped_00410a")
        yield responses_access("test_query_all_config_scoped_00410b")
        yield responses_access("test_query_all_config_scoped_00410c")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "merged", "config": [{"switch_ip": "192.168.1.10"}]},
        )
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["interfaceName"] == "Ethernet1/1"
    assert result[0]["switchIp"] == "192.168.1.10"


def test_ethernet_access_orchestrator_00415() -> None:
    """
    # Summary

    Verify `query_all` stays fabric-wide for `state: overridden`: every switch in the fabric is queried even
    when the user config is empty.

    ## Test

    - state is `overridden`; config is empty
    - Fabric summary returns 200; switches list returns two switches
    - Both switches are queried for interfaces despite the empty config
    - Result contains the accessHost interface from each switch

    ## Classes and Methods

    - EthernetBaseOrchestrator._switches_to_query()
    - EthernetBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_access("test_query_all_overridden_fabric_wide_00415a")
        yield responses_access("test_query_all_overridden_fabric_wide_00415b")
        yield responses_access("test_query_all_overridden_fabric_wide_00415c")
        yield responses_access("test_query_all_overridden_fabric_wide_00415d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "overridden", "config": []},
        )
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 2
    assert {iface["interfaceName"] for iface in result} == {"Ethernet1/1", "Ethernet2/1"}


def test_ethernet_access_orchestrator_00420() -> None:
    """
    # Summary

    Verify `query_all` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - Fabric summary returns 404
    - query_all raises RuntimeError with "Query all failed" (wrapping the inner "Fabric ... not found")

    ## Classes and Methods

    - EthernetBaseOrchestrator.query_all()
    - FabricContext.validate_for_mutation()
    """

    def responses():
        yield responses_access("test_query_all_fabric_not_found_00420a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, fabric_name="missing_fabric")

    with pytest.raises(RuntimeError, match=r"Query all failed.*missing_fabric"):
        orchestrator.query_all()


def test_ethernet_access_orchestrator_00430() -> None:
    """
    # Summary

    Verify `query_all` raises `RuntimeError` when the fabric is in deployment freeze mode.

    ## Test

    - Fabric summary returns 200 with `fabricStatus: frozen`
    - query_all raises RuntimeError with "Query all failed" (wrapping the inner "deployment freeze mode")
    - Only the summary response is seeded, so the raise must occur before any switch/interface fetch

    ## Classes and Methods

    - EthernetBaseOrchestrator.query_all()
    - FabricContext.validate_for_mutation()
    - FabricContext.fabric_is_deployment_frozen()
    """

    def responses():
        yield responses_access("test_query_all_deployment_frozen_00430a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(
        gen_responses,
        params={"state": "merged", "config": [{"switch_ip": "192.168.1.1"}]},
    )

    with pytest.raises(RuntimeError, match=r"Query all failed.*deployment freeze"):
        orchestrator.query_all()


# =============================================================================
# Test: port-channel membership enforcement (create / update / create_bulk)
# =============================================================================
# NOTE: The legacy fixtures in 00500-00565 intentionally combine a host policy with a
# positive operData portChannelId. They validate fail-closed handling of inconsistent
# evidence; authentic member-policy behavior lives in test_ethernet_member_updates.py.


def test_ethernet_access_orchestrator_00500() -> None:
    """
    # Summary

    Verify `create` raises `RuntimeError` when the target interface is an existing port-channel member and a
    non-whitelisted policy field is being changed.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 as a member of port-channel 10
    - The model changes `access_vlan`, which is not in `PORT_CHANNEL_MODIFIABLE_FIELDS`
    - `create` raises `RuntimeError` naming the port-channel and the rejected field
    - No deploy is queued (the check raises before the POST)

    ## Classes and Methods

    - EthernetBaseOrchestrator.create()
    - EthernetBaseOrchestrator._existing_interface()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_create_pc_member_blocked_00500a")
        yield responses_access("test_create_pc_member_blocked_00500b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"access_vlan": 100})

    with pytest.raises(RuntimeError, match=r"Create failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.create(model)

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00510() -> None:
    """
    # Summary

    Verify `create` rejects contradictory membership evidence even when only a safe field is requested.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports `accessHost` while operData claims port-channel 10
    - The model changes only the otherwise-safe `description` field
    - `create` raises before POST and queues no deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.create()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_create_pc_member_whitelisted_00510a")
        yield responses_access("test_create_pc_member_whitelisted_00510b")
        yield responses_access("test_create_pc_member_whitelisted_00510c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"description": "uplink to host"})

    with pytest.raises(RuntimeError, match=r"Create failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.create(model)

    assert rest_send.verb != HttpVerbEnum.POST.value
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces?offset=0&max=500&sort=interfaceName%3Aasc"
    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00520() -> None:
    """
    # Summary

    Verify `create` succeeds when the target interface is not a port-channel member, even when a
    non-whitelisted policy field is being changed.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 with no `portChannelId` (not a port-channel member)
    - The model changes `access_vlan` (non-whitelisted), which is allowed because there is no membership
    - `create` does not raise; the POST is issued and a deploy is queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.create()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_create_not_pc_member_00520a")
        yield responses_access("test_create_not_pc_member_00520b")
        yield responses_access("test_create_not_pc_member_00520c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"access_vlan": 100})

    with does_not_raise():
        instance.create(model)

    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00525(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify update accepts a routed-host wire record supplied by the workflow and sends one exact
    access-host replacement PUT without first normalizing or creating the interface.

    ## Test

    - Existing data has policyType=routedHost and is not a port-channel member
    - The destination model requests policyType=accessHost, VLAN 100, and a description
    - The complete inventory is read for the ownership guard, then exactly one PUT is issued
    - The body is exactly the destination model payload plus the resolved switch ID
    - One deployment target is queued for the workflow's consolidated deploy phase

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)
    model = _build_access_model({"access_vlan": 100, "description": "workflow transition"})
    current = {
        "switchId": "FDO11111AAA",
        "interfaceName": "Ethernet1/1",
        "interfaceType": "ethernet",
        "configData": {
            "mode": "routed",
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {"policyType": "routedHost", "ip": "198.51.100.1", "prefix": 31},
            },
        },
        "operData": {"portChannelId": -1},
    }
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        if kwargs["verb"] == HttpVerbEnum.GET:
            return {"interfaces": [deepcopy(current)]}
        return {"ok": True}

    monkeypatch.setattr(instance, "_resolve_switch_id", lambda _switch_ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_request", request)

    result = instance.update(model, existing_data=current)

    expected_payload = model.to_payload()
    expected_payload["switchId"] = "FDO11111AAA"
    assert result == {"ok": True}
    assert requests[0]["verb"] == HttpVerbEnum.GET
    assert "/interfaces?" in requests[0]["path"]
    assert requests[1:] == [
        {
            "path": "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/Ethernet1%2F1",
            "verb": HttpVerbEnum.PUT,
            "data": expected_payload,
        }
    ]
    assert requests[1]["data"]["configData"]["networkOS"]["policy"]["policyType"] == "accessHost"
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00530() -> None:
    """
    # Summary

    Verify `update` enforces port-channel membership restrictions, raising `RuntimeError` when a
    non-whitelisted policy field is changed on an existing port-channel member.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 as a member of port-channel 10
    - The model changes `access_vlan` (non-whitelisted)
    - `update` raises `RuntimeError`; no deploy is queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._existing_interface()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_update_pc_member_blocked_00530a")
        yield responses_access("test_update_pc_member_blocked_00530b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"access_vlan": 100})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.update(model)

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00540() -> None:
    """
    # Summary

    Verify `create_bulk` enforces port-channel membership restrictions, raising `RuntimeError` when a
    non-whitelisted policy field is changed on an existing port-channel member.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 as a member of port-channel 10
    - The single bulk model changes `access_vlan` (non-whitelisted)
    - `create_bulk` raises `RuntimeError`; no deploy is queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._existing_interface()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_create_bulk_pc_member_blocked_00540a")
        yield responses_access("test_create_bulk_pc_member_blocked_00540b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"access_vlan": 100})

    with pytest.raises(RuntimeError, match=r"Bulk create failed.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.create_bulk([model])

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00550() -> None:
    """
    # Summary

    Verify `update` rejects contradictory membership evidence even when all carried host-policy values
    match the wire except for a safe description. A host-policy record plus a positive operational
    port-channel ID is stale or corrupt evidence, not an authentic member that may use the safe-update
    path.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports `accessHost` plus operational port-channel 10
    - The proposed access values match the wire except for `description`
    - The evidence mismatch takes precedence over field comparison
    - `update` raises without PUT or deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_update_pc_member_merged_whitelisted_00550a")
        yield responses_access("test_update_pc_member_merged_whitelisted_00550b")
        yield responses_access("test_update_pc_member_merged_whitelisted_00550c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"description": "new", "access_vlan": 10, "mtu": "jumbo"})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.update(model)

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00560() -> None:
    """
    # Summary

    Verify `update` still raises on a port-channel member when the post-merge model genuinely changes a
    non-whitelisted field (different value from the wire). Confirms the merge-aware check did not
    over-loosen the guard.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 as a port-channel member with `accessVlan=10`
    - The model carries `access_vlan=100` (different from wire) -> flagged as a real change
    - `update` raises `RuntimeError` naming `access_vlan`; no deploy is queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_update_pc_member_merged_unwhitelisted_00560a")
        yield responses_access("test_update_pc_member_merged_unwhitelisted_00560b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"access_vlan": 100})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.update(model)

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00565() -> None:
    """
    # Summary

    Verify scalar coercion cannot bypass contradictory membership evidence. The wire returns an
    `accessHost` policy and positive operational port-channel ID while also echoing
    `stormControlBroadcastLevel` as string `"50"`; the model carries the equivalent float `50.0`, but the
    host/member mismatch must still fail closed.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports `accessHost`, operational port-channel 10, and the string level `"50"`
    - The model carries the logically equal float value `50.0`
    - `update` rejects the evidence mismatch without PUT or deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_access("test_update_pc_member_string_typed_wire_00565a")
        yield responses_access("test_update_pc_member_string_typed_wire_00565b")
        yield responses_access("test_update_pc_member_string_typed_wire_00565c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({"storm_control_broadcast_level": 50.0})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'accessHost'.*inconsistent"):
        instance.update(model)

    assert instance._pending_deploys == []


def test_ethernet_access_orchestrator_00570() -> None:
    """
    # Summary

    Verify `delete` trusts current host intent over a stale positive operational
    port-channel ID when no parent intent claims the interface.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports current `accessHost` intent, no parent claim, and stale `portChannelId: 10`
    - `delete` queues normalize and deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete()
    - EthernetBaseOrchestrator._check_port_channel_delete_restriction()
    """

    def responses():
        yield responses_access("test_delete_pc_member_blocked_00570a")
        yield responses_access("test_delete_pc_member_blocked_00570b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({})

    with does_not_raise():
        instance.delete(model)

    assert instance._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00580() -> None:
    """
    # Summary

    Verify `delete_bulk` uses the same intent-first stale-operational decision as
    single delete.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports current `accessHost` intent, no parent claim, and stale `portChannelId: 10`
    - `delete_bulk` queues normalize and deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._check_port_channel_delete_restriction()
    """

    def responses():
        yield responses_access("test_delete_bulk_pc_member_blocked_00580a")
        yield responses_access("test_delete_bulk_pc_member_blocked_00580b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({})

    with does_not_raise():
        instance.delete_bulk([model])

    assert instance._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00590() -> None:
    """
    # Summary

    Verify `delete` proceeds normally when the target interface is not a port-channel member, queuing both
    a normalize and a deploy for later bulk execution.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 with no `portChannelId`
    - `delete` does not raise; `_pending_normalizes` and `_pending_deploys` each contain the pair

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete()
    - EthernetBaseOrchestrator._check_port_channel_delete_restriction()
    """

    def responses():
        yield responses_access("test_delete_not_pc_member_00590a")
        yield responses_access("test_delete_not_pc_member_00590b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({})

    with does_not_raise():
        instance.delete(model)

    assert instance._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00600() -> None:
    """
    # Summary

    Verify `state: overridden` resets an omitted host-policy interface despite a
    stale operational ID, while also resetting an ordinary non-member.

    ## Test

    - state is "overridden"
    - switches-list resolves 192.168.1.1 -> FDO11111AAA and 192.168.1.2 -> FDO22222BBB
    - Ethernet1/1 on FDO11111AAA has host intent, no parent claim, and stale PC 10 operData -> queued
    - Ethernet1/2 on FDO22222BBB is not a PC member -> queued
    - `delete_bulk` does not raise; both interfaces are queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._existing_port_channel_id()
    """

    def responses():
        yield responses_access("test_delete_bulk_overridden_skips_pc_00600a")
        yield responses_access("test_delete_bulk_overridden_skips_pc_00600b")
        yield responses_access("test_delete_bulk_overridden_skips_pc_00600c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, params={"state": "overridden"})
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    pc_member = _build_access_model({}, interface_name="Ethernet1/1", switch_ip="192.168.1.1")
    non_member = _build_access_model({}, interface_name="Ethernet1/2", switch_ip="192.168.1.2")

    with does_not_raise():
        instance.delete_bulk([pc_member, non_member])

    assert instance._pending_normalizes == [
        ("Ethernet1/1", "FDO11111AAA"),
        ("Ethernet1/2", "FDO22222BBB"),
    ]
    assert instance._pending_deploys == [
        ("Ethernet1/1", "FDO11111AAA"),
        ("Ethernet1/2", "FDO22222BBB"),
    ]


@pytest.mark.parametrize(
    "operdata,expected",
    [
        ({"portChannelId": 10}, 10),
        ({"portChannelId": 1}, 1),
        ({"portChannelId": -1}, None),
        ({"portChannelId": 0}, None),
        ({"portChannelId": -5}, None),
        ({"portChannelId": None}, None),
        ({}, None),
        ({"portChannelId": "10"}, None),
    ],
    ids=[
        "member_10",
        "member_1",
        "not_member_sentinel_-1",
        "non_positive_zero",
        "negative",
        "explicit_none",
        "absent",
        "non_int_string",
    ],
)
def test_ethernet_access_orchestrator_00605(operdata, expected) -> None:
    """
    # Summary

    Verify `_existing_port_channel_id` treats only a positive integer as port-channel membership. `None`,
    the `-1` sentinel, `0`, negatives, an absent key, and non-int values all return `None`, so every caller
    can check membership uniformly with `is None` / `is not None` and no `0`/non-positive value can be
    mistaken for a real port-channel by a truthiness test.

    ## Test

    - A positive `portChannelId` is returned verbatim
    - `-1`, `0`, negatives, `None`, absent, and non-int values all map to `None`

    ## Classes and Methods

    - EthernetBaseOrchestrator._existing_port_channel_id()
    """
    assert EthernetAccessInterfaceOrchestrator._existing_port_channel_id({"operData": operdata}) == expected
    assert EthernetAccessInterfaceOrchestrator._existing_port_channel_id(None) is None


def test_ethernet_access_orchestrator_00610() -> None:
    """
    # Summary

    Verify an explicitly named delete also permits current host intent with no
    parent claim despite stale positive operational membership.

    ## Test

    - state is "deleted"
    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - Ethernet1/1 has `accessHost` intent, no parent claim, and stale PC 10 operData
    - `delete_bulk` queues normalize and deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._check_port_channel_delete_restriction()
    """

    def responses():
        yield responses_access("test_delete_bulk_deleted_raises_pc_00610a")
        yield responses_access("test_delete_bulk_deleted_raises_pc_00610b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, params={"state": "deleted"})
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({})

    with does_not_raise():
        instance.delete_bulk([model])

    assert instance._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00592() -> None:
    """Verify public Ethernet queue transfer APIs de-duplicate targets and expose immutable views."""

    def responses():
        yield {}

    instance = EthernetAccessInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    normalize_targets = [("Ethernet1/1", "FDO11111AAA"), ("Ethernet1/2", "FDO22222BBB")]
    reset_targets = [("Ethernet1/3", "FDO11111AAA")]

    instance.queue_normalize_targets([*normalize_targets, normalize_targets[0]])
    instance.queue_reset_targets([*reset_targets, reset_targets[0]])

    assert instance.pending_normalizes == tuple(normalize_targets)
    assert instance.pending_resets == tuple(reset_targets)


def test_ethernet_access_orchestrator_00595() -> None:
    """
    # Summary

    Verify `delete` routes to the reset queue (per-interface PUT path) when the existing wire policy carries one of the
    Class C fields that `interfaceActions/normalize` cannot clear. The normalize endpoint silently keeps `bandwidth`,
    `debounceLinkupTimer`, and `inheritBandwidth` because ND's validator rejects 0/null for them, so the orchestrator
    falls back to `EpManageInterfacesPut` with the minimal `InterfaceDefaultConfig.to_reset_payload` body.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA
    - interfaceList reports Ethernet1/1 with bandwidth=1500000 (Class C)
    - `delete` does not raise; `_pending_resets` carries the pair, `_pending_normalizes` stays empty
    - `_pending_deploys` is populated regardless of which delete-side queue was chosen

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete()
    - EthernetBaseOrchestrator._has_unresettable_fields()
    - EthernetBaseOrchestrator._queue_reset()
    """

    def responses():
        yield responses_access("test_delete_unresettable_class_c_00595a")
        yield responses_access("test_delete_unresettable_class_c_00595b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_access_model({})

    with does_not_raise():
        instance.delete(model)

    assert instance._pending_resets == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_normalizes == []
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00620() -> None:
    """
    # Summary

    Verify `delete_bulk` classifies each interface in a mixed batch into either the normalize queue or the reset queue
    based on whether its wire policy carries any Class C field. The deploy queue captures every interface regardless of
    which delete-side path was selected, so the existing single bulk deploy POST still ships them all together.

    ## Test

    - switches-list resolves 192.168.1.1 -> FDO11111AAA and 192.168.1.2 -> FDO22222BBB
    - Ethernet1/1 on FDO11111AAA carries inheritBandwidth=2000000 (Class C) -> reset queue
    - Ethernet1/2 on FDO22222BBB has no Class C field -> normalize queue
    - `delete_bulk` does not raise; each queue carries its expected pair; deploy queue carries both

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._has_unresettable_fields()
    - EthernetBaseOrchestrator._queue_reset()
    """

    def responses():
        yield responses_access("test_delete_bulk_mixed_class_c_00620a")
        yield responses_access("test_delete_bulk_mixed_class_c_00620b")
        yield responses_access("test_delete_bulk_mixed_class_c_00620c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, params={"state": "deleted"})
    instance = EthernetAccessInterfaceOrchestrator(rest_send=rest_send)
    class_c_model = _build_access_model({}, interface_name="Ethernet1/1", switch_ip="192.168.1.1")
    plain_model = _build_access_model({}, interface_name="Ethernet1/2", switch_ip="192.168.1.2")

    with does_not_raise():
        instance.delete_bulk([class_c_model, plain_model])

    assert instance._pending_resets == [("Ethernet1/1", "FDO11111AAA")]
    assert instance._pending_normalizes == [("Ethernet1/2", "FDO22222BBB")]
    assert instance._pending_deploys == [("Ethernet1/1", "FDO11111AAA"), ("Ethernet1/2", "FDO22222BBB")]


def test_ethernet_access_orchestrator_00630() -> None:
    """
    # Summary

    Verify `remove_pending` is fail-fast on a mid-loop per-interface reset failure and reports accurate partial
    state: the interface that failed, the interfaces successfully reset before it, and the interfaces not attempted.
    Regression guard for PR #222 review (discussion_r3361373573): the prior wrapper interpolated the full pending
    list, reporting every queued interface as failed even when earlier ones had already been reset on the controller.

    ## Test

    - `_pending_resets` carries three (interface, switch) pairs
    - First PUT returns 200 (Ethernet1/1 reset), second PUT returns 500 (Ethernet1/2 fails)
    - `remove_pending` raises RuntimeError naming the failed interface, the one reset before it, and the one not attempted
    - One inventory GET precedes the two PUT responses; the third interface is never reset

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._reset_interfaces()
    """

    def responses():
        yield responses_access("test_reset_partial_failure_00630_inventory")
        yield responses_access("test_reset_partial_failure_00630a")
        yield responses_access("test_reset_partial_failure_00630b")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)
    instance.fabric_context._switch_map = {}  # queue injected without switch resolution: no role, trunk reset target
    instance._pending_resets = [
        ("Ethernet1/1", "FDO11111AAA"),
        ("Ethernet1/2", "FDO11111AAA"),
        ("Ethernet1/3", "FDO11111AAA"),
    ]

    with pytest.raises(RuntimeError) as exc_info:
        instance.remove_pending()

    message = str(exc_info.value)
    assert "Reset failed at Ethernet1/2 on FDO11111AAA" in message
    assert "Successfully reset before failure: ['Ethernet1/1']" in message
    assert "Not attempted: ['Ethernet1/3']" in message
    assert "were not rolled back" in message


# =============================================================================
# Test: IOS-XE branch (issue #534) — grouping, reset path, overridden scope
# =============================================================================


def _build_xe_access_model(policy_kwargs: dict, interface_name: str = "GigabitEthernet1/0/1", switch_ip: str = "192.168.2.1") -> EthernetAccessInterfaceModel:
    """Build an IOS-XE `EthernetAccessInterfaceModel` whose policy carries exactly `policy_kwargs`."""
    return EthernetAccessInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=EthernetAccessConfigDataModel(
            network_os=XeEthernetAccessNetworkOSModel(
                network_os_type="ios-xe",
                policy=XeEthernetAccessPolicyModel(policy_type="iosXeAccess", **policy_kwargs),
            ),
        ),
    )


def test_ethernet_access_orchestrator_00700() -> None:
    """
    # Summary

    Verify `_managed_policy_types` is exactly the union of the NX-OS and IOS-XE access policy types, so `query_all` keeps Catalyst
    `iosXeAccess` interfaces in scope alongside NX-OS `accessHost`.

    ## Test

    - Result == {"accessHost", "iosXeAccess"}

    ## Classes and Methods

    - EthernetAccessInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    orchestrator = _build_orchestrator(ResponseGenerator(responses()))
    assert orchestrator._managed_policy_types() == {"accessHost", "iosXeAccess"}


def test_ethernet_access_orchestrator_00710() -> None:
    """
    # Summary

    Verify `create_bulk` groups by `(switch_id, policy_type)` and sends one POST per group (issue #409): ND rejects an
    `interfaces[]` array that mixes `policyType` values (HTTP 207 with a single failed item; nothing created), so an NX-OS
    `accessHost` and an IOS-XE `iosXeAccess` item on the same switch must never share a request. Both are queued for deploy.

    ## Test

    - Two models on the same switch: one `accessHost`, one `iosXeAccess`; `existing_data` supplied so no interface-list GET
    - Exactly four responses are consumed: the switch map, the once-per-run links GET (the IOS-XE item is not fabric-owned),
      plus two POSTs (a fifth request would exhaust the generator)
    - The last POST body carries only the `iosXeAccess` item; both pairs are in `_pending_deploys`

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._group_by_switch_and_policy_type()
    """

    def responses():
        yield responses_access("test_create_bulk_grouping_00710a")
        yield responses_access("test_create_bulk_grouping_00710d")
        yield responses_access("test_create_bulk_grouping_00710b")
        yield responses_access("test_create_bulk_grouping_00710c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    nx = _build_access_model({"access_vlan": 10}, interface_name="Ethernet1/1", switch_ip="192.168.1.1")
    xe = _build_xe_access_model({"access_vlan": 20}, interface_name="GigabitEthernet1/0/1", switch_ip="192.168.1.1")
    with does_not_raise():
        result = orchestrator.create_bulk([nx, xe], existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})
    assert len(result) == 2
    assert len(orchestrator.rest_send.responses) == 4
    last_body = orchestrator.rest_send.committed_payload
    assert [item["interfaceName"] for item in last_body["interfaces"]] == ["GigabitEthernet1/0/1"]
    assert last_body["interfaces"][0]["configData"]["networkOS"]["policy"]["policyType"] == "iosXeAccess"
    assert orchestrator._pending_deploys == [("Ethernet1/1", "FDO11111AAA"), ("GigabitEthernet1/0/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00720() -> None:
    """
    # Summary

    Verify an explicitly named IOS-XE interface under `state: deleted` is queued for the XE reset path (per-interface PUT via
    `remove_pending`), never the NX-OS normalize queue: `interfaceActions/normalize` carries the NX-shaped `int_trunk_host` body and
    cannot express an IOS-XE policy. The NX-OS interface keeps the family normalize path. Both are queued for deploy.

    ## Test

    - state is `deleted`; delete_bulk receives one NX-OS model and one IOS-XE model (the links GET lists no fabric link, so the
      IOS-XE interface is not fabric-owned)
    - NX-OS pair in `_pending_normalizes`; XE pair in `_pending_xe_resets` and NOT in `_pending_normalizes`
    - Both pairs in `_pending_deploys`

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._queue_xe_reset()
    """

    def responses():
        yield responses_access("test_delete_bulk_xe_00720a")
        yield responses_access("test_delete_bulk_xe_00720b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    nx = _build_access_model({"access_vlan": 10}, interface_name="Ethernet1/1", switch_ip="192.168.1.1")
    xe = _build_xe_access_model({"access_vlan": 20})
    with does_not_raise():
        orchestrator.delete_bulk([nx, xe], existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})
    assert orchestrator._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert orchestrator._pending_xe_resets == [("GigabitEthernet1/0/1", "FDO22222BBB")]
    assert orchestrator._pending_deploys == [("Ethernet1/1", "FDO11111AAA"), ("GigabitEthernet1/0/1", "FDO22222BBB")]


def test_ethernet_access_orchestrator_00725() -> None:
    """
    # Summary

    Verify `state: overridden` never queues an IOS-XE interface for reset (IOS-XE is merge-only under overridden, the contract
    `nd_interface_ethernet_routed` shipped): only the NX-OS interface is queued.

    ## Test

    - state is `overridden`; delete_bulk receives one NX-OS model and one IOS-XE model
    - NX-OS pair queued for normalize + deploy; nothing queued for the IOS-XE interface

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    """

    def responses():
        yield responses_access("test_delete_bulk_xe_00725a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "overridden"})
    nx = _build_access_model({"access_vlan": 10}, interface_name="Ethernet1/1", switch_ip="192.168.1.1")
    xe = _build_xe_access_model({"access_vlan": 20})
    with does_not_raise():
        orchestrator.delete_bulk([nx, xe], existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})
    assert orchestrator._pending_normalizes == [("Ethernet1/1", "FDO11111AAA")]
    assert orchestrator._pending_xe_resets == []
    assert orchestrator._pending_deploys == [("Ethernet1/1", "FDO11111AAA")]


def test_ethernet_access_orchestrator_00730() -> None:
    """
    # Summary

    Verify the IOS-XE reset payload for the host-facing ethernet modules is the XE mirror of the NX-OS normalize target: a
    defaults-only `iosXeTrunkHost` policy in `trunk` mode with NO `mtu` key (ND injects the schema defaults on the echo, landing the
    interface on the unconfigured-default trunk signature so it leaves both the access and trunk modules' managed scope).

    ## Test

    - Payload carries interfaceName/interfaceType/switchId, mode "trunk", networkOSType "ios-xe"
    - Policy is exactly {policyType: iosXeTrunkHost, adminState: true, allowedVlans: none, mtu: 1500} (issue #564 template defaults)

    ## Classes and Methods

    - EthernetBaseOrchestrator._xe_reset_payload()
    """
    payload = EthernetAccessInterfaceOrchestrator._xe_reset_payload("GigabitEthernet1/0/1", "FDO22222BBB", "trunk")
    assert payload["interfaceName"] == "GigabitEthernet1/0/1"
    assert payload["interfaceType"] == "ethernet"
    assert payload["switchId"] == "FDO22222BBB"
    assert payload["configData"]["mode"] == "trunk"
    assert payload["configData"]["networkOS"]["networkOSType"] == "ios-xe"
    # ND 4.3.1 rejects the reset PUT without `allowedVlans` and `mtu` (issue #564; lab-verified 2026-09-14), so the body carries
    # the template defaults from `XeEthernetTrunkHostPolicyModel.payload_defaults`; 4.2.1 stores the same values either way.
    assert payload["configData"]["networkOS"]["policy"] == {"policyType": "iosXeTrunkHost", "adminState": True, "allowedVlans": "none", "mtu": 1500}


def test_ethernet_access_orchestrator_00740() -> None:
    """
    # Summary

    Verify `remove_pending` flushes the XE reset queue via one per-interface PUT carrying the `_xe_reset_payload` body and empties
    the queue. After the switch-map and links GETs, a single fixture covers the PUT; any additional request would exhaust the generator.

    ## Test

    - state is `deleted`; delete_bulk queues one IOS-XE interface (the links GET lists no fabric link, so it is not fabric-owned)
    - `remove_pending` consumes exactly one PUT, whose body is the reset payload, and clears `_pending_xe_resets`

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    """

    def responses():
        yield responses_access("test_xe_remove_pending_00740a")
        yield responses_access("test_xe_remove_pending_00740c")
        yield responses_access("test_xe_remove_pending_00740b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    with does_not_raise():
        orchestrator.delete_bulk([_build_xe_access_model({"access_vlan": 20})], existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})
        orchestrator.remove_pending()
    assert orchestrator._pending_xe_resets == []
    assert orchestrator.rest_send.committed_payload == EthernetAccessInterfaceOrchestrator._xe_reset_payload("GigabitEthernet1/0/1", "FDO22222BBB", "trunk")


def test_ethernet_access_orchestrator_00750() -> None:
    """
    # Summary

    Verify `state: overridden` scope excludes IOS-XE interfaces that are NOT named in the task config (XE merge-only) at QUERY scope,
    so the state machine never computes delete intent for them and changed/diff reporting stays truthful. A configured NX-OS
    interface stays in scope regardless; a NAMED IOS-XE interface stays in scope (named in abbreviated lowercase to prove config
    names are canonicalized before matching).

    ## Test

    - state is `overridden`; config names Ethernet1/1 (NX) and gi1/0/1 (XE)
    - Result keeps Ethernet1/1 and GigabitEthernet1/0/1; drops the unnamed GigabitEthernet1/0/2 and the trunk-mode interfaces

    ## Classes and Methods

    - EthernetBaseOrchestrator.query_all()
    - EthernetBaseOrchestrator._named_interfaces()
    """

    def responses():
        yield responses_access("test_query_all_overridden_xe_00750a")
        yield responses_access("test_query_all_overridden_xe_00750b")
        yield responses_access("test_query_all_overridden_xe_00750c")
        yield responses_access("test_query_all_overridden_xe_00750d")

    orchestrator = _build_orchestrator(
        ResponseGenerator(responses()),
        params={
            "state": "overridden",
            "config": [{"switch_ip": "192.168.1.1", "interface_name": "Ethernet1/1"}, {"switch_ip": "192.168.2.1", "interface_name": "gi1/0/1"}],
        },
    )
    with does_not_raise():
        result = orchestrator.query_all()
    assert {iface["interfaceName"] for iface in result} == {"Ethernet1/1", "GigabitEthernet1/0/1"}


def test_ethernet_access_orchestrator_00760() -> None:
    """
    # Summary

    Verify the failure-path finalizer deploys ONLY the IOS-XE resets the controller accepted. Three XE interfaces are queued for
    reset under `state: deleted`; the first PUT succeeds, the second fails, the third is never attempted. `remove_pending` raises
    with that partial-state detail, and `deploy_accepted_mutations` deploys exactly the first interface: the failed and unattempted
    pairs stay in the XE reset queue (`_unsent_delete_pairs`) and are excluded.

    ## Test

    - `delete_bulk` queues GigabitEthernet1/0/1, 1/0/2, 1/0/3 for XE reset and deploy (the links GET lists no fabric link)
    - `remove_pending` raises naming 1/0/1 as reset, 1/0/2 as failed, 1/0/3 as not attempted; the queue holds 1/0/2 and 1/0/3
    - `deploy_accepted_mutations` deploys `[GigabitEthernet1/0/1]` only; the other two remain in `_pending_deploys`

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._unsent_delete_pairs()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_access("test_xe_reset_partial_00760a")
        yield responses_access("test_xe_reset_partial_00760e")
        yield responses_access("test_xe_reset_partial_00760b")
        yield responses_access("test_xe_reset_partial_00760c")
        yield responses_access("test_xe_reset_partial_00760d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    models = [
        _build_xe_access_model({"access_vlan": 20}, interface_name=name) for name in ("GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "GigabitEthernet1/0/3")
    ]
    with does_not_raise():
        orchestrator.delete_bulk(models, existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})

    match = (
        r"IOS-XE reset failed at GigabitEthernet1/0/2 on FDO22222BBB: .*"
        r"Successfully reset before failure: \['GigabitEthernet1/0/1'\]\. Not attempted: \['GigabitEthernet1/0/3'\]"
    )
    with pytest.raises(RuntimeError, match=match):
        orchestrator.remove_pending()
    assert orchestrator._pending_xe_resets == [("GigabitEthernet1/0/2", "FDO22222BBB"), ("GigabitEthernet1/0/3", "FDO22222BBB")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == [("GigabitEthernet1/0/1", "FDO22222BBB")]
    assert orchestrator._pending_deploys == [("GigabitEthernet1/0/2", "FDO22222BBB"), ("GigabitEthernet1/0/3", "FDO22222BBB")]


# =============================================================================
# Test: fabric-ownership guard on the IOS-XE branch (PR #558 review, mikewiebe)
# =============================================================================


def _xe_routed_wire(interface_name: str) -> dict:
    """Build the wire-state dict of a defaults-only IOS-XE `iosXeRoutedHost` interface — the shape a fabric-link endpoint reads as."""
    return {
        "interfaceName": interface_name,
        "interfaceType": "ethernet",
        "operData": {"portChannelId": -1},
        "configData": {
            "mode": "routed",
            "networkOS": {"networkOSType": "ios-xe", "policy": {"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500, "speed": "auto"}},
        },
    }


def test_ethernet_access_orchestrator_00800() -> None:
    """
    # Summary

    Verify `create_bulk` refuses an IOS-XE target that is an endpoint of a fabric link carrying an ND link policy even though its own
    wire record is a plain defaults-only `iosXeRoutedHost`, which the policy-type guard alone would let an `iosXeAccess` overwrite
    (PR #558 review). Policy type cannot express IOS-XE fabric ownership, so the fabric links are consulted before any write.

    ## Test

    - Existing wire state for GigabitEthernet1/0/48 is a defaults-only `iosXeRoutedHost` (passes the policy-type guard)
    - The links GET lists GigabitEthernet1/0/48 as the src endpoint of a link carrying a link policy
    - `create_bulk` raises `RuntimeError` naming the link before any POST; nothing is queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator._check_fabric_ownership()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    - EthernetBaseOrchestrator._fabric_link_endpoints()
    """

    def responses():
        yield responses_access("test_xe_ownership_00800a")
        yield responses_access("test_xe_ownership_00800b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/48")

    with pytest.raises(
        RuntimeError,
        match=r"Bulk create failed: Interface GigabitEthernet1/0/48 on switch 192\.168\.2\.1 is an endpoint of fabric link LINK-UUID-1 "
        r"\(numbered: C1_LE1 GigabitEthernet1/0/48 -> C1_CORE1 GigabitEthernet1/0/1\)\. Refusing to overwrite fabric-owned intent with policy 'iosXeAccess'",
    ):
        orchestrator.create_bulk([model], existing_data=_xe_routed_wire("GigabitEthernet1/0/48"))
    assert orchestrator._pending_deploys == []
    assert len(orchestrator.rest_send.responses) == 2


def test_ethernet_access_orchestrator_00810() -> None:
    """
    # Summary

    Verify `preflight` runs the IOS-XE fabric-link check against the per-switch inventory, so a `--check` run naming a fabric-link
    endpoint fails exactly like a normal run would inside `create_bulk` instead of reporting a planned change.

    ## Test

    - interfaceList reports GigabitEthernet1/0/48 as a defaults-only `iosXeRoutedHost`
    - The links GET lists GigabitEthernet1/0/48 as the src endpoint of a link carrying a link policy
    - `preflight` raises `RuntimeError` naming the link

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_access("test_xe_ownership_preflight_00810a")
        yield responses_access("test_xe_ownership_preflight_00810b")
        yield responses_access("test_xe_ownership_preflight_00810c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged", "check_mode": True})
    model = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/48")

    with pytest.raises(RuntimeError, match=r"Interface GigabitEthernet1/0/48 on switch 192\.168\.2\.1 is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.preflight([model])


def test_ethernet_access_orchestrator_00820() -> None:
    """
    # Summary

    Verify `preflight_delete` refuses an explicitly named IOS-XE fabric-link endpoint, so a `--check` `state: deleted` run fails like
    a normal run's `delete_bulk` would. The XE reset PUT would otherwise rewrite the endpoint's record underneath the link.

    ## Test

    - interfaceList reports GigabitEthernet1/0/48 as a defaults-only `iosXeRoutedHost` (not a port-channel member)
    - The links GET lists GigabitEthernet1/0/48 as the src endpoint of a link carrying a link policy
    - `preflight_delete` raises `RuntimeError` naming the link

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight_delete()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_access("test_xe_ownership_preflight_delete_00820a")
        yield responses_access("test_xe_ownership_preflight_delete_00820b")
        yield responses_access("test_xe_ownership_preflight_delete_00820c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted", "check_mode": True})
    model = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/48")

    with pytest.raises(RuntimeError, match=r"Interface GigabitEthernet1/0/48 on switch 192\.168\.2\.1 is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.preflight_delete([model])


def test_ethernet_access_orchestrator_00830() -> None:
    """
    # Summary

    Verify `delete_bulk` under `state: deleted` refuses an IOS-XE fabric-link endpoint before queueing anything: neither the XE reset
    nor its deploy is queued, so `remove_pending` / `deploy_pending` have nothing to ship for it.

    ## Test

    - The links GET lists GigabitEthernet1/0/48 as the src endpoint of a link carrying a link policy
    - `delete_bulk` raises `RuntimeError` naming the link
    - The XE reset queue and the deploy queue are both empty

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_access("test_xe_ownership_delete_bulk_00830a")
        yield responses_access("test_xe_ownership_delete_bulk_00830b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    model = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/48")

    with pytest.raises(RuntimeError, match=r"GigabitEthernet1/0/48 on switch 192\.168\.2\.1 is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.delete_bulk([model], existing_data={"interfaceName": "probe", "operData": {"portChannelId": -1}})
    assert orchestrator._pending_xe_resets == []
    assert orchestrator._pending_deploys == []


def test_ethernet_access_orchestrator_00840() -> None:
    """
    # Summary

    Verify a bulk batch is refused as a whole when any IOS-XE item is a fabric-link endpoint: every guard runs before the first POST,
    so a discovered-only neighbor (policy-less link, allowed) in the same batch is not written either, and the links are fetched once.

    ## Test

    - Two IOS-XE models on the same switch: GigabitEthernet1/0/47 (policy-less link, allowed) and GigabitEthernet1/0/48 (fabric link)
    - `create_bulk` raises `RuntimeError` naming GigabitEthernet1/0/48's link
    - Exactly two responses were consumed (switch map + one links GET): no POST was sent; nothing is queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._group_by_switch_and_policy_type()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_access("test_xe_ownership_bulk_00840a")
        yield responses_access("test_xe_ownership_bulk_00840b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    allowed = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/47")
    owned = _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/48")

    with pytest.raises(RuntimeError, match=r"GigabitEthernet1/0/48 on switch 192\.168\.2\.1 is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.create_bulk([allowed, owned], existing_data=_xe_routed_wire("GigabitEthernet1/0/48"))
    assert orchestrator._pending_deploys == []
    assert len(orchestrator.rest_send.responses) == 2
    assert set(orchestrator._fabric_link_endpoints()) == {("FDO22222BBB", "gigabitethernet1/0/48"), ("FDO33333CCC", "gigabitethernet1/0/1")}


# =============================================================================
# Test: platform / network_os_type preflight (PR #558 review)
# =============================================================================


def test_ethernet_access_orchestrator_00900() -> None:
    """
    # Summary

    Verify `preflight` refuses an IOS-XE (`iosXeAccess`) target whose switch reports `platformType` `nx-os`, so a `--check` run fails
    with the same module-level error a normal run raises instead of reporting the change as viable (PR #558 review). The check runs
    off the switch inventory already fetched for `switch_ip` resolution: no interfaceList or links GET is issued.

    ## Test

    - Switches GET reports 192.168.2.1 as `nx-os`
    - `preflight` (check mode) raises `RuntimeError` naming the switch, the reported platform, and the requested OS
    - Exactly one response (the switch-inventory GET) was issued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._check_platform_match()
    """

    def responses():
        yield responses_access("test_platform_mismatch_00900a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged", "check_mode": True})
    model = _build_xe_access_model({"access_vlan": 100})

    with pytest.raises(
        RuntimeError,
        match=(
            r"Switch 192\.168\.2\.1 reports platformType 'nx-os', but the requested network_os_type is 'ios-xe' "
            r"\(GigabitEthernet1/0/1\)\. No changes were made\."
        ),
    ):
        orchestrator.preflight([model])
    assert len(orchestrator.rest_send.responses) == 1


def test_ethernet_access_orchestrator_00910() -> None:
    """
    # Summary

    Verify the platform check refuses the opposite direction too: an NX-OS (`accessHost`) target whose switch reports `platformType`
    `ios-xe`.

    ## Test

    - Switches GET reports 192.168.1.1 as `ios-xe`
    - `preflight` raises `RuntimeError` naming the switch, `ios-xe`, and the requested `nx-os`
    - Exactly one response (the switch-inventory GET) was issued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._check_platform_match()
    """

    def responses():
        yield responses_access("test_platform_mismatch_00910a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _build_access_model({"access_vlan": 100})

    with pytest.raises(
        RuntimeError, match=r"Switch 192\.168\.1\.1 reports platformType 'ios-xe', but the requested network_os_type is 'nx-os' \(Ethernet1/1\)"
    ):
        orchestrator.preflight([model])
    assert len(orchestrator.rest_send.responses) == 1


def test_ethernet_access_orchestrator_00920() -> None:
    """
    # Summary

    Verify a config item that omits `network_os_type` (which the model defaults to `nx-os`) is refused against a Catalyst switch,
    since the defaulted NX-OS branch would otherwise be sent to an IOS-XE switch.

    ## Test

    - Model built without `network_os_type` resolves to `nx-os`
    - Switches GET reports 192.168.2.1 as `ios-xe`
    - `preflight` raises `RuntimeError` naming the requested `nx-os`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._check_platform_match()
    """

    def responses():
        yield responses_access("test_platform_mismatch_00920a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = EthernetAccessInterfaceModel(
        switch_ip="192.168.2.1",
        interface_name="GigabitEthernet1/0/1",
        config_data={"network_os": {"policy": {"access_vlan": 100}}},
    )
    assert model.config_data.network_os.network_os_type == "nx-os"

    with pytest.raises(
        RuntimeError, match=r"Switch 192\.168\.2\.1 reports platformType 'ios-xe', but the requested network_os_type is 'nx-os' \(GigabitEthernet1/0/1\)"
    ):
        orchestrator.preflight([model])


def test_ethernet_access_orchestrator_00930() -> None:
    """
    # Summary

    Verify a matching platform passes `preflight` for an interface that currently carries no policy at all, so the platform check
    depends only on the switch inventory and never on the interface's existing policy.

    ## Test

    - Switches GET reports 192.168.2.1 as `ios-xe`; the model is `iosXeAccess`
    - interfaceList reports GigabitEthernet1/0/1 with no `policy` key
    - links GET is empty
    - `preflight` does not raise; three responses were issued (switches, interfaceList, links)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_platform_match()
    - EthernetBaseOrchestrator.preflight()
    """

    def responses():
        yield responses_access("test_platform_mismatch_00930a")
        yield responses_access("test_platform_mismatch_00930b")
        yield responses_access("test_platform_mismatch_00930c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _build_xe_access_model({"access_vlan": 100})

    with does_not_raise():
        orchestrator.preflight([model])
    assert len(orchestrator.rest_send.responses) == 3


def test_ethernet_access_orchestrator_00940() -> None:
    """
    # Summary

    Verify the platform check adds no requests at scale: four IOS-XE targets across two switches reuse the single switch-inventory
    GET issued for `switch_ip` resolution, and a switch that reports no recognizable `platformType` is skipped rather than refused.

    ## Test

    - Switches GET reports 192.168.2.1 as `ios-xe` and 192.168.2.2 with no `additionalData`
    - Two `iosXeAccess` targets per switch
    - `preflight` does not raise
    - Responses: exactly one switch-inventory GET, one interfaceList GET per switch, one links GET (four total)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_platform_match()
    - EthernetBaseOrchestrator.preflight()
    """

    def responses():
        yield responses_access("test_platform_mismatch_00940a")
        yield responses_access("test_platform_mismatch_00940b")
        yield responses_access("test_platform_mismatch_00940c")
        yield responses_access("test_platform_mismatch_00940d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    models = [
        _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/1", switch_ip="192.168.2.1"),
        _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/2", switch_ip="192.168.2.1"),
        _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/1", switch_ip="192.168.2.2"),
        _build_xe_access_model({"access_vlan": 100}, interface_name="GigabitEthernet1/0/2", switch_ip="192.168.2.2"),
    ]

    with does_not_raise():
        orchestrator.preflight(models)
    paths = [response.get("REQUEST_PATH", "") for response in orchestrator.rest_send.responses]
    assert len(paths) == 4
    assert sum(1 for path in paths if path.endswith("/switches")) == 1
