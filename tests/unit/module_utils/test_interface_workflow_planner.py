# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for interface-family adapters and aggregate read-only planning."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, PlatformType
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.interface_family_adapters import (
    IMPLICIT_TRANSITION_STATES,
    INTERFACE_FAMILY_ADAPTERS,
    InterfaceDeleteStrategy,
    InterfaceTransitionStrategy,
    InterfaceWorkflowValidationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_state_snapshot import InterfaceStateSnapshot
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor import InterfaceWorkflowExecutor
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_planner import (
    InterfaceWorkflowConflictError,
    InterfaceWorkflowPlanner,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_access_interface import EthernetAccessInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import EthernetRoutedInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


class _RequestRecorder:
    """Route queued inventory and per-switch summary bodies and record every request."""

    def __init__(
        self,
        responses: list[dict[str, Any]],
        summary_responses: Mapping[str, dict[str, Any] | list[dict[str, Any]]] | None = None,
    ) -> None:
        self._responses: Iterator[dict[str, Any]] = iter(responses)
        self._summary_responses = {switch_id: iter(value if isinstance(value, list) else [value]) for switch_id, value in (summary_responses or {}).items()}
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        path = str(kwargs.get("path") or "")
        if "/interfacesSummary" in path:
            switch_ids = parse_qs(urlsplit(path).query).get("switchId", [])
            if len(switch_ids) != 1 or switch_ids[0] not in self._summary_responses:
                raise AssertionError(f"Unexpected interface-summary request: {path}")
            return next(self._summary_responses[switch_ids[0]])
        return next(self._responses)


def _planner(
    *,
    switches: Mapping[str, str] | None = None,
    responses: list[dict[str, Any]] | None = None,
    summary_responses: Mapping[str, dict[str, Any] | list[dict[str, Any]]] | None = None,
    vpc_pairs: Mapping[str, str | tuple[str, str]] | None = None,
) -> tuple[InterfaceWorkflowPlanner, _RequestRecorder]:
    switch_map = dict(switches or {"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"})
    recorder = _RequestRecorder(
        responses or [{"interfaces": []} for _switch in switch_map],
        summary_responses=summary_responses,
    )
    rest_send = RestSend({"fabric_name": "fabric_1", "check_mode": True})
    context = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    context._fabric_summary = {"local": True, "fabricStatus": "default"}
    context._switch_map = switch_map
    context._switch_map_by_id = {switch_id: switch_ip for switch_ip, switch_id in switch_map.items()}
    snapshot = InterfaceStateSnapshot(fabric_name="fabric_1", fabric_context=context, request=recorder)
    return (
        InterfaceWorkflowPlanner(snapshot=snapshot, vpc_pair_by_switch_ip=vpc_pairs, vpc_discovered_pairs=_discovered_pairs(switch_map, vpc_pairs)),
        recorder,
    )


def _discovered_pairs(switch_map: Mapping[str, str], vpc_pairs: Mapping[str, str | tuple[str, str]] | None) -> set[frozenset[str]]:
    """Treat every configured pair as discovered on the switches, mirroring the coordinator's default-view read."""
    keys: set[frozenset[str]] = set()
    for switch_ip, peer in (vpc_pairs or {}).items():
        peers = [peer] if isinstance(peer, str) else list(peer)
        keys.add(frozenset({switch_map.get(switch_ip, switch_ip), *(switch_map.get(token, token) for token in peers)}))
    return keys


def _set_non_vpc_topology(planner: InterfaceWorkflowPlanner) -> None:
    """Supply complete non-vPC metadata for dependency-only planner fixtures."""
    context = planner.fabric_context
    context._switches = [
        {"switchId": serial, "fabricManagementIp": address, "vpcConfigured": False, "vpcData": {}} for address, serial in context.switch_map.items()
    ]
    planner.snapshot._topology_context = context
    planner.snapshot._topology_pairs = {serial: {} for serial in context.switch_map_by_id}


def _loopback(
    switch_ip: str,
    name: str = "loopback10",
    *,
    network_os_type: str = "nx-os",
    policy_type: str = "loopback",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "switch_ip": switch_ip,
        "interface_name": name,
        "config_data": {
            "network_os": {
                "network_os_type": network_os_type,
                "policy": {
                    "policy_type": policy_type,
                    **(policy or {"ip": "198.51.100.10/32"}),
                },
            }
        },
    }


def _wire_loopback(
    name: str,
    policy_type: str,
    *,
    network_os_type: str = "nx-os",
    **policy: Any,
) -> dict[str, Any]:
    return {
        "interfaceName": name,
        "interfaceType": "loopback",
        "configData": {
            "mode": "managed",
            "networkOS": {
                "networkOSType": network_os_type,
                "policy": {"policyType": policy_type, **policy},
            },
        },
    }


def _ethernet(switch_ip: str, name: str = "Ethernet1/1", *, trunk: bool = False) -> dict[str, Any]:
    policy = {"allowed_vlans": "10-20"} if trunk else {"access_vlan": 10}
    return {
        "switch_ip": switch_ip,
        "interface_names": [name],
        "config_data": {"network_os": {"policy": policy}},
    }


def _port_channel(switch_ip: str, name: str = "port-channel10", members: list[str] | None = None) -> dict[str, Any]:
    return {
        "switch_ip": switch_ip,
        "interface_name": name,
        "config_data": {"network_os": {"policy": {"ports": members or ["Ethernet1/1"], "port_channel_mode": "active"}}},
    }


def _vpc(
    switch_ip: str,
    name: str = "vpc10",
    *,
    trunk: bool = False,
    peer1_members: list[str] | None = None,
    peer2_members: list[str] | None = None,
) -> dict[str, Any]:
    policy: dict[str, Any] = {"allowed_vlans": "10-20"} if trunk else {"access_vlan": 10}
    if peer1_members is not None:
        policy["peer1_member_ports"] = peer1_members
    if peer2_members is not None:
        policy["peer2_member_ports"] = peer2_members
    return {
        "switch_ip": switch_ip,
        "interface_name": name,
        "config_data": {"network_os": {"policy": policy}},
    }


def _wire_interface(
    name: str,
    interface_type: str,
    policy_type: str,
    *,
    network_os_type: str = "nx-os",
    mode: str | None = None,
    oper_mode: str | None = None,
    **policy: Any,
) -> dict[str, Any]:
    result = {
        "interfaceName": name,
        "interfaceType": interface_type,
        "configData": {
            "mode": (
                mode
                if mode is not None
                else ("dot1qTunnel" if policy_type == "dot1qTunnelHost" else "trunk" if policy_type in {"trunkHost", "iosXeTrunkHost"} else "access")
            ),
            "networkOS": {
                "networkOSType": network_os_type,
                "policy": {"policyType": policy_type, **policy},
            },
        },
    }
    if oper_mode is not None:
        result["operData"] = {"mode": oper_mode}
    return result


def _summary_row(
    current: Mapping[str, Any],
    switch_id: str,
    **overrides: Any,
) -> dict[str, Any]:
    """Return one controller-eligible summary row matching a raw record."""
    row = {
        "interfaceName": current["interfaceName"],
        "interfaceType": current["interfaceType"],
        "policyType": InterfaceStateSnapshot.policy_type(dict(current)),
        "switchId": switch_id,
        "editAllowed": True,
        "rbacAccessible": True,
        "blockConfig": False,
        "markDeleted": False,
        "hasDeletedOverlay": False,
        "policyChangeSupported": True,
        "deletable": True,
    }
    row.update(overrides)
    return row


def test_registry_is_the_exact_fifteen_family_scope_and_delegates_model_ownership() -> None:
    """The authoritative registry excludes flow-rules and derives every model from its orchestrator."""
    assert set(INTERFACE_FAMILY_ADAPTERS) == {
        "ethernet_access",
        "ethernet_dot1q_tunnel_host",
        "ethernet_routed",
        "ethernet_trunk_host",
        "loopback",
        "port_channel_access",
        "port_channel_dot1q_tunnel_host",
        "port_channel_routed",
        "port_channel_trunk_host",
        "subinterface_managed",
        "subinterface_unmanaged",
        "svi",
        "vpc_access",
        "vpc_dot1q_tunnel",
        "vpc_trunk_host",
    }
    assert "flow_rules" not in INTERFACE_FAMILY_ADAPTERS
    assert all(adapter.model_class is adapter.orchestrator_class.model_class for adapter in INTERFACE_FAMILY_ADAPTERS.values())
    assert all(adapter.supported_states == frozenset({"merged", "replaced", "overridden", "deleted"}) for adapter in INTERFACE_FAMILY_ADAPTERS.values())
    assert INTERFACE_FAMILY_ADAPTERS["ethernet_access"].policy_types == frozenset({"accessHost", "iosXeAccess"})
    assert INTERFACE_FAMILY_ADAPTERS["ethernet_dot1q_tunnel_host"].policy_types == frozenset({"dot1qTunnelHost"})
    assert INTERFACE_FAMILY_ADAPTERS["ethernet_trunk_host"].policy_types == frozenset({"trunkHost", "iosXeTrunkHost"})
    assert INTERFACE_FAMILY_ADAPTERS["port_channel_access"].policy_types == frozenset({"accessPoHost", "iosXeAccessPoHost"})
    assert INTERFACE_FAMILY_ADAPTERS["port_channel_trunk_host"].policy_types == frozenset({"trunkPoHost", "iosXeTrunkPoHost"})
    assert INTERFACE_FAMILY_ADAPTERS["port_channel_routed"].policy_types == frozenset({"l3Po", "iosXeL3PortChannel"})
    assert INTERFACE_FAMILY_ADAPTERS["subinterface_managed"].policy_types == frozenset({"subinterface", "iosXeSubinterface", "iosXeSubinterfaceShutNoshut"})
    assert INTERFACE_FAMILY_ADAPTERS["svi"].policy_types == frozenset({"svi", "iosXeSvi", "iosXeSviShutNoShut"})


def test_adapter_policy_sets_match_standalone_orchestrator_contracts() -> None:
    """Adapters with a managed-policy API cannot drift from their standalone orchestrator."""
    checked = set()
    for resource_type, adapter in INTERFACE_FAMILY_ADAPTERS.items():
        if not hasattr(adapter.orchestrator_class, "_managed_policy_types"):
            continue
        orchestrator = adapter.orchestrator_class.__new__(adapter.orchestrator_class)
        assert adapter.policy_types == frozenset(orchestrator._managed_policy_types())
        checked.add(resource_type)

    assert checked == {
        "ethernet_access",
        "ethernet_dot1q_tunnel_host",
        "ethernet_routed",
        "ethernet_trunk_host",
        "port_channel_access",
        "port_channel_dot1q_tunnel_host",
        "port_channel_routed",
        "port_channel_trunk_host",
        "subinterface_managed",
        "svi",
        "vpc_access",
        "vpc_dot1q_tunnel",
        "vpc_trunk_host",
    }


@pytest.mark.parametrize("resource_type", ["ethernet_access", "ethernet_trunk_host", "ethernet_routed"])
@pytest.mark.parametrize(
    ("mode", "expected_policy"),
    [
        ("trunk", {"policyType": "iosXeTrunkHost", "adminState": True, "allowedVlans": "none", "mtu": 1500}),
        ("routed", {"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500}),
    ],
)
def test_ethernet_adapters_build_the_ios_xe_reset_for_the_requested_mode(resource_type: str, mode: str, expected_policy: dict) -> None:
    """Every Ethernet family builds the same IOS-XE reset body for a mode: the switch role, not the module, picks the mode (issue #723)."""
    payload = INTERFACE_FAMILY_ADAPTERS[resource_type].orchestrator_class._xe_reset_payload("GigabitEthernet3", "SERIAL1", mode)

    assert payload["configData"]["mode"] == mode
    assert payload["configData"]["networkOS"]["networkOSType"] == "ios-xe"
    assert payload["configData"]["networkOS"]["policy"] == expected_policy


def test_registry_declares_generic_transition_delete_and_structural_safety_metadata() -> None:
    """Every adapter advertises its mutation strategy and structural dependency guards."""
    expected = {
        "ethernet_access": (InterfaceDeleteStrategy.NORMALIZE, False, False, True),
        "ethernet_dot1q_tunnel_host": (InterfaceDeleteStrategy.NORMALIZE, False, False, True),
        "ethernet_routed": (InterfaceDeleteStrategy.NORMALIZE, False, False, True),
        "ethernet_trunk_host": (InterfaceDeleteStrategy.NORMALIZE, False, False, True),
        "loopback": (InterfaceDeleteStrategy.REMOVE, False, False, False),
        "port_channel_access": (InterfaceDeleteStrategy.REMOVE, False, True, True),
        "port_channel_dot1q_tunnel_host": (InterfaceDeleteStrategy.REMOVE, False, True, True),
        "port_channel_routed": (InterfaceDeleteStrategy.REMOVE, False, True, True),
        "port_channel_trunk_host": (InterfaceDeleteStrategy.REMOVE, False, True, True),
        "subinterface_managed": (InterfaceDeleteStrategy.REMOVE, False, False, False),
        "subinterface_unmanaged": (InterfaceDeleteStrategy.REMOVE, False, False, False),
        "svi": (InterfaceDeleteStrategy.REMOVE, False, False, False),
        "vpc_access": (InterfaceDeleteStrategy.DELETE, True, True, False),
        "vpc_dot1q_tunnel": (InterfaceDeleteStrategy.DELETE, True, True, False),
        "vpc_trunk_host": (InterfaceDeleteStrategy.DELETE, True, True, False),
    }

    for resource_type, adapter in INTERFACE_FAMILY_ADAPTERS.items():
        delete_strategy, pair_consistency, owns_members, child_guard = expected[resource_type]
        assert adapter.transition_strategy is InterfaceTransitionStrategy.UPDATE
        assert adapter.transition_states == (frozenset() if resource_type == "loopback" else IMPLICIT_TRANSITION_STATES)
        assert adapter.delete_strategy is delete_strategy
        assert adapter.safety.requires_pair_consistency is pair_consistency
        assert adapter.safety.owns_physical_members is owns_members
        assert adapter.safety.guards_child_subinterfaces is child_guard
        assert adapter.supports_intra_family_policy_transitions is (resource_type in {"ethernet_routed", "subinterface_managed", "svi"})
        assert not hasattr(adapter, "policy_transition_sources")

    assert IMPLICIT_TRANSITION_STATES == frozenset({"merged", "replaced"})
    assert {adapter.delete_strategy for adapter in INTERFACE_FAMILY_ADAPTERS.values()} == {
        InterfaceDeleteStrategy.NORMALIZE,
        InterfaceDeleteStrategy.REMOVE,
        InterfaceDeleteStrategy.DELETE,
    }


def test_ethernet_adapter_accepts_the_grouped_standalone_input_contract() -> None:
    """The adapter expands interface_names before invoking the existing concrete model."""
    adapter = INTERFACE_FAMILY_ADAPTERS["ethernet_access"]

    proposed = adapter.validate_config(
        [
            {
                "switch_ip": "192.0.2.1",
                "interface_names": ["e1/1", "ETHERNET1/2"],
                "config_data": {"network_os": {"policy": {"access_vlan": 10}}},
            }
        ],
        "merged",
        3,
    )

    assert proposed.keys() == [("192.0.2.1", "Ethernet1/1"), ("192.0.2.1", "Ethernet1/2")]


def test_ethernet_adapter_rejects_misspelled_property_in_workflow_config() -> None:
    """Nested workflow config must reject typos as standalone argspecs do."""
    adapter = INTERFACE_FAMILY_ADAPTERS["ethernet_access"]

    with pytest.raises(InterfaceWorkflowValidationError, match="acess_vlan"):
        adapter.validate_config(
            [
                {
                    "switch_ip": "192.0.2.1",
                    "interface_names": ["Ethernet1/1"],
                    "config_data": {"network_os": {"policy": {"acess_vlan": 10}}},
                }
            ],
            "merged",
            0,
        )


@pytest.mark.parametrize(
    "resource_type,network_os_type,policy,expected_error",
    [
        ("ethernet_routed", "nx-os", {"ip": "198.51.100.5"}, "ip and prefix are required together"),
        ("ethernet_routed", "nx-os", {"prefix": 24}, "ip and prefix are required together"),
        ("ethernet_routed", "ios-xe", {"ip": "198.51.100.5"}, "ip and prefix are required together"),
        ("ethernet_routed", "nx-os", {"ip": "10.1.1.1/30", "prefix": "24.0"}, r"ip.*/30.*prefix.*24"),
        ("ethernet_routed", "ios-xe", {"ip": "10.1.1.1/30", "prefix": "24.0"}, r"ip.*/30.*prefix.*24"),
        ("port_channel_routed", "nx-os", {"ip": "198.51.100.5"}, "ip and prefix are required together"),
        ("port_channel_routed", "nx-os", {"ipv6": "2001:db8::1"}, "ipv6 and ipv6_prefix are required together"),
        ("port_channel_routed", "nx-os", {"ip": "10.1.1.1/30", "prefix": "24.0"}, r"ip.*/30.*prefix.*24"),
        ("port_channel_routed", "ios-xe", {"ip": "10.1.1.1/30", "prefix": "24.0"}, r"ip.*/30.*prefix.*24"),
    ],
)
def test_routed_adapters_reject_half_pairs_and_quoted_prefix_conflicts(resource_type: str, network_os_type: str, policy, expected_error: str) -> None:
    """Workflow config is validated with the config context, so the pair check and mask comparison fire on the nested policy (PR #636)."""
    adapter = INTERFACE_FAMILY_ADAPTERS[resource_type]
    interface_name = "Ethernet1/12" if resource_type == "ethernet_routed" else "Port-channel10"

    with pytest.raises(InterfaceWorkflowValidationError, match=expected_error):
        adapter.validate_config(
            [
                {
                    "switch_ip": "192.0.2.1",
                    "interface_name": interface_name,
                    "config_data": {"network_os": {"network_os_type": network_os_type, "policy": policy}},
                }
            ],
            "replaced",
            0,
        )


@pytest.mark.parametrize("resource_type", ["ethernet_routed", "port_channel_routed"])
def test_routed_adapters_reconcile_an_agreeing_quoted_prefix(resource_type: str) -> None:
    """A quoted-decimal prefix that agrees with the CIDR mask is normalized, not silently dropped (PR #636)."""
    adapter = INTERFACE_FAMILY_ADAPTERS[resource_type]
    interface_name = "Ethernet1/12" if resource_type == "ethernet_routed" else "Port-channel10"

    proposed = adapter.validate_config(
        [
            {
                "switch_ip": "192.0.2.1",
                "interface_name": interface_name,
                "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"ip": "10.1.1.1/30", "prefix": "30.0"}}},
            }
        ],
        "replaced",
        0,
    )

    policy = list(proposed)[0].config_data.network_os.policy
    assert policy.ip == "10.1.1.1"
    assert policy.prefix == 30


@pytest.mark.parametrize(
    "group,expected_error",
    [
        ({"switch_ip": "192.0.2.1"}, "interface_names is required"),
        ({"switch_ip": "192.0.2.1", "interface_names": None}, "interface_names.*must be a list"),
        ({"switch_ip": "192.0.2.1", "interface_names": "Ethernet1/1"}, "interface_names.*must be a list"),
    ],
)
def test_ethernet_overridden_rejects_ambiguous_grouped_input(group, expected_error: str) -> None:
    """Missing or malformed names cannot become an authoritative empty set."""
    adapter = INTERFACE_FAMILY_ADAPTERS["ethernet_access"]

    with pytest.raises(InterfaceWorkflowValidationError, match=expected_error):
        adapter.validate_config([group], "overridden", 0)

    explicit_empty = adapter.validate_config([{"switch_ip": "192.0.2.1", "interface_names": []}], "overridden", 0)
    assert list(explicit_empty) == []


@pytest.mark.parametrize(
    "resource_type",
    ["loopback", "port_channel_access", "port_channel_routed", "port_channel_trunk_host", "subinterface_managed", "svi"],
)
def test_ios_xe_overridden_discovery_guard_runs_in_read_only_planning(resource_type, monkeypatch) -> None:
    """A check-mode plan must not approve an override rejected by normal preflight."""
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"})
    orchestrator_class = INTERFACE_FAMILY_ADAPTERS[resource_type].orchestrator_class

    def reject_undiscovered(_self, _models):
        raise RuntimeError("IOS-XE removal is not discovered")

    monkeypatch.setattr(orchestrator_class, "_check_overridden_removals_discovered", reject_undiscovered)

    with pytest.raises(InterfaceWorkflowValidationError, match="IOS-XE removal is not discovered"):
        planner.plan([{"type": resource_type, "state": "overridden", "config": []}])


def test_overridden_discovery_preflight_keeps_unchanged_desired_interfaces() -> None:
    """The guard must not mistake a retained no-diff interface for a removal."""
    planner, _recorder = _planner()
    retained = object()
    observed = []
    orchestrator = SimpleNamespace(
        preflight_create=lambda _models: None,
        preflight_safety=lambda _models: None,
        preflight_upserts=lambda _models: None,
        _check_overridden_removals_discovered=observed.extend,
    )
    resource_plan = SimpleNamespace(
        resource_index=0,
        resource_type="svi",
        adapter=INTERFACE_FAMILY_ADAPTERS["svi"],
        state="overridden",
        orchestrator=orchestrator,
        proposed=[retained],
        operations=SimpleNamespace(creates=(), updates=(), deletes=()),
        transitions=(),
    )

    planner._run_preflights([resource_plan])

    assert observed == [retained]


@pytest.mark.parametrize(
    "config_data,missing",
    [
        ({"network_os": {"policy": {"ip": "198.51.100.10/32"}}}, "network_os_type"),
        ({"network_os": {"network_os_type": "nx-os", "policy": {"ip": "198.51.100.10/32"}}}, "policy_type"),
    ],
)
def test_workflow_loopback_rejects_implicit_discriminator_defaults(config_data, missing):
    adapter = INTERFACE_FAMILY_ADAPTERS["loopback"]
    config = [{"switch_ip": "192.0.2.1", "interface_name": "loopback10", "config_data": config_data}]

    with pytest.raises(InterfaceWorkflowValidationError, match=missing):
        adapter.validate_config(config, "merged", 0)

    assert len(adapter.validate_config([{"switch_ip": "192.0.2.1", "interface_name": "loopback10"}], "deleted", 0)) == 1


def test_ethernet_trunk_vlan_mapping_plan_retains_entries() -> None:
    """The aggregate path inherits the standalone atomic VLAN-mapping merge."""
    current = _wire_interface(
        "Ethernet1/44",
        "ethernet",
        "trunkHost",
        mode="trunk",
        vlanMapping=False,
    )
    planner, recorder = _planner(responses=[{"interfaces": [current]}])
    config = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/44"],
        "config_data": {
            "network_os": {
                "policy": {
                    "vlan_mapping": True,
                    "vlan_mapping_entries": [
                        {
                            "customer_inner_vlan_id": 3121,
                            "customer_vlan_id": ["3122-3123"],
                            "dot1q_tunnel": True,
                            "provider_vlan_id": 3120,
                        }
                    ],
                }
            }
        },
    }

    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "merged", "config": [config]}])

    assert plan.changed is True
    assert plan.mutation_count == 1
    policy = plan.to_dict()["resources"][0]["after"][0]["config_data"]["network_os"]["policy"]
    assert policy["vlan_mapping"] is True
    assert policy["vlan_mapping_entries"] == [
        {
            "customer_inner_vlan_id": 3121,
            "customer_vlan_id": ["3122-3123"],
            "dot1q_tunnel": True,
            "provider_vlan_id": 3120,
        }
    ]
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_check_mode_planning_rejects_platform_mismatch_before_any_write() -> None:
    """The read-only planner applies develop's platform guard to every planned aggregate write."""
    planner, recorder = _planner(responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE, "192.0.2.2": PlatformType.IOS_XE}

    with pytest.raises(InterfaceWorkflowValidationError, match=r"reports platformType 'ios-xe'.*network_os_type is 'nx-os'"):
        planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])

    assert len(recorder.calls) == 1
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_normal_execution_rechecks_platform_match_immediately_before_writes() -> None:
    """A platform change after planning fails before the executor can send a mutation."""
    planner, _recorder = _planner(responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.NX_OS, "192.0.2.2": PlatformType.NX_OS}
    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])
    planner.fabric_context._platform_map["192.0.2.1"] = PlatformType.IOS_XE

    execution = InterfaceWorkflowExecutor(snapshot=planner.snapshot).execute(plan)

    assert execution.failed is True
    assert execution.changed is False
    assert execution.mutation_requests == 0
    assert execution.deploy_requests == 0
    assert "reports platformType 'ios-xe'" in execution.message


def _versioned_rest_send_factory(version: str):
    """Return a planner `rest_send_factory` whose RestSend reports `version` as the controller release."""

    def factory(params: dict[str, Any]) -> RestSend:
        rest_send = RestSend(params)
        rest_send.controller_version = version
        return rest_send

    return factory


def _csr_loopback(switch_ip: str = "192.0.2.1", name: str = "loopback206") -> dict[str, Any]:
    return _loopback(switch_ip, name, network_os_type="ios-xe", policy_type="csrLoopback", policy={"ip": "10.100.206.1", "admin_state": True})


def test_check_mode_planning_refuses_csr_loopback_create_on_nd_431() -> None:
    """A dry run must report the csrLoopback refusal the normal run would hit (ND 4.3.1 rejects the policy, issue #632)."""
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    planner.rest_send_factory = _versioned_rest_send_factory("4.3.1.175")

    with pytest.raises(InterfaceWorkflowValidationError, match=r"csrLoopback.*loopback206 \(192\.0\.2\.1\)"):
        planner.plan([{"type": "loopback", "state": "merged", "config": [_csr_loopback()]}])

    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


@pytest.mark.parametrize(
    "state, error",
    [
        ("merged", r"Cannot change policy_type.*csrLoopback"),
        ("replaced", r"csrLoopback.*loopback206 \(192\.0\.2\.1\)"),
    ],
)
def test_check_mode_planning_refuses_transition_to_csr_loopback_on_nd_431(state: str, error: str) -> None:
    """Merged keeps policy immutability; a replaced transition reaches the ND 4.3.1 release guard."""
    current = _wire_loopback("loopback206", "iosXeLoopback", network_os_type="ios-xe", adminState=True, ip="10.100.206.1")
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    planner.rest_send_factory = _versioned_rest_send_factory("4.3.1.175")

    with pytest.raises(InterfaceWorkflowValidationError, match=error):
        planner.plan([{"type": "loopback", "state": state, "config": [_csr_loopback()]}])

    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_check_mode_planning_allows_csr_loopback_create_below_nd_431() -> None:
    """ND 4.2.1 accepts csrLoopback (lab-verified), so the release guard stays silent and the create is planned."""
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    planner.rest_send_factory = _versioned_rest_send_factory("4.2.1.10")

    plan = planner.plan([{"type": "loopback", "state": "merged", "config": [_csr_loopback()]}])

    assert plan.changed is True
    assert plan.mutation_count == 1
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


@pytest.mark.parametrize(
    ("resource_type", "config"),
    [
        (
            "ethernet_access",
            {
                "switch_ip": "192.0.2.1",
                "interface_names": ["GigabitEthernet3"],
                "config_data": {"network_os": {"network_os_type": "ios-xe", "policy": {"access_vlan": 10}}},
            },
        ),
        (
            "ethernet_trunk_host",
            {
                "switch_ip": "192.0.2.1",
                "interface_names": ["GigabitEthernet3"],
                "config_data": {"network_os": {"network_os_type": "ios-xe", "policy": {"allowed_vlans": "10-20"}}},
            },
        ),
        (
            "ethernet_routed",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "GigabitEthernet3",
                "config_data": {"network_os": {"network_os_type": "ios-xe", "policy": {"ip": "198.51.100.5", "prefix": 30}}},
            },
        ),
    ],
)
def test_all_ethernet_families_reject_ios_xe_fabric_link_writes(
    monkeypatch: pytest.MonkeyPatch,
    resource_type: str,
    config: dict[str, Any],
) -> None:
    """Access, trunk, and routed aggregate writes all consume the shared fabric-link guard."""
    current = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        description="fabric endpoint",
        ip="198.51.100.1",
        prefix=30,
    )
    current["configData"]["mode"] = "routed"
    current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE, "192.0.2.2": PlatformType.IOS_XE}
    link = {
        "linkId": "LINK-UUID-1",
        "configData": {"policyType": "ebgpVrfLite"},
        "srcSwitchName": "WAN1",
        "srcInterfaceName": "GigabitEthernet3",
        "dstSwitchName": "BORDER1",
        "dstInterfaceName": "Ethernet1/3",
    }
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: {("SERIAL1", "gigabitethernet3"): link})

    with pytest.raises(InterfaceWorkflowValidationError, match=r"endpoint of fabric link LINK-UUID-1"):
        planner.plan([{"type": resource_type, "state": "merged", "config": [config]}])


def test_adapter_validation_error_names_index_type_and_standalone_module() -> None:
    """Workflow validation keeps the authoritative standalone contract discoverable."""
    adapter = INTERFACE_FAMILY_ADAPTERS["loopback"]

    with pytest.raises(InterfaceWorkflowValidationError) as exc_info:
        adapter.validate_config([{"switch_ip": "192.0.2.1"}], "merged", 4)

    message = str(exc_info.value)
    assert "resources[4]" in message
    assert "loopback" in message
    assert "cisco.nd.nd_interface_loopback" in message


def test_two_family_plan_uses_one_inventory_get_per_union_switch() -> None:
    """Two families over two switches plan fully with exactly two interface GETs."""
    planner, recorder = _planner()

    plan = planner.plan(
        [
            {"type": "loopback", "state": "merged", "config": [_loopback("192.0.2.1")]},
            {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.2")]},
        ]
    )

    assert plan.changed is True
    assert plan.mutation_count == 2
    assert plan.target_switch_ids == ("SERIAL1", "SERIAL2")
    assert plan.request_stats["interface_inventory_gets"] == 2
    assert len(recorder.calls) == 2
    assert [resource.operations.mutation_count for resource in plan.resources] == [1, 1]


def test_any_overridden_group_expands_initial_scope_to_the_full_fabric() -> None:
    """Override preloads all fabric switches even when config names one switch."""
    switches = {"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2", "192.0.2.3": "SERIAL3"}
    planner, recorder = _planner(switches=switches)

    plan = planner.plan([{"type": "loopback", "state": "overridden", "config": [_loopback("192.0.2.1")]}])

    assert plan.target_switch_ids == ("SERIAL1", "SERIAL2", "SERIAL3")
    assert plan.request_stats["interface_inventory_gets"] == 3
    assert len(recorder.calls) == 3


def test_sibling_families_cannot_claim_the_same_switch_interface() -> None:
    """Access and trunk claims for one physical identity fail before writes."""
    planner, _recorder = _planner(responses=[{"interfaces": []}, {"interfaces": []}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]},
                {"type": "ethernet_trunk_host", "state": "merged", "config": [_ethernet("192.0.2.1", trunk=True)]},
            ]
        )

    assert "duplicate_ownership" in {conflict.code for conflict in exc_info.value.conflicts}
    assert exc_info.value.conflicts[0].resource_indices == (0, 1)


@pytest.mark.parametrize("write_state", ["merged", "replaced"])
@pytest.mark.parametrize("delete_first", [False, True])
def test_explicit_delete_conflicts_with_sibling_noop_desired_state(write_state: str, delete_first: bool) -> None:
    """An unchanged desired claim still conflicts with explicit removal."""
    current = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    planner, recorder = _planner(responses=[{"interfaces": [current]}])
    wanted = {"type": "ethernet_access", "state": write_state, "config": [_ethernet("192.0.2.1")]}
    removed = {
        "type": "ethernet_access",
        "state": "deleted",
        "config": [{"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]}],
    }
    resources = [removed, wanted] if delete_first else [wanted, removed]

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(resources)

    assert "delete_desired_collision" in {conflict.code for conflict in exc_info.value.conflicts}
    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_implicit_ethernet_transition_supports_merged_and_replaced(state: str) -> None:
    """A convertible host policy is implicitly replaced for both write states."""
    current = _wire_interface("Ethernet1/1", "ethernet", "trunkHost", description="configured trunk")
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    plan = planner.plan([{"type": "ethernet_access", "state": state, "config": [_ethernet("192.0.2.1")]}])

    resource = plan.resources[0]
    assert resource.operations.creates == ()
    assert resource.operations.updates == ()
    assert resource.operations.deletes == ()
    assert len(resource.transitions) == 1
    assert resource.transitions[0].from_policy_type == "trunkHost"
    assert resource.transitions[0].to_policy_type == "accessHost"
    assert plan.request_stats["interface_summary_gets"] == 1


def test_legacy_allow_policy_transition_key_is_rejected_before_inventory() -> None:
    """The removed opt-in key cannot silently survive through direct planner calls."""
    planner, recorder = _planner()

    with pytest.raises(InterfaceWorkflowValidationError, match=r"unsupported keys: allow_policy_transition"):
        planner.plan(
            [
                {
                    "type": "ethernet_access",
                    "state": "merged",
                    "allow_policy_transition": True,
                    "config": [_ethernet("192.0.2.1")],
                }
            ]
        )

    assert recorder.calls == []


@pytest.mark.parametrize(
    ("resource_type", "config", "interface_name", "interface_type"),
    [
        ("ethernet_access", _ethernet("192.0.2.1", "Ethernet1/10"), "Ethernet1/10", "ethernet"),
        ("ethernet_trunk_host", _ethernet("192.0.2.1", "Ethernet1/11", trunk=True), "Ethernet1/11", "ethernet"),
        ("loopback", _loopback("192.0.2.1", "loopback10"), "loopback10", "loopback"),
        ("port_channel_access", _port_channel("192.0.2.1", "port-channel10"), "port-channel10", "portChannel"),
        ("port_channel_dot1q_tunnel_host", _port_channel("192.0.2.1", "port-channel12"), "port-channel12", "portChannel"),
        ("port_channel_trunk_host", _port_channel("192.0.2.1", "port-channel11"), "port-channel11", "portChannel"),
        (
            "subinterface_managed",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "Ethernet1/3.10",
                "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
            },
            "Ethernet1/3.10",
            "subInterface",
        ),
        (
            "subinterface_unmanaged",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "Ethernet1/4.20",
                "config_data": {"network_os": {"policy": {}}},
            },
            "Ethernet1/4.20",
            "subInterface",
        ),
        (
            "svi",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "vlan100",
                "config_data": {"network_os": {"policy": {}}},
            },
            "vlan100",
            "svi",
        ),
    ],
)
def test_implicit_transition_is_generic_across_non_vpc_adapters(
    resource_type: str,
    config: dict[str, Any],
    interface_name: str,
    interface_type: str,
) -> None:
    """Every non-vPC adapter can replace an arbitrary same-structure policy."""
    current_policy_type = {
        "ethernet_access": "trunkHost",
        "ethernet_trunk_host": "accessHost",
    }.get(resource_type, f"foreign-{resource_type}")
    current = _wire_interface(
        interface_name,
        interface_type,
        current_policy_type,
        **({"description": "configured trunk"} if resource_type == "ethernet_access" else {}),
    )
    inventory = [current]
    if resource_type.startswith("subinterface_"):
        parent_name = interface_name.rsplit(".", 1)[0]
        inventory.append(_wire_interface(parent_name, "ethernet", "routedHost", mode="routed", oper_mode="routed"))
    planner, _recorder = _planner(
        responses=[{"interfaces": inventory}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    plan = planner.plan([{"type": resource_type, "state": "merged", "config": [config]}])

    resource = plan.resources[0]
    if resource_type == "loopback":
        # Loopback upserts use the standalone family plan, including discovered
        # or foreign-policy rows outside its managed collection.
        assert resource.transitions == ()
        assert len(resource.operations.creates) == 1
        assert plan.request_stats["interface_summary_gets"] == 0
    else:
        assert len(resource.transitions) == 1
        assert resource.operations.creates == ()
        assert resource.transitions[0].to_policy_type in resource.adapter.policy_types


def test_svi_transition_accepts_switch_virtual_interface_summary_alias() -> None:
    """The interfacesSummary SVI spelling is canonicalized to the raw-record structure."""
    current = _wire_interface("vlan100", "switchVirtualInterface", "foreignSviPolicy")
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1", interfaceType="switchVirtualInterface")]}},
    )
    config = {
        "switch_ip": "192.0.2.1",
        "interface_name": "vlan100",
        "config_data": {"network_os": {"policy": {}}},
    }

    plan = planner.plan([{"type": "svi", "state": "merged", "config": [config]}])

    assert len(plan.resources[0].transitions) == 1
    assert plan.request_stats["interface_summary_gets"] == 1


@pytest.mark.parametrize(
    ("current_policy_type", "current_policy", "desired_policy_type", "desired_policy"),
    [
        (
            "iosXeSvi",
            {"adminState": True, "ip": "198.51.100.1", "prefix": 24},
            "iosXeSviShutNoShut",
            {"admin_state": False},
        ),
        (
            "iosXeSviShutNoShut",
            {"adminState": False},
            "iosXeSvi",
            {"admin_state": True, "ip": "198.51.100.1", "prefix": 24},
        ),
    ],
)
def test_ios_xe_svi_full_and_admin_variants_transition_in_both_directions(
    current_policy_type: str,
    current_policy: dict[str, Any],
    desired_policy_type: str,
    desired_policy: dict[str, Any],
) -> None:
    """The final IOS-XE SVI union is executable, not merely listed in the registry."""
    current = _wire_interface(
        "vlan100",
        "svi",
        current_policy_type,
        network_os_type="ios-xe",
        mode="managed",
        **current_policy,
    )
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    desired = {
        "switch_ip": "192.0.2.1",
        "interface_name": "vlan100",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {"policy_type": desired_policy_type, **desired_policy},
            }
        },
    }

    plan = planner.plan([{"type": "svi", "state": "merged", "config": [desired]}])

    transition = plan.resources[0].transitions[0]
    assert transition.from_policy_type == current_policy_type
    assert transition.to_policy_type == desired_policy_type


@pytest.mark.parametrize(
    ("current_policy_type", "current_policy", "desired_policy_type", "desired_policy"),
    [
        (
            "iosXeSubinterface",
            {"adminState": True, "vlanId": 10, "ip": "198.51.100.5", "prefix": 30},
            "iosXeSubinterfaceShutNoshut",
            {"admin_state": False},
        ),
        (
            "iosXeSubinterfaceShutNoshut",
            {"adminState": False},
            "iosXeSubinterface",
            {"admin_state": True, "vlan_id": 10, "ip": "198.51.100.5", "prefix": 30},
        ),
    ],
)
def test_ios_xe_managed_subinterface_full_and_admin_variants_transition_in_both_directions(
    current_policy_type: str,
    current_policy: dict[str, Any],
    desired_policy_type: str,
    desired_policy: dict[str, Any],
) -> None:
    """Both final IOS-XE managed-subinterface policies honor the routed-parent contract."""
    parent = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        network_os_type="ios-xe",
        mode="routed",
        oper_mode="routed",
    )
    current = _wire_interface(
        "GigabitEthernet3.10",
        "subInterface",
        current_policy_type,
        network_os_type="ios-xe",
        mode="managed",
        **current_policy,
    )
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [parent, current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    desired = {
        "switch_ip": "192.0.2.1",
        "interface_name": "GigabitEthernet3.10",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {"policy_type": desired_policy_type, **desired_policy},
            }
        },
    }

    plan = planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [desired]}])

    transition = plan.resources[0].transitions[0]
    assert transition.from_policy_type == current_policy_type
    assert transition.to_policy_type == desired_policy_type


@pytest.mark.parametrize(("resource_type", "trunk"), [("vpc_access", False), ("vpc_dot1q_tunnel", False), ("vpc_trunk_host", True)])
def test_implicit_transition_requires_and_accepts_a_consistent_vpc_pair(resource_type: str, trunk: bool) -> None:
    """Every vPC adapter requires equivalent records and safety rows on both peers."""
    primary = _wire_interface("vpc10", "vpc", "foreignVpcPolicy")
    peer = _wire_interface("vpc10", "vpc", "foreignVpcPolicy")
    pairs = {"192.0.2.1": ("192.0.2.1", "192.0.2.2")}
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(primary, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(peer, "SERIAL2")]},
        },
        vpc_pairs=pairs,
    )
    planner.rest_send_factory = _versioned_rest_send_factory("4.3.1.175")

    plan = planner.plan([{"type": resource_type, "state": "merged", "config": [_vpc("192.0.2.1", trunk=trunk)]}])

    transition = plan.resources[0].transitions[0]
    assert len(transition.current_records) == 2
    assert plan.request_stats["interface_summary_gets"] == 2


def test_vpc_pair_fingerprint_accepts_identical_asymmetric_peer_fields() -> None:
    """Defensively accept identical peer-field orientation; no wire observation is claimed."""
    primary = _wire_interface(
        "vpc10",
        "vpc",
        "foreignVpcPolicy",
        peerSwitchId="SERIAL2",
        peer1MemberPorts=["Ethernet1/1", "Ethernet1/3"],
        peer2MemberPorts=["Ethernet1/2", "Ethernet1/4"],
    )
    peer = _wire_interface(
        "vpc10",
        "vpc",
        "foreignVpcPolicy",
        peerSwitchId="SERIAL1",
        peer1MemberPorts=["ethernet1/3", "ETHERNET1/1"],
        peer2MemberPorts=["ethernet1/4", "ETHERNET1/2"],
    )
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(primary, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(peer, "SERIAL2")]},
        },
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    plan = planner.plan(
        [
            {
                "type": "vpc_access",
                "state": "merged",
                "config": [
                    _vpc(
                        "192.0.2.1",
                        peer1_members=["Ethernet1/1", "Ethernet1/3"],
                        peer2_members=["Ethernet1/2", "Ethernet1/4"],
                    )
                ],
            }
        ]
    )

    assert len(plan.resources[0].transitions) == 1


def test_summary_inventory_is_lazy_and_shared_for_two_transitions_on_one_switch() -> None:
    """Two foreign policies on one switch add one summary GET, never one per interface."""
    first = _wire_interface("Ethernet1/10", "ethernet", "routedHost")
    second = _wire_interface("Ethernet1/11", "ethernet", "dot1qTunnelHost")
    planner, recorder = _planner(
        responses=[{"interfaces": [first, second]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(first, "SERIAL1"), _summary_row(second, "SERIAL1")]}},
    )
    config = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/10", "Ethernet1/11"],
        "config_data": {"network_os": {"policy": {"access_vlan": 10}}},
    }

    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [config]}])

    assert len(plan.resources[0].transitions) == 2
    assert plan.request_stats["interface_inventory_gets"] == 1
    assert plan.request_stats["interface_summary_gets"] == 1
    assert len(recorder.calls) == 2


def test_default_trunk_host_keeps_bulk_create_path_without_summary_get() -> None:
    """An unconfigured physical default remains an ordinary batched create candidate."""
    current = _wire_interface("Ethernet1/1", "ethernet", "trunkHost")
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])

    resource = plan.resources[0]
    assert resource.transitions == ()
    assert len(resource.operations.creates) == 1
    assert plan.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 1


def test_same_name_different_interface_type_is_a_structural_collision() -> None:
    """A same-name object of another structural kind is never treated as create or transition."""
    current = _wire_interface("Ethernet1/1", "svi", "svi")
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])

    assert {conflict.code for conflict in exc_info.value.conflicts} == {"structural_type_collision"}
    assert len(recorder.calls) == 1


@pytest.mark.parametrize("pending_command,accepted", [("no interface ethernet1/1.10\nconfigure terminal\n", True), ("no interface ethernet1/1.11\n", False)])
def test_deleted_subinterface_accepts_only_exact_preview_proven_tombstone(monkeypatch, pending_command: str, accepted: bool) -> None:
    """ND's retyped interface_delete echo must never mask an unrelated structural collision."""

    parent = _wire_interface("Ethernet1/1", "ethernet", "routedHost", mode="routed")
    tombstone = {
        "interfaceName": "Ethernet1/1.10",
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"networkOS": {"policy": {"policyType": "userDefined", "templateName": "interface_delete"}}},
    }
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "Ethernet1/1.10",
                "switchId": "SERIAL1",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": "interface Ethernet1/1.10\n  encapsulation dot1q 10\n", "lines": 2},
                    {"configType": "pending", "config": pending_command, "lines": len(pending_command.splitlines())},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [parent, tombstone]}])
    request = [{"type": "subinterface_managed", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "Ethernet1/1.10"}]}]

    if not accepted:
        with pytest.raises(InterfaceWorkflowConflictError, match="structural interfaceType"):
            planner.plan(request)
        return
    plan = planner.plan(request)
    assert not plan.changed
    assert plan.staged_delete_targets == (("Ethernet1/1.10", "SERIAL1"),)


@pytest.mark.parametrize(
    "family,name,interface_type,pending_command",
    [
        ("svi", "vlan3901", "svi", "no interface vlan3901\nno vlan 3901\nconfigure terminal\n"),
        ("loopback", "loopback901", "loopback", "no interface loopback901\nconfigure terminal\n"),
        ("port_channel_routed", "port-channel921", "portChannel", "no interface port-channel921\nconfigure terminal\n"),
        ("port_channel_dot1q_tunnel_host", "port-channel922", "portChannel", "no interface port-channel922\nconfigure terminal\n"),
    ],
)
def test_deleted_logical_tombstone_replays_only_exact_pending_removal(monkeypatch, family, name, interface_type, pending_command) -> None:
    """An ND deletion tombstone must not become a foreign-policy conflict."""

    tombstone = _wire_interface(name, interface_type, "userDefined", templateName="interface_delete")
    tombstone["switchId"] = "SERIAL1"
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": name,
                "switchId": "SERIAL1",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": f"interface {name}\n", "lines": 1},
                    {"configType": "pending", "config": pending_command, "lines": len(pending_command.splitlines())},
                ],
            }
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone]}])

    plan = planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": name}]}])

    assert not plan.changed
    assert plan.staged_delete_targets == ((name, "SERIAL1"),)
    preview["configurationDiffs"][0]["combinedConfigs"][1]["config"] += "interface ethernet1/99\nshutdown\n"
    assert not planner._staged_logical_delete_echo(
        plan.resources[0], next(iter(plan.resources[0].proposed)), (("SERIAL1", tombstone),), planner._inventory(), set()
    )


def test_deleted_port_channel_tombstone_rejects_unrequested_member_reset(monkeypatch) -> None:
    """A cross-parent member reset is safe only when both parents are requested."""

    first = _wire_interface("port-channel901", "portChannel", "userDefined", templateName="interface_delete")
    second = _wire_interface("port-channel911", "portChannel", "userDefined", templateName="interface_delete")
    first["switchId"] = second["switchId"] = "SERIAL1"
    first_member = _wire_interface("Ethernet1/46", "ethernet", "accessHost")
    second_member = _wire_interface("Ethernet1/49", "ethernet", "trunkHost")
    first_member["operData"] = {"portChannelId": 901}
    second_member["operData"] = {"portChannelId": 911}

    def preview(_orchestrator, payload):
        name = payload["interfaces"][0]["interfaceName"]
        commands = f"no interface {name}\n"
        running = f"interface {name}\n"
        if name == "port-channel901":
            commands += "interface ethernet1/46\nno channel-group 901 force mode active\n"
            commands += "interface ethernet1/49\nno channel-group 911 force mode active\n"
        else:
            running += "interface ethernet1/49\nchannel-group 911 mode active\n"
        return {
            "configurationDiffs": [
                {
                    "interfaceName": name,
                    "switchId": "SERIAL1",
                    "status": "success",
                    "combinedConfigs": [
                        {"configType": "running", "config": running, "lines": len(running.splitlines())},
                        {"configType": "pending", "config": commands, "lines": len(commands.splitlines())},
                    ],
                }
            ]
        }

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", preview)
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [first, second, first_member, second_member]}],
    )
    plan = planner.plan(
        [
            {"type": "port_channel_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel901"}]},
            {"type": "port_channel_trunk_host", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel911"}]},
        ]
    )

    assert not plan.changed
    assert set(plan.staged_delete_targets) == {("port-channel901", "SERIAL1"), ("port-channel911", "SERIAL1")}
    assert not planner._staged_logical_delete_echo(
        plan.resources[0], next(iter(plan.resources[0].proposed)), (("SERIAL1", first),), planner._inventory(), {("SERIAL1", "901")}
    )


def test_deleted_port_channel_tombstone_proves_cross_parent_member_after_operational_id_clears(monkeypatch) -> None:
    """Both requested parents can prove their own members when ND clears operData early."""

    first = _wire_interface("port-channel901", "portChannel", "userDefined", templateName="interface_delete")
    second = _wire_interface("port-channel911", "portChannel", "userDefined", templateName="interface_delete")
    first["switchId"] = second["switchId"] = "SERIAL1"
    first_member = _wire_interface("Ethernet1/46", "ethernet", "accessHost")
    second_member = _wire_interface("Ethernet1/49", "ethernet", "trunkHost")
    first_member["operData"] = second_member["operData"] = {"portChannelId": -1}
    other_group = {"value": "911"}

    def preview(_orchestrator, payload):
        name = payload["interfaces"][0]["interfaceName"]
        own_member = "ethernet1/46" if name == "port-channel901" else "ethernet1/49"
        own_group = "901" if name == "port-channel901" else other_group["value"]
        pending = (
            f"no interface {name}\n"
            "interface ethernet1/46\nno channel-group 901 force mode active\n"
            "interface ethernet1/49\nno channel-group 911 force mode active\n"
        )
        return {
            "configurationDiffs": [
                {
                    "interfaceName": name,
                    "switchId": "SERIAL1",
                    "status": "success",
                    "combinedConfigs": [
                        {"configType": "running", "config": f"interface {name}\ninterface {own_member}\nchannel-group {own_group} mode active\n"},
                        {"configType": "pending", "config": pending, "lines": len(pending.splitlines())},
                    ],
                }
            ]
        }

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", preview)
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [first, second, first_member, second_member]}],
    )
    plan = planner.plan(
        [
            {"type": "port_channel_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel901"}]},
            {"type": "port_channel_trunk_host", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel911"}]},
        ]
    )
    assert not plan.changed
    assert set(plan.staged_delete_targets) == {("port-channel901", "SERIAL1"), ("port-channel911", "SERIAL1")}

    other_group["value"] = "999"
    planner._staged_parent_member_cache.clear()
    assert not planner._staged_logical_delete_echo(
        plan.resources[0],
        next(iter(plan.resources[0].proposed)),
        (("SERIAL1", first),),
        planner._inventory(),
        {("SERIAL1", "901"), ("SERIAL1", "911")},
    )


def test_deleted_port_channel_tombstone_requires_cross_parent_even_with_operational_id(monkeypatch) -> None:
    """A requested Po ID does not prove another parent's staged removal."""

    tombstone = _wire_interface("port-channel901", "portChannel", "userDefined", templateName="interface_delete")
    tombstone["switchId"] = "SERIAL1"
    foreign_member = _wire_interface("Ethernet1/49", "ethernet", "trunkHost")
    foreign_member["switchId"] = "SERIAL1"
    foreign_member["operData"] = {"portChannelId": 911}
    pending = {"value": "no interface port-channel901\n"}

    def preview(_orchestrator, payload):
        name = payload["interfaces"][0]["interfaceName"]
        return {
            "configurationDiffs": [
                {
                    "interfaceName": name,
                    "switchId": "SERIAL1",
                    "status": "success",
                    "combinedConfigs": [
                        {"configType": "running", "config": f"interface {name}\n", "lines": 1},
                        {"configType": "pending", "config": pending["value"], "lines": len(pending["value"].splitlines())},
                    ],
                }
            ]
        }

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone, foreign_member]}])
    plan = planner.plan([{"type": "port_channel_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel901"}]}])
    pending["value"] = "no interface port-channel901\ninterface ethernet1/49\nno channel-group 911 force mode active\n"

    assert not planner._staged_logical_delete_echo(
        plan.resources[0],
        next(iter(plan.resources[0].proposed)),
        (("SERIAL1", tombstone),),
        planner._inventory(),
        {("SERIAL1", "901"), ("SERIAL1", "911")},
    )


def test_deleted_port_channel_tombstone_uses_exact_running_cli_when_operational_membership_lags(monkeypatch) -> None:
    """A staged delete may clear operData before the switch applies its member detach."""

    tombstone = _wire_interface("port-channel901", "portChannel", "userDefined", templateName="interface_delete")
    tombstone["switchId"] = "SERIAL1"
    member = _wire_interface("Ethernet1/46", "ethernet", "trunkHost")
    member["operData"] = {"portChannelId": -1}
    pending = (
        "no interface port-channel901\n"
        "interface ethernet1/46\n"
        "no channel-group 901 force mode active\n"
        "cdp enable\n"
        "no lacp port-priority 4096\n"
        "no speed 1000\n"
        "no duplex full\n"
        "no spanning-tree bpdufilter disable\n"
        "no switchport monitor\n"
        "no load-interval counter 1 60\n"
        "interface ethernet1/46\n"
        "switchport\n"
        "switchport mode trunk\n"
        "switchport trunk allowed vlan none\n"
        "mtu 9216\n"
        "spanning-tree port type edge trunk\n"
        "no shutdown\n"
        "configure terminal\n"
    )
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel901",
                "switchId": "SERIAL1",
                "status": "success",
                "combinedConfigs": [
                    {
                        "configType": "running",
                        "config": "interface port-channel901\ninterface Ethernet1/46\nchannel-group 901 mode active\n",
                        "lines": 3,
                    },
                    {"configType": "pending", "config": pending, "lines": len(pending.splitlines())},
                ],
            }
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone, member]}])

    plan = planner.plan([{"type": "port_channel_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel901"}]}])

    assert not plan.changed
    assert plan.staged_delete_targets == (("port-channel901", "SERIAL1"),)
    executor = InterfaceWorkflowExecutor(snapshot=planner.snapshot, deploy=True)
    executor._prepare_port_channel_deploy_context(plan, plan.staged_delete_targets)
    source = plan.resources[0].orchestrator
    assert source._pending_preview_derived_discovery == {("port-channel901", "SERIAL1")}
    source._discover_pending_preview_derived_identities(list(plan.staged_delete_targets))
    assert source._deploy_derived_identities[("port-channel901", "SERIAL1")] == {("ethernet1/46", "SERIAL1")}
    preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] = "interface port-channel901\ninterface Ethernet1/46\nchannel-group 999 mode active\n"
    assert not planner._staged_logical_delete_echo(
        plan.resources[0], next(iter(plan.resources[0].proposed)), (("SERIAL1", tombstone),), planner._inventory(), {("SERIAL1", "901")}
    )


@pytest.mark.parametrize(
    ("resource_type", "config", "interface_name", "interface_type", "current_policy_type"),
    [
        (
            "ethernet_access",
            {"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]},
            "Ethernet1/1",
            "ethernet",
            "dot1qTunnelHost",
        ),
        (
            "ethernet_routed",
            {"switch_ip": "192.0.2.1", "interface_name": "Ethernet1/3"},
            "Ethernet1/3",
            "ethernet",
            "accessHost",
        ),
        (
            "ethernet_trunk_host",
            {"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/2"]},
            "Ethernet1/2",
            "ethernet",
            "dot1qTunnelHost",
        ),
        (
            "loopback",
            {"switch_ip": "192.0.2.1", "interface_name": "loopback10"},
            "loopback10",
            "loopback",
            "foreignDeletablePolicy",
        ),
        (
            "port_channel_access",
            {"switch_ip": "192.0.2.1", "interface_name": "port-channel10"},
            "port-channel10",
            "portChannel",
            "foreignDeletablePolicy",
        ),
        (
            "port_channel_trunk_host",
            {"switch_ip": "192.0.2.1", "interface_name": "port-channel11"},
            "port-channel11",
            "portChannel",
            "foreignDeletablePolicy",
        ),
        (
            "subinterface_managed",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "Ethernet1/3.10",
            },
            "Ethernet1/3.10",
            "subInterface",
            "foreignDeletablePolicy",
        ),
        (
            "subinterface_unmanaged",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "Ethernet1/4.20",
            },
            "Ethernet1/4.20",
            "subInterface",
            "foreignDeletablePolicy",
        ),
        (
            "svi",
            {
                "switch_ip": "192.0.2.1",
                "interface_name": "vlan100",
            },
            "vlan100",
            "svi",
            "foreignDeletablePolicy",
        ),
    ],
)
def test_deleted_is_policy_independent_within_the_selected_structure(
    resource_type: str,
    config: dict[str, Any],
    interface_name: str,
    interface_type: str,
    current_policy_type: str,
) -> None:
    """Explicit deleted targets a safe cross-family policy and uses the destination adapter's delete path."""
    current = _wire_interface(interface_name, interface_type, current_policy_type)
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    plan = planner.plan([{"type": resource_type, "state": "deleted", "config": [config]}])

    resource = plan.resources[0]
    assert resource.transitions == ()
    assert len(resource.operations.deletes) == 1
    assert resource.mutation_count == 1


@pytest.mark.parametrize(
    ("resource_type", "policy_type", "mode", "policy"),
    [
        ("port_channel_access", "iosXeAccessPoHost", "access", {"accessVlan": 10, "ports": ["GigabitEthernet1/0/11"]}),
        ("port_channel_trunk_host", "iosXeTrunkPoHost", "trunk", {"allowedVlans": "none", "ports": ["GigabitEthernet1/0/11"]}),
        ("port_channel_routed", "iosXeL3PortChannel", "routed", {"ip": "198.51.100.1", "prefix": 30, "ports": ["GigabitEthernet1/0/11"]}),
    ],
)
def test_deleted_ios_xe_port_channel_uses_existing_model_for_canonical_remove(
    resource_type: str,
    policy_type: str,
    mode: str,
    policy: dict[str, Any],
) -> None:
    """An identifier-only workflow delete retains controller-derived platform and member context."""
    current = _wire_interface(
        "port-channel121",
        "portChannel",
        policy_type,
        network_os_type="ios-xe",
        mode=mode,
        **policy,
    )
    current["operData"] = {"operationalStatus": "down", "portChannelId": -1}
    planner, _recorder = _planner(responses=[{"interfaces": [current]}])
    config = {"switch_ip": "192.0.2.1", "interface_name": "port-channel121"}

    plan = planner.plan([{"type": resource_type, "state": "deleted", "config": [config]}])

    resource = plan.resources[0]
    assert len(resource.operations.deletes) == 1
    delete_model = resource.operations.deletes[0]
    assert delete_model.config_data.network_os.network_os_type == "ios-xe"
    assert delete_model.config_data.network_os.policy.ports == ["GigabitEthernet1/0/11"]
    assert resource.orchestrator._delete_side_name(delete_model) == "Port-channel121"


def test_deleted_ios_xe_foreign_port_channel_uses_observed_platform_proxy() -> None:
    """A cross-policy delete also uses canonical IOS-XE removal without trusting an input hint."""
    current = _wire_interface(
        "port-channel121",
        "portChannel",
        "foreignDeletablePolicy",
        network_os_type="ios-xe",
        mode="trunk",
    )
    current["operData"] = {"operationalStatus": "down", "portChannelId": -1}
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    config = {"switch_ip": "192.0.2.1", "interface_name": "port-channel121"}

    plan = planner.plan([{"type": "port_channel_trunk_host", "state": "deleted", "config": [config]}])

    resource = plan.resources[0]
    assert len(resource.operations.deletes) == 1
    delete_model = resource.operations.deletes[0]
    assert delete_model.config_data.network_os.network_os_type == "ios-xe"
    assert resource.orchestrator._delete_side_name(delete_model) == "Port-channel121"


def test_deleted_nx_os_port_channel_retains_lowercase_remove_identity() -> None:
    """The IOS-XE workaround must not change NX-OS explicit-delete behavior."""
    current = _wire_interface("port-channel121", "portChannel", "trunkPoHost", mode="trunk", ports=["Ethernet1/1"])
    planner, _recorder = _planner(responses=[{"interfaces": [current]}])
    config = {"switch_ip": "192.0.2.1", "interface_name": "port-channel121"}

    plan = planner.plan([{"type": "port_channel_trunk_host", "state": "deleted", "config": [config]}])

    delete_model = plan.resources[0].operations.deletes[0]
    assert delete_model.config_data is None
    assert plan.resources[0].orchestrator._delete_side_name(delete_model) == "port-channel121"


def test_deleted_rejects_fabric_owned_ethernet_policy_before_writes() -> None:
    """Explicit physical delete cannot normalize a fabric link carrying a system-owned policy."""
    current = _wire_interface("Ethernet1/1", "ethernet", "numbered", ip="198.51.100.1", prefix=30)
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    with pytest.raises(InterfaceWorkflowValidationError, match=r"system policy 'numbered'"):
        planner.plan([{"type": "ethernet_access", "state": "deleted", "config": [_ethernet("192.0.2.1")]}])

    assert len(recorder.calls) == 2


@pytest.mark.parametrize(
    "inventory",
    [
        [],
        [_wire_interface("Ethernet1/1", "ethernet", "trunkHost")],
    ],
)
def test_deleted_absent_or_default_ethernet_is_idempotent_without_summary(inventory: list[dict[str, Any]]) -> None:
    """Deleting an absent or already-normalized physical interface is a no-op."""
    planner, recorder = _planner(responses=[{"interfaces": inventory}])

    plan = planner.plan([{"type": "ethernet_access", "state": "deleted", "config": [_ethernet("192.0.2.1")]}])

    assert plan.changed is False
    assert plan.mutation_count == 0
    assert plan.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 1


@pytest.mark.parametrize(
    ("role", "mode", "policy"),
    [
        (
            "leaf",
            "access",
            dict(
                policyType="accessHost",
                adminState=True,
                bpduFilter="default",
                bpduGuard="enable",
                linkType="auto",
                mtu="jumbo",
                netflow=False,
                portTypeEdgeTrunk=True,
                speed="auto",
            ),
        ),
        (
            "tor",
            "access",
            dict(
                policyType="accessHost",
                adminState=True,
                bpduFilter="default",
                bpduGuard="enable",
                linkType="auto",
                mtu="jumbo",
                netflow=False,
                portTypeEdgeTrunk=True,
                speed="auto",
            ),
        ),
        ("spine", "routed", dict(policyType="routedHost", adminState=True, mtu=9216, netflow=False, speed="auto")),
        ("border", "routed", dict(policyType="routedHost", adminState=True, mtu=9216, netflow=False, speed="auto")),
        ("borderGateway", "routed", dict(policyType="routedHost", adminState=True, mtu=9216, netflow=False, speed="auto")),
    ],
)
@pytest.mark.parametrize("fabric_type", ["aimlVxlanEbgp", "aimlVxlanIbgp"])
@pytest.mark.parametrize(("sync_status", "pending_lines"), [("outOfSync", 0), ("inSync", 3)])
def test_deleted_ai_vxlan_default_uses_verified_role_and_plans_preview_replay(
    monkeypatch, fabric_type, role, mode, policy, sync_status, pending_lines
) -> None:
    """An exact AI default requires replay proof without planning a repeat write."""
    interface = {
        "interfaceName": "Ethernet1/1",
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": policy}},
        "operData": {"portChannelId": -1},
    }
    planner, recorder = _planner(responses=[{"interfaces": [interface]}])
    context = planner.fabric_context
    context._switch_records_by_id = {
        "SERIAL1": {
            "switchId": "SERIAL1",
            "fabricManagementIp": "192.0.2.1",
            "fabricName": "fabric_1",
            "fabricType": fabric_type,
            "switchRole": role,
            "additionalData": {"platformType": "nx-os", "configSyncStatus": sync_status},
        }
    }
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216, "fabricMtu": 9216}}
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self, **_kwargs: {})
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "deleted", "config": [_ethernet("192.0.2.1", trunk=True)]}])

    assert not plan.changed
    assert plan.ai_ebgp_reset_replays == (("Ethernet1/1", "SERIAL1"),)
    assert plan.staged_delete_targets == ()
    assert [model.interface_name for model in plan.resources[0].deploy_only_deletes] == ["Ethernet1/1"]
    assert len(recorder.calls) == 1

    def preview(_orchestrator, payload):
        assert payload == {"interfaces": [{"interfaceName": "Ethernet1/1", "switchId": "SERIAL1"}]}
        return {
            "configurationDiffs": [
                {
                    "interfaceName": "Ethernet1/1",
                    "switchId": "SERIAL1",
                    "status": "success",
                    "combinedConfigs": [{"configType": "pending", "lines": pending_lines}],
                }
            ]
        }

    monkeypatch.setattr(EthernetBaseOrchestrator, "_preview_interfaces", preview)
    expected_targets = plan.ai_ebgp_reset_replays if pending_lines else ()
    assert InterfaceWorkflowCoordinator._pending_deployment_targets(plan) == expected_targets


@pytest.mark.parametrize(
    ("policy_type", "mode", "role"),
    [("iosXeRoutedHost", "routed", "coreRouter"), ("iosXeTrunkHost", "trunk", "leaf")],
)
def test_deleted_ios_xe_default_is_idempotent_without_platform_reset_or_summary(
    monkeypatch: pytest.MonkeyPatch, policy_type: str, mode: str, role: str
) -> None:
    """A defaults-only IOS-XE physical port at its switch-role default is already at its platform reset target (issue #723)."""
    current = _wire_interface("GigabitEthernet3", "ethernet", policy_type, adminState=True, speed="auto")
    current["configData"]["mode"] = mode
    current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, recorder = _planner(responses=[{"interfaces": [current]}])
    planner.fabric_context._switch_records_by_id = {"SERIAL1": {"switchId": "SERIAL1", "switchRole": role}}
    # The port is still a deploy-only candidate, so the delete preflight consults the fabric links for it (issue #723).
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: {})
    config = {"switch_ip": "192.0.2.1", "interface_names": ["GigabitEthernet3"]}

    plan = planner.plan([{"type": "ethernet_access", "state": "deleted", "config": [config]}])

    assert plan.changed is False
    assert plan.mutation_count == 0
    assert [model.interface_name for model in plan.resources[0].deploy_only_deletes] == ["GigabitEthernet3"]
    assert plan.auxiliary_orchestrators == ()
    assert plan.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 1


def test_deleted_ios_xe_configured_port_uses_same_family_platform_reset_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cross-policy IOS-XE delete keeps one logical item and selects the requested family's reset implementation."""
    current = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        ip="198.51.100.1",
        prefix=30,
    )
    current["configData"]["mode"] = "routed"
    current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    monkeypatch.setattr(EthernetAccessInterfaceOrchestrator, "_fabric_link_endpoints", lambda _self: {})
    config = {"switch_ip": "192.0.2.1", "interface_names": ["GigabitEthernet3"]}

    plan = planner.plan([{"type": "ethernet_access", "state": "deleted", "config": [config]}])

    resource = plan.resources[0]
    assert len(resource.operations.deletes) == 1
    assert len(resource.platform_deletes) == 1
    proxy = resource.platform_deletes[0]
    assert proxy.get_identifier_value() == ("192.0.2.1", "GigabitEthernet3")
    assert proxy.config_data.network_os.network_os_type == "ios-xe"
    assert proxy.config_data.mode == "access"
    assert isinstance(resource.orchestrator, EthernetAccessInterfaceOrchestrator)
    assert plan.auxiliary_orchestrators == ()
    assert plan.request_stats["interface_inventory_gets"] == 1
    assert plan.request_stats["interface_summary_gets"] == 1
    assert len(recorder.calls) == 2


def test_direct_routed_ios_xe_delete_refuses_a_fabric_link_endpoint_during_planning(monkeypatch: pytest.MonkeyPatch) -> None:
    """A direct routed delete fails closed on an IOS-XE fabric-link endpoint before any mutation can run."""
    current = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        description="fabric-owned endpoint",
        ip="198.51.100.1",
        prefix=30,
    )
    current["configData"]["mode"] = "routed"
    current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    link_calls: list[tuple[str, str]] = []

    def links_request(_orchestrator, *, path, verb, **_kwargs):
        link_calls.append((getattr(verb, "value", verb), path))
        return {
            "links": [
                {
                    "linkId": "LINK-UUID-1",
                    "configData": {"policyType": "ebgpVrfLite"},
                    "srcSwitchName": "WAN1",
                    "srcSwitchId": "SERIAL1",
                    "srcInterfaceName": "GigabitEthernet3",
                    "dstSwitchName": "BORDER1",
                    "dstSwitchId": "SERIAL9",
                    "dstInterfaceName": "Ethernet1/3",
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(EthernetRoutedInterfaceOrchestrator, "_request", links_request)
    resources = [
        {
            "type": "ethernet_routed",
            "state": "deleted",
            "config": [{"switch_ip": "192.0.2.1", "interface_name": "GigabitEthernet3"}],
        }
    ]

    with pytest.raises(
        InterfaceWorkflowValidationError,
        match=r"resources\[0\] type 'ethernet_routed' preflight failed: Interface GigabitEthernet3 .* endpoint of fabric link LINK-UUID-1",
    ):
        planner.plan(resources)

    assert link_calls == [("GET", "/api/v1/manage/links?fabricName=fabric_1")]
    assert planner.snapshot.request_stats["interface_inventory_gets"] == 1
    assert planner.snapshot.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 1
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_first_of_two_direct_routed_ios_xe_deletes_refuses_a_fabric_link_endpoint_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two direct routed groups load their inventories, then the first link-owned target stops planning after one links GET."""
    first = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        description="fabric-owned endpoint",
        ip="198.51.100.1",
        prefix=30,
    )
    second = _wire_interface(
        "GigabitEthernet4",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        description="ordinary routed interface",
        ip="198.51.100.5",
        prefix=30,
    )
    for current in (first, second):
        current["configData"]["mode"] = "routed"
        current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, recorder = _planner(
        responses=[{"interfaces": [first]}, {"interfaces": [second]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(first, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(second, "SERIAL2")]},
        },
    )
    link_calls: list[tuple[str, str]] = []

    def links_request(_orchestrator, *, path, verb, **_kwargs):
        link_calls.append((getattr(verb, "value", verb), path))
        return {
            "links": [
                {
                    "linkId": "LINK-UUID-1",
                    "configData": {"policyType": "ebgpVrfLite"},
                    "srcSwitchName": "WAN1",
                    "srcSwitchId": "SERIAL1",
                    "srcInterfaceName": "GigabitEthernet3",
                    "dstSwitchName": "BORDER1",
                    "dstSwitchId": "SERIAL9",
                    "dstInterfaceName": "Ethernet1/3",
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(EthernetRoutedInterfaceOrchestrator, "_request", links_request)
    resources = [
        {
            "type": "ethernet_routed",
            "state": "deleted",
            "config": [{"switch_ip": "192.0.2.1", "interface_name": "GigabitEthernet3"}],
        },
        {
            "type": "ethernet_routed",
            "state": "deleted",
            "config": [{"switch_ip": "192.0.2.2", "interface_name": "GigabitEthernet4"}],
        },
    ]

    with pytest.raises(
        InterfaceWorkflowValidationError,
        match=r"resources\[0\] type 'ethernet_routed' preflight failed: Interface GigabitEthernet3 .* endpoint of fabric link LINK-UUID-1",
    ):
        planner.plan(resources)

    assert link_calls == [("GET", "/api/v1/manage/links?fabricName=fabric_1")]
    assert planner.snapshot.request_stats["interface_inventory_gets"] == 2
    assert planner.snapshot.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 2
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_multiple_routed_ios_xe_deletes_share_one_link_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Direct routed delete groups reuse one lazy link query while retaining their own reset queues."""
    first = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        ip="198.51.100.1",
        prefix=30,
    )
    second = _wire_interface(
        "GigabitEthernet4",
        "ethernet",
        "iosXeRoutedHost",
        adminState=True,
        ip="198.51.100.5",
        prefix=30,
    )
    for current in (first, second):
        current["configData"]["mode"] = "routed"
        current["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    planner, recorder = _planner(
        responses=[{"interfaces": [first]}, {"interfaces": [second]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(first, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(second, "SERIAL2")]},
        },
    )
    link_calls = []

    def links_request(orchestrator, *, path, verb, **_kwargs):
        link_calls.append((id(orchestrator), path))
        response = {
            "RETURN_CODE": 200,
            "METHOD": getattr(verb, "value", verb),
            "REQUEST_PATH": path,
            "DATA": {"links": []},
        }
        orchestrator.rest_send._response.append(response)
        orchestrator.rest_send._result.append({"success": True, "changed": False})
        return {"links": []}

    monkeypatch.setattr(EthernetRoutedInterfaceOrchestrator, "_request", links_request)
    resources = [
        {
            "type": "ethernet_routed",
            "state": "deleted",
            "config": [{"switch_ip": "192.0.2.1", "interface_name": "GigabitEthernet3"}],
        },
        {
            "type": "ethernet_routed",
            "state": "deleted",
            "config": [{"switch_ip": "192.0.2.2", "interface_name": "GigabitEthernet4"}],
        },
    ]

    plan = planner.plan(resources)

    assert len(link_calls) == 1
    assert plan.request_stats["fabric_link_gets"] == 1
    assert plan.auxiliary_orchestrators == ()
    assert plan.resources[1].orchestrator._fabric_link_cache_provider is plan.resources[0].orchestrator
    assert all(len(resource.platform_deletes) == 1 for resource in plan.resources)
    assert len(recorder.calls) == 2


@pytest.mark.parametrize("resource_type", ["vpc_access", "vpc_dot1q_tunnel", "vpc_trunk_host"])
def test_vpc_deleted_is_policy_independent_and_pair_consistent(resource_type: str) -> None:
    """vPC deleted accepts a foreign policy only when both peers agree and are deletable."""
    primary = _wire_interface("vpc10", "vpc", "foreignVpcPolicy")
    peer = _wire_interface("vpc10", "vpc", "foreignVpcPolicy")
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(primary, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(peer, "SERIAL2")]},
        },
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    plan = planner.plan(
        [
            {
                "type": resource_type,
                "state": "deleted",
                "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc10"}],
            }
        ]
    )

    assert len(plan.resources[0].operations.deletes) == 1
    assert plan.request_stats["interface_summary_gets"] == 2


def test_vpc_deleted_accepts_reciprocal_peer_fields_on_nd_431() -> None:
    """ND may echo peer1 as local on each switch rather than preserving payload orientation."""
    primary = _wire_interface(
        "vpc10",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL2",
        peer1PortChannelDescription="first",
        peer2PortChannelDescription="second",
        peer1MemberPorts=["Ethernet1/5"],
        peer2MemberPorts=["Ethernet1/6"],
    )
    peer = _wire_interface(
        "vpc10",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL1",
        peer1PortChannelDescription="second",
        peer2PortChannelDescription="first",
        peer1MemberPorts=["Ethernet1/6"],
        peer2MemberPorts=["Ethernet1/5"],
    )
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        summary_responses={
            "SERIAL1": {"interfaces": [_summary_row(primary, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(peer, "SERIAL2")]},
        },
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    plan = planner.plan([{"type": "vpc_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc10"}]}])

    assert len(plan.resources[0].operations.deletes) == 1


@pytest.mark.parametrize("family", ["vpc_access", "vpc_dot1q_tunnel"])
@pytest.mark.parametrize("complete_preview", [True, False])
def test_vpc_deleted_replays_one_sided_policyless_echo_only_with_exact_pair_preview(monkeypatch, complete_preview: bool, family: str) -> None:
    """A discovery echo on one peer cannot suppress a staged delete on both peers without proof."""
    echo = {
        "interfaceName": "vpc951",
        "interfaceType": "vpc",
        "switchId": "SERIAL1",
        "configData": {"mode": "unknown", "networkOS": {}},
    }

    def preview_row(switch_id: str) -> dict[str, Any]:
        return {
            "interfaceName": "vpc951",
            "switchId": switch_id,
            "status": "success",
            "combinedConfigs": [
                {"configType": "running", "config": "interface port-channel951\n vpc 951\n", "lines": 2},
                {"configType": "pending", "config": "no interface port-channel951\n", "lines": 1},
            ],
        }

    preview_rows = [preview_row("SERIAL1")]
    if complete_preview:
        preview_rows.append(preview_row("SERIAL2"))
    preview = {"configurationDiffs": preview_rows}
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(
        responses=[{"interfaces": [echo]}, {"interfaces": []}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )
    request = [{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc951"}]}]

    if not complete_preview:
        with pytest.raises(InterfaceWorkflowValidationError, match="missing on peer"):
            planner.plan(request)
        return
    plan = planner.plan(request)
    assert not plan.changed
    assert plan.staged_delete_targets == (("vpc951", "SERIAL1"),)
    from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator

    (receipt,) = InterfaceWorkflowCoordinator._vpc_staged_deletions(plan)
    assert receipt["type"] == family and receipt["peer_switch_ids"] == ["SERIAL1", "SERIAL2"]


@pytest.mark.parametrize("failure", [None, "other-channel", "trunk-preview"])
@pytest.mark.parametrize("fabric_type", ["aimlVxlanEbgp", "aimlVxlanIbgp"])
def test_ai_vxlan_vpc_delete_replay_requires_defaults_on_both_peers(monkeypatch, fabric_type, failure):
    """A saved deletion can publish its existing receipt only after detached defaults are observed."""
    preview_rows = []
    inventories = []
    switch_records = {}
    for index in (1, 2):
        serial, channel_id = f"SERIAL{index}", 60 + index
        switch_records[serial] = {
            "switchId": serial,
            "fabricManagementIp": f"192.0.2.{index}",
            "fabricName": "fabric_1",
            "fabricType": fabric_type,
            "switchRole": "leaf",
            "additionalData": {"platformType": "nx-os"},
        }
        inv = [
            {"interfaceName": "vpc61", "interfaceType": "vpc", "switchId": serial, "configData": {"mode": "unknown", "networkOS": {}}},
            {
                **_wire_interface(
                    "Ethernet1/1",
                    "ethernet",
                    "accessHost",
                    adminState=True,
                    bpduFilter="default",
                    bpduGuard="enable",
                    linkType="auto",
                    mtu="jumbo",
                    netflow=False,
                    portTypeEdgeTrunk=True,
                    speed="auto",
                ),
                "switchId": serial,
                "operData": {"portChannelId": 100 if index == 2 and failure == "other-channel" else channel_id},
            },
        ]
        inventories.append({"interfaces": inv})
        mode = "trunk" if index == 2 and failure == "trunk-preview" else "access"
        preview_rows.append(
            {
                "interfaceName": "vpc61",
                "switchId": serial,
                "status": "success",
                "combinedConfigs": [
                    {
                        "configType": "running",
                        "config": f"interface port-channel{channel_id}\n vpc 61\ninterface Ethernet1/1\n channel-group {channel_id} mode active\n",
                        "lines": 4,
                    },
                    {
                        "configType": "pending",
                        "config": (
                            f"no interface port-channel{channel_id}\ninterface Ethernet1/1\n"
                            f" no channel-group {channel_id} force mode active\n switchport mode {mode}\n"
                            " spanning-tree bpduguard enable\n spanning-tree port type edge\n"
                        ),
                        "lines": 6,
                    },
                ],
            }
        )
    planner, _recorder = _planner(responses=inventories, vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")})
    context = planner.fabric_context
    context._switch_records_by_id = switch_records
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216}}
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: {"configurationDiffs": preview_rows})
    request = [{"type": "vpc_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc61"}]}]

    if failure:
        with pytest.raises(InterfaceWorkflowValidationError):
            planner.plan(request)
    else:
        plan = planner.plan(request)
        assert not plan.changed
        (receipt,) = plan.vpc_staged_deletions
        assert [(peer.interface_name, peer.reset_member_ports) for peer in receipt.peer_footprints] == [
            ("port-channel61", ("Ethernet1/1",)),
            ("port-channel62", ("Ethernet1/1",)),
        ]


@pytest.mark.parametrize("peer_is_absent", [True, False])
def test_vpc_deleted_accepts_converged_one_sided_echo_only_with_both_absent_previews(monkeypatch, peer_is_absent: bool) -> None:
    """A deployed delete can leave one raw echo, but both exact peers must prove no device config or pending CLI."""
    echo = {
        "interfaceName": "vpc951",
        "interfaceType": "vpc",
        "switchId": "SERIAL1",
        "configData": {"mode": "unknown", "networkOS": {}},
    }
    absent = "Interface is not discovered. Current configuration is not available"

    def preview_row(switch_id: str, running: str) -> dict[str, Any]:
        return {
            "interfaceName": "vpc951",
            "switchId": switch_id,
            "status": "success",
            "combinedConfigs": [
                {"configType": "running", "config": running, "lines": 1},
                {"configType": "pending", "config": "", "lines": 0},
                {"configType": "expected", "config": "", "lines": 0},
            ],
        }

    preview = {
        "configurationDiffs": [
            preview_row("SERIAL1", absent),
            preview_row("SERIAL2", absent if peer_is_absent else "interface port-channel951\n vpc 951\n"),
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(
        responses=[{"interfaces": [echo]}, {"interfaces": []}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )
    request = [{"type": "vpc_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc951"}]}]

    if not peer_is_absent:
        with pytest.raises(InterfaceWorkflowValidationError, match="missing on peer"):
            planner.plan(request)
        return
    plan = planner.plan(request)
    assert not plan.changed
    assert plan.staged_delete_targets == ()


@pytest.mark.parametrize("peer_is_absent", [True, False])
def test_vpc_merged_recreates_after_converged_one_sided_echo_only(monkeypatch, peer_is_absent: bool) -> None:
    """A safe recreate requires both peers to report not-discovered and zero pending CLI."""
    echo = {
        "interfaceName": "vpc951",
        "interfaceType": "vpc",
        "switchId": "SERIAL1",
        "configData": {"mode": "unknown", "networkOS": {}},
    }
    absent = "Interface is not discovered. Current configuration is not available"
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "vpc951",
                "switchId": switch_id,
                "status": "success",
                "combinedConfigs": [
                    {
                        "configType": "running",
                        "config": absent if switch_id == "SERIAL1" or peer_is_absent else "interface port-channel951\n vpc 951\n",
                        "lines": 1,
                    },
                    {"configType": "pending", "config": "", "lines": 0},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
            for switch_id in ("SERIAL1", "SERIAL2")
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(
        responses=[{"interfaces": [echo]}, {"interfaces": []}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )
    request = [{"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1", "vpc951")]}]

    if not peer_is_absent:
        with pytest.raises(InterfaceWorkflowValidationError, match="missing on peer"):
            planner.plan(request)
        return
    plan = planner.plan(request)
    assert plan.changed
    assert len(plan.resources[0].operations.creates) == 1
    assert plan.staged_delete_targets == ()


def test_vpc_transition_rejects_a_record_missing_on_one_peer() -> None:
    """A one-sided vPC record fails before summary lookup or mutation planning."""
    current = _wire_interface("vpc10", "vpc", "foreignVpcPolicy")
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}, {"interfaces": []}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowValidationError, match="missing on peer"):
        planner.plan([{"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1")]}])

    assert len(recorder.calls) == 2


def test_vpc_transition_rejects_mismatched_peer_policy_data() -> None:
    """Pair records with different policy data fail closed before summary lookup."""
    primary = _wire_interface("vpc10", "vpc", "foreignVpcPolicy", peer1MemberPorts=["Ethernet1/1"])
    peer = _wire_interface("vpc10", "vpc", "foreignVpcPolicy", peer1MemberPorts=["Ethernet1/2"])
    planner, recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowValidationError, match="inconsistent vPC pair records"):
        planner.plan([{"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1")]}])

    assert len(recorder.calls) == 2


def test_vpc_transition_rejects_peer_switch_id_outside_authoritative_pair() -> None:
    """A reciprocal-looking row cannot point outside the configured pair."""
    primary = _wire_interface(
        "vpc10",
        "vpc",
        "foreignVpcPolicy",
        peerSwitchId="SERIAL3",
    )
    peer = _wire_interface("vpc10", "vpc", "foreignVpcPolicy", peerSwitchId="SERIAL1")
    planner, recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowValidationError, match="expected 'SERIAL2'"):
        planner.plan([{"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1")]}])

    assert len(recorder.calls) == 2


def test_vpc_overridden_delete_rejects_a_record_missing_on_one_peer() -> None:
    """An overridden cleanup cannot delete a one-sided vPC record."""
    current = _wire_interface("vpc10", "vpc", "accessVpcHost", accessVlan=10)
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}, {"interfaces": []}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowValidationError, match="missing on peer"):
        planner.plan([{"type": "vpc_access", "state": "overridden", "config": []}])

    assert len(recorder.calls) == 2


def test_transition_rejects_ethernet_port_channel_member_before_summary() -> None:
    """A physical member cannot be reset or policy-transitioned independently."""
    current = _wire_interface("Ethernet1/1", "ethernet", "routedHost")
    current["operData"] = {"portChannelId": 10}
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="member of port-channel 10"):
        planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])

    assert len(recorder.calls) == 1


def test_same_family_ethernet_member_update_is_preflighted_before_execution() -> None:
    """A prohibited member update fails during planning, before delete-side writes could run."""
    current = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    current["operData"] = {"portChannelId": 20}
    desired = _ethernet("192.0.2.1")
    desired["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="operational port-channel membership 20.*configured policy.*accessHost"):
        planner.plan([{"type": "ethernet_access", "state": "merged", "config": [desired]}])

    assert len(recorder.calls) == 1


def test_same_family_ethernet_member_update_preserves_standalone_whitelist() -> None:
    """Description-only member changes remain allowed by the standalone whitelist."""
    parent = _wire_interface("port-channel20", "portChannel", "accessPoHost", ports=["Ethernet1/1"])
    current = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel20",
        description="old",
    )
    current["operData"] = {"portChannelId": 20}
    desired = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/1"],
        "config_data": {"network_os": {"policy": {"description": "new"}}},
    }
    planner, _recorder = _planner(responses=[{"interfaces": [parent, current]}])

    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [desired]}])

    assert len(plan.resources[0].operations.updates) == 1


@pytest.mark.parametrize(
    ("resource_type", "parent", "interface_type", "policy_type"),
    [
        ("ethernet_access", "Ethernet1/1", "ethernet", "accessHost"),
        ("ethernet_dot1q_tunnel_host", "Ethernet1/1", "ethernet", "dot1qTunnelHost"),
        ("port_channel_access", "port-channel10", "portChannel", "accessPoHost"),
    ],
)
def test_overridden_parent_delete_rejects_existing_child_subinterface(
    resource_type: str,
    parent: str,
    interface_type: str,
    policy_type: str,
) -> None:
    """Override-generated parent cleanup cannot bypass existing-child protection."""
    current = _wire_interface(parent, interface_type, policy_type)
    child = _wire_interface(f"{parent}.10", "subInterface", "subinterface")
    planner, recorder = _planner(responses=[{"interfaces": [current, child]}, {"interfaces": []}])

    with pytest.raises(InterfaceWorkflowValidationError, match="child subinterfaces exist"):
        planner.plan([{"type": resource_type, "state": "overridden", "config": []}])

    assert len(recorder.calls) == 2


@pytest.mark.parametrize(
    ("resource_type", "config", "parent", "interface_type"),
    [
        ("ethernet_access", _ethernet("192.0.2.1"), "Ethernet1/1", "ethernet"),
        ("ethernet_dot1q_tunnel_host", _ethernet("192.0.2.1"), "Ethernet1/1", "ethernet"),
        ("port_channel_access", _port_channel("192.0.2.1"), "port-channel10", "portChannel"),
    ],
)
def test_parent_transition_rejects_existing_child_subinterfaces(
    resource_type: str,
    config: dict[str, Any],
    parent: str,
    interface_type: str,
) -> None:
    """Ethernet and port-channel parents both protect existing child subinterfaces."""
    current = _wire_interface(parent, interface_type, "foreignParentPolicy")
    child = _wire_interface(f"{parent}.10", "subInterface", "subinterface")
    planner, recorder = _planner(responses=[{"interfaces": [current, child]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="child subinterfaces exist"):
        planner.plan([{"type": resource_type, "state": "merged", "config": [config]}])

    assert len(recorder.calls) == 1


def test_parent_transition_conflicts_with_planned_child_create() -> None:
    """A planned child operation cannot race its parent policy replacement."""
    current = _wire_interface("Ethernet1/1", "ethernet", "routedHost")
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]},
                {"type": "subinterface_managed", "state": "merged", "config": [child]},
            ]
        )

    assert "subinterface_parent_prerequisite" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize(
    ("resource_type", "parent", "interface_type", "policy_type", "config"),
    [
        (
            "ethernet_access",
            "Ethernet1/1",
            "ethernet",
            "accessHost",
            _ethernet("192.0.2.1"),
        ),
        (
            "ethernet_dot1q_tunnel_host",
            "Ethernet1/1",
            "ethernet",
            "dot1qTunnelHost",
            _ethernet("192.0.2.1"),
        ),
        (
            "port_channel_access",
            "port-channel10",
            "portChannel",
            "accessPoHost",
            _port_channel("192.0.2.1"),
        ),
    ],
)
def test_same_family_parent_update_rejects_existing_child_subinterface(
    resource_type: str,
    parent: str,
    interface_type: str,
    policy_type: str,
    config: dict[str, Any],
) -> None:
    """Ordinary same-family parent updates cannot bypass current-child protection."""
    current = _wire_interface(parent, interface_type, policy_type, accessVlan=10)
    child = _wire_interface(f"{parent}.10", "subInterface", "subinterface")
    config["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, recorder = _planner(responses=[{"interfaces": [current, child]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="child subinterfaces exist"):
        planner.plan([{"type": resource_type, "state": "merged", "config": [config]}])

    assert len(recorder.calls) == 1


@pytest.mark.parametrize(
    ("parent_resource", "parent_config", "child_name", "inventory"),
    [
        (
            "ethernet_access",
            _ethernet("192.0.2.1"),
            "Ethernet1/1.10",
            [_wire_interface("Ethernet1/1", "ethernet", "trunkHost")],
        ),
        (
            "port_channel_access",
            _port_channel("192.0.2.1"),
            "port-channel10.10",
            [],
        ),
    ],
)
def test_parent_create_conflicts_with_planned_child_create(
    parent_resource: str,
    parent_config: dict[str, Any],
    child_name: str,
    inventory: list[dict[str, Any]],
) -> None:
    """Default-Ethernet bulk create and new port-channel create both protect children."""
    planner, _recorder = _planner(responses=[{"interfaces": inventory}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": child_name,
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": parent_resource, "state": "merged", "config": [parent_config]},
                {"type": "subinterface_managed", "state": "merged", "config": [child]},
            ]
        )

    assert "subinterface_parent_prerequisite" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize(
    ("parent", "expected_reason"),
    [
        (None, "does not exist"),
        (
            _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10),
            "expected one of.*routedHost",
        ),
    ],
)
def test_subinterface_write_requires_existing_routed_parent(
    parent: dict[str, Any] | None,
    expected_reason: str,
) -> None:
    """Subinterface writes fail locally when the external routed-parent prerequisite is unmet."""
    inventory = [] if parent is None else [parent]
    planner, _recorder = _planner(responses=[{"interfaces": inventory}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    with pytest.raises(InterfaceWorkflowConflictError, match=expected_reason) as exc_info:
        planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [child]}])

    assert "subinterface_parent_prerequisite" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize(
    ("resource_type", "policy"),
    [
        ("subinterface_managed", {"vlan_id": 10}),
        ("subinterface_unmanaged", {}),
    ],
)
def test_subinterface_write_accepts_existing_routed_port_channel_parent(
    resource_type: str,
    policy: dict[str, Any],
) -> None:
    """Both subinterface families accept the routed NX-OS port-channel parent."""
    parent = _wire_interface("port-channel10", "portChannel", "l3Po", mode="routed")
    parent["operData"] = {"mode": "routed"}
    planner, _recorder = _planner(responses=[{"interfaces": [parent]}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "port-channel10.10",
        "config_data": {"network_os": {"policy": policy}},
    }

    plan = planner.plan([{"type": resource_type, "state": "merged", "config": [child]}])

    assert len(plan.resources[0].operations.creates) == 1


@pytest.mark.parametrize(
    ("parent_name", "interface_type", "policy_type"),
    [
        ("GigabitEthernet3", "ethernet", "iosXeRoutedHost"),
        ("Port-channel120", "portChannel", "iosXeL3PortChannel"),
    ],
)
def test_ios_xe_subinterface_write_accepts_matching_routed_parent_contract(
    parent_name: str,
    interface_type: str,
    policy_type: str,
) -> None:
    """Final IOS-XE routed Ethernet and port-channel parent policies both satisfy the child contract."""
    parent = _wire_interface(
        parent_name,
        interface_type,
        policy_type,
        network_os_type="ios-xe",
        mode="routed",
    )
    parent["operData"] = {"mode": "routed"}
    planner, _recorder = _planner(responses=[{"interfaces": [parent]}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE, "192.0.2.2": PlatformType.IOS_XE}
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": f"{parent_name}.10",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {"vlan_id": 10, "ip": "198.51.100.5", "prefix": 30},
            }
        },
    }

    plan = planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [child]}])

    assert len(plan.resources[0].operations.creates) == 1


@pytest.mark.parametrize("oper_mode", [None, "access", "trunk"])
def test_previously_staged_routed_parent_requires_operational_discovery(oper_mode: str | None) -> None:
    """A routed policy staged in an earlier task cannot authorize a child write yet."""
    parent = _wire_interface("port-channel10", "portChannel", "l3Po", mode="routed")
    if oper_mode is not None:
        parent["operData"] = {"mode": oper_mode}
    planner, recorder = _planner(responses=[{"interfaces": [parent]}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "port-channel10.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    with pytest.raises(InterfaceWorkflowConflictError, match="deploy the parent in a separate task") as exc_info:
        planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [child]}])

    assert "subinterface_parent_prerequisite" in {conflict.code for conflict in exc_info.value.conflicts}
    assert all(call.get("verb") in (None, HttpVerbEnum.GET) for call in recorder.calls)


def test_repeated_overridden_type_fails_before_inventory_read() -> None:
    """Two groups of one overridden family must not mutate once and fail on replay."""
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"})
    resources = [
        {"type": "loopback", "state": "overridden", "config": [_loopback("192.0.2.1", "loopback981")]},
        {"type": "loopback", "state": "merged", "config": [_loopback("192.0.2.1", "loopback982")]},
    ]

    with pytest.raises(InterfaceWorkflowValidationError, match=r"Repeated type 'loopback'.*resources\[0\], resources\[1\].*one overridden group"):
        planner.plan(resources)

    assert recorder.calls == []


def test_one_overridden_group_can_contain_multiple_desired_interfaces_and_replay() -> None:
    """The supported grouping stays idempotent on a second run."""
    desired = [_loopback("192.0.2.1", "loopback981"), _loopback("192.0.2.1", "loopback982")]
    group = [{"type": "loopback", "state": "overridden", "config": desired}]
    first, _first_recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": []}])
    assert first.plan(group).mutation_count == 2
    current = [_wire_loopback("loopback981", "loopback", ip="198.51.100.10/32"), _wire_loopback("loopback982", "loopback", ip="198.51.100.10/32")]
    replay, _replay_recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": current}])
    assert replay.plan(group).mutation_count == 0


@pytest.mark.parametrize(
    ("mode", "network_os_type", "expected_reason"),
    [
        ("access", "nx-os", "parent mode is 'access'.*expected 'routed'"),
        ("routed", None, "requires networkOSType 'nx-os'.*reports None"),
    ],
)
def test_subinterface_write_rejects_incomplete_routed_parent_envelope(
    mode: str,
    network_os_type: str | None,
    expected_reason: str,
) -> None:
    """A routed policy name alone cannot authorize a structurally invalid parent."""
    parent = _wire_interface("port-channel10", "portChannel", "l3Po", mode=mode)
    if network_os_type is None:
        parent["configData"]["networkOS"].pop("networkOSType")
    else:
        parent["configData"]["networkOS"]["networkOSType"] = network_os_type
    planner, _recorder = _planner(responses=[{"interfaces": [parent]}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "port-channel10.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    with pytest.raises(InterfaceWorkflowConflictError, match=expected_reason):
        planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [child]}])


@pytest.mark.parametrize(
    ("parent_network_os", "child_network_os", "expected_reason"),
    [
        ("nx-os", "ios-xe", "requires networkOSType 'ios-xe'.*reports 'nx-os'"),
        ("ios-xe", "nx-os", "child network_os_type is 'nx-os'.*requires 'ios-xe'"),
    ],
)
def test_subinterface_write_rejects_ios_xe_parent_or_child_platform_mismatch(
    parent_network_os: str,
    child_network_os: str,
    expected_reason: str,
) -> None:
    """Policy, parent network OS, and child network OS must describe one platform contract."""
    parent = _wire_interface(
        "GigabitEthernet3",
        "ethernet",
        "iosXeRoutedHost",
        network_os_type=parent_network_os,
        mode="routed",
    )
    planner, _recorder = _planner(responses=[{"interfaces": [parent]}])
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "GigabitEthernet3.10",
        "config_data": {
            "network_os": {
                "network_os_type": child_network_os,
                "policy": {"vlan_id": 10},
            }
        },
    }

    with pytest.raises(InterfaceWorkflowConflictError, match=expected_reason) as exc_info:
        planner.plan([{"type": "subinterface_managed", "state": "merged", "config": [child]}])

    assert "subinterface_parent_prerequisite" in {conflict.code for conflict in exc_info.value.conflicts}


def test_routed_parent_create_is_scheduled_before_subinterface_create() -> None:
    """One workflow can create a routed parent and then its managed child."""
    current_parent = _wire_interface("Ethernet1/1", "ethernet", "trunkHost")
    current_parent["operData"] = {"mode": "routed"}  # A stale echo must not bypass the barrier while intent is still trunk.
    planner, _recorder = _planner(responses=[{"interfaces": [current_parent]}])
    parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1",
        "config_data": {
            "network_os": {
                "network_os_type": "nx-os",
                "policy": {"ip": "198.51.100.1", "prefix": 30},
            }
        },
    }
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    plan = planner.plan(
        [
            {"type": "subinterface_managed", "state": "merged", "config": [child]},
            {"type": "ethernet_routed", "state": "merged", "config": [parent]},
        ]
    )

    assert [[operation.interface_name for operation in layer] for layer in plan.execution_layers] == [
        ["Ethernet1/1"],
        ["Ethernet1/1.10"],
    ]
    assert [operation.interface_name for operation in plan.parent_deployment_barriers] == ["Ethernet1/1"]


def test_predeployed_routed_parent_update_needs_no_child_deployment_barrier() -> None:
    """An already discovered routed parent may be updated with a child in one workflow."""
    current_parent = _wire_interface("Ethernet1/1", "ethernet", "routedHost", mode="routed", ip="198.51.100.1", prefix=30)
    current_parent["operData"] = {"mode": "routed"}
    planner, _recorder = _planner(responses=[{"interfaces": [current_parent]}])
    parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1",
        "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"ip": "198.51.100.5", "prefix": 30}}},
    }
    child = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1.10",
        "config_data": {"network_os": {"policy": {"vlan_id": 10}}},
    }

    plan = planner.plan(
        [
            {"type": "ethernet_routed", "state": "merged", "config": [parent]},
            {"type": "subinterface_managed", "state": "merged", "config": [child]},
        ]
    )

    assert plan.parent_deployment_barriers == ()
    assert [layer[0].interface_name for layer in plan.execution_layers] == ["Ethernet1/1", "Ethernet1/1.10"]


def test_subinterface_delete_is_scheduled_before_parent_policy_transition() -> None:
    """Deleting the final child unlocks and precedes its parent's routed transition."""
    current_parent = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    current_child = _wire_interface("Ethernet1/1.10", "subInterface", "subinterface", vlanId=10)
    current_child["configData"]["mode"] = "managed"
    planner, _recorder = _planner(
        responses=[{"interfaces": [current_parent, current_child]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current_parent, "SERIAL1")]}},
    )
    parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1",
        "config_data": {
            "network_os": {
                "network_os_type": "nx-os",
                "policy": {"ip": "198.51.100.1", "prefix": 30},
            }
        },
    }
    child = {"switch_ip": "192.0.2.1", "interface_name": "Ethernet1/1.10"}

    plan = planner.plan(
        [
            {"type": "ethernet_routed", "state": "merged", "config": [parent]},
            {"type": "subinterface_managed", "state": "deleted", "config": [child]},
        ]
    )

    assert [(layer[0].action, layer[0].interface_name) for layer in plan.execution_layers] == [
        ("delete", "Ethernet1/1.10"),
        ("transition", "Ethernet1/1"),
    ]


def test_policy_independent_subinterface_delete_unblocks_parent_policy_transition() -> None:
    """A foreign-family explicit child delete is classified before parent guards run."""
    current_parent = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    current_child = _wire_interface("Ethernet1/1.10", "subInterface", "subinterface", vlanId=10)
    current_child["configData"]["mode"] = "managed"
    planner, _recorder = _planner(
        responses=[{"interfaces": [current_parent, current_child]}],
        summary_responses={
            "SERIAL1": {
                "interfaces": [
                    _summary_row(current_parent, "SERIAL1"),
                    _summary_row(current_child, "SERIAL1"),
                ]
            }
        },
    )
    parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "Ethernet1/1",
        "config_data": {
            "network_os": {
                "network_os_type": "nx-os",
                "policy": {"ip": "198.51.100.1", "prefix": 30},
            }
        },
    }
    child = {"switch_ip": "192.0.2.1", "interface_name": "Ethernet1/1.10"}

    plan = planner.plan(
        [
            {"type": "ethernet_routed", "state": "merged", "config": [parent]},
            {"type": "subinterface_unmanaged", "state": "deleted", "config": [child]},
        ]
    )

    assert [(layer[0].action, layer[0].interface_name) for layer in plan.execution_layers] == [
        ("delete", "Ethernet1/1.10"),
        ("transition", "Ethernet1/1"),
    ]


@pytest.mark.parametrize(
    ("resource_type", "config"),
    [
        ("port_channel_access", _port_channel("192.0.2.1", members=["Ethernet1/1", "ethernet1/1"])),
        ("vpc_access", _vpc("192.0.2.1", peer1_members=["Ethernet1/1", "ethernet1/1"])),
    ],
)
def test_duplicate_members_within_one_aggregate_are_rejected(
    resource_type: str,
    config: dict[str, Any],
) -> None:
    """Canonical duplicate members cannot be hidden by conflict-set deduplication."""
    pairs = {"192.0.2.1": ("192.0.2.1", "192.0.2.2")} if resource_type.startswith("vpc_") else None
    planner, _recorder = _planner(vpc_pairs=pairs)

    with pytest.raises(InterfaceWorkflowValidationError, match="contains duplicate"):
        planner.plan([{"type": resource_type, "state": "merged", "config": [config]}])


@pytest.mark.parametrize("current_member", [False, True])
def test_port_channel_current_and_final_members_conflict_with_ethernet_mutation(current_member: bool) -> None:
    """Both current and final port-channel members are protected from Ethernet actions."""
    current = _wire_interface("port-channel10", "portChannel", "foreignPoPolicy", ports=["Ethernet1/1"])
    responses = [{"interfaces": [current]}] if current_member else [{"interfaces": []}]
    summaries = {"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}} if current_member else None
    final_members = ["Ethernet1/2"] if current_member else ["Ethernet1/1"]
    planner, _recorder = _planner(responses=responses, summary_responses=summaries)

    _set_non_vpc_topology(planner)

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "port_channel_access",
                    "state": "merged",
                    "config": [_port_channel("192.0.2.1", members=final_members)],
                },
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]},
            ]
        )

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize("current_member", [False, True])
def test_vpc_current_and_final_members_conflict_with_ethernet_mutation(current_member: bool) -> None:
    """Both current and final per-peer vPC members are protected from Ethernet actions."""
    primary = _wire_interface("vpc10", "vpc", "foreignVpcPolicy", peerSwitchId="SERIAL2", peer1MemberPorts=["Ethernet1/1"])
    peer = _wire_interface("vpc10", "vpc", "foreignVpcPolicy", peerSwitchId="SERIAL1", peer1MemberPorts=["Ethernet1/1"])
    responses = [{"interfaces": [primary]}, {"interfaces": [peer]}] if current_member else [{"interfaces": []}, {"interfaces": []}]
    summaries = (
        {
            "SERIAL1": {"interfaces": [_summary_row(primary, "SERIAL1")]},
            "SERIAL2": {"interfaces": [_summary_row(peer, "SERIAL2")]},
        }
        if current_member
        else None
    )
    final_members = ["Ethernet1/2"] if current_member else ["Ethernet1/1"]
    planner, _recorder = _planner(
        responses=responses,
        summary_responses=summaries,
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "vpc_access",
                    "state": "merged",
                    "config": [_vpc("192.0.2.1", peer1_members=final_members)],
                },
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]},
            ]
        )

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


def test_new_port_channel_cannot_claim_member_of_untouched_existing_port_channel() -> None:
    """Raw aggregate inventory protects members even when their current owner has no planned action."""
    current_owner = _wire_interface(
        "port-channel20",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
    )
    planner, _recorder = _planner(responses=[{"interfaces": [current_owner]}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "port_channel_access",
                    "state": "merged",
                    "config": [_port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])],
                }
            ]
        )

    assert "existing_member_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


def test_existing_port_channel_can_retain_its_operational_member() -> None:
    """The operational backstop allows a member when raw inventory proves the same owner."""
    current_owner = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        accessVlan=10,
    )
    ethernet = _wire_interface("Ethernet1/1", "ethernet", "trunkHost")
    ethernet["operData"] = {"portChannelId": 10}
    desired = _port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])
    desired["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, _recorder = _planner(responses=[{"interfaces": [current_owner, ethernet]}])

    plan = planner.plan([{"type": "port_channel_access", "state": "merged", "config": [desired]}])

    assert len(plan.resources[0].operations.updates) == 1


def test_new_vpc_cannot_claim_member_of_untouched_existing_vpc() -> None:
    """Pair-scoped raw vPC owners protect their physical members without extra GETs."""
    primary = _wire_interface(
        "vpc20",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL2",
        peer1MemberPorts=["Ethernet1/1"],
    )
    peer = _wire_interface(
        "vpc20",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL1",
        peer1MemberPorts=["Ethernet1/1"],
    )
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "vpc_access",
                    "state": "merged",
                    "config": [_vpc("192.0.2.1", "vpc10", peer1_members=["Ethernet1/1"])],
                }
            ]
        )

    assert "existing_member_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


def test_new_vpc_cannot_claim_peer2_member_of_untouched_existing_vpc() -> None:
    """Current-owner indexing maps peer2 members onto the resolved peer switch."""
    primary = _wire_interface(
        "vpc20",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL2",
        peer1MemberPorts=["Ethernet1/1"],
        peer2MemberPorts=["Ethernet1/2"],
    )
    peer = _wire_interface(
        "vpc20",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL1",
        peer1MemberPorts=["Ethernet1/2"],
        peer2MemberPorts=["Ethernet1/1"],
    )
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "vpc_access",
                    "state": "merged",
                    "config": [_vpc("192.0.2.1", "vpc10", peer2_members=["Ethernet1/2"])],
                }
            ]
        )

    assert "existing_member_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


def test_operational_membership_is_a_fail_closed_backstop() -> None:
    """A positive operational port-channel ID blocks a claim when no owner record proves equivalence."""
    ethernet = _wire_interface("Ethernet1/1", "ethernet", "trunkHost")
    ethernet["operData"] = {"portChannelId": 20}
    planner, _recorder = _planner(responses=[{"interfaces": [ethernet]}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {
                    "type": "port_channel_access",
                    "state": "merged",
                    "config": [_port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])],
                }
            ]
        )

    assert "operational_member_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize(
    ("state", "policy_type"),
    [
        ("merged", "routedHost"),
        ("deleted", "accessHost"),
    ],
)
def test_ethernet_only_action_cannot_mutate_untouched_port_channel_member(
    state: str,
    policy_type: str,
) -> None:
    """A parent-owned member is protected even when operational membership is stale."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
    )
    ethernet = _wire_interface("Ethernet1/1", "ethernet", policy_type, accessVlan=10)
    ethernet["operData"] = {"portChannelId": -1}
    summaries = {"SERIAL1": {"interfaces": [_summary_row(ethernet, "SERIAL1")]}} if state == "merged" else None
    planner, _recorder = _planner(
        responses=[{"interfaces": [parent, ethernet]}],
        summary_responses=summaries,
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan([{"type": "ethernet_access", "state": state, "config": [_ethernet("192.0.2.1")]}])

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


def test_ethernet_only_action_cannot_mutate_untouched_vpc_member() -> None:
    """A row-local vPC owner protects its member without a vPC resource action."""
    parent = _wire_interface(
        "vpc10",
        "vpc",
        "accessVpcHost",
        peerSwitchId="SERIAL2",
        peer1MemberPorts=["Ethernet1/1"],
        peer1PortChannelId="port-channel10",
    )
    ethernet = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    ethernet["operData"] = {"portChannelId": -1}
    planner, _recorder = _planner(
        responses=[{"interfaces": [parent, ethernet]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan([{"type": "ethernet_access", "state": "deleted", "config": [_ethernet("192.0.2.1")]}])

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize("state", ["merged", "deleted"])
def test_configured_member_policy_is_a_fail_closed_backstop(state: str) -> None:
    """Configured PoMember state protects a member when parent and operational data are stale."""
    ethernet = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel901",
    )
    ethernet["operData"] = {"portChannelId": -1}
    planner, recorder = _planner(responses=[{"interfaces": [ethernet]}])

    desired = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/1"],
        "config_data": {"network_os": {"policy": {"description": "new"}}},
    }
    with pytest.raises(InterfaceWorkflowValidationError, match="orphaned|member of port-channel 901"):
        planner.plan([{"type": "ethernet_access", "state": state, "config": [desired]}])

    assert len(recorder.calls) == 1


def test_untouched_owner_preserves_whitelisted_ethernet_member_update() -> None:
    """Description-only updates remain valid for a member whose parent is untouched."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
    )
    ethernet = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel10",
        description="old",
    )
    ethernet["operData"] = {"portChannelId": -1}
    desired = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/1"],
        "config_data": {"network_os": {"policy": {"description": "new"}}},
    }
    planner, _recorder = _planner(responses=[{"interfaces": [parent, ethernet]}])

    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [desired]}])

    assert len(plan.resources[0].operations.updates) == 1


def test_retained_parent_update_precedes_safe_member_update() -> None:
    """A retained parent mutation is ordered before PR #561's safe member PUT."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        accessVlan=10,
    )
    member = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel10",
        description="old",
    )
    member["operData"] = {"portChannelId": -1}
    desired_parent = _port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])
    desired_parent["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    desired_member = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/1"],
        "config_data": {"network_os": {"policy": {"description": "new"}}},
    }
    planner, _recorder = _planner(responses=[{"interfaces": [parent, member]}])

    plan = planner.plan(
        [
            {"type": "ethernet_access", "state": "merged", "config": [desired_member]},
            {"type": "port_channel_access", "state": "merged", "config": [desired_parent]},
        ]
    )

    assert [(layer[0].resource_type, layer[0].interface_name) for layer in plan.execution_layers] == [
        ("port_channel_access", "port-channel10"),
        ("ethernet_access", "Ethernet1/1"),
    ]
    assert plan.execution_layers[1][0].refresh_before is True


def test_parent_policy_transition_rejects_member_update_from_former_family() -> None:
    """A member update cannot follow its owner into an incompatible final policy family."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        accessVlan=10,
    )
    member = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel10",
        description="old",
    )
    member["operData"] = {"portChannelId": -1}
    desired_parent = _port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])
    desired_parent["config_data"]["network_os"]["policy"]["allowed_vlans"] = "10-20"
    desired_member = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["Ethernet1/1"],
        "config_data": {"network_os": {"policy": {"description": "new"}}},
    }
    planner, _recorder = _planner(
        responses=[{"interfaces": [parent, member]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(parent, "SERIAL1")]}},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_access", "state": "merged", "config": [desired_member]},
                {"type": "port_channel_trunk_host", "state": "merged", "config": [desired_parent]},
            ]
        )

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


def test_aggregate_update_uses_authoritative_member_registry_for_configured_operational_mismatch() -> None:
    """A matching operational owner cannot hide a contradictory configured member ID."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        accessVlan=10,
    )
    member = _wire_interface(
        "Ethernet1/1",
        "ethernet",
        "accessPoMember",
        portChannelId="port-channel20",
        portChannelMode="active",
    )
    member["operData"] = {"portChannelId": 10}
    desired = _port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])
    desired["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, _recorder = _planner(responses=[{"interfaces": [parent, member]}])

    with pytest.raises(InterfaceWorkflowConflictError, match="configured port-channel ID 20 but operational ID 10") as exc_info:
        planner.plan([{"type": "port_channel_access", "state": "merged", "config": [desired]}])

    assert "member_ownership_validation" in {conflict.code for conflict in exc_info.value.conflicts}


@pytest.mark.parametrize("attached", [False, True])
@pytest.mark.parametrize("fabric_type", ["aimlVxlanEbgp", "aimlVxlanIbgp"])
def test_ai_vxlan_port_channel_shrink_plans_only_the_retired_member(monkeypatch, fabric_type, attached):
    """Keep the remaining member. Block retirement when a Network owns the parent."""
    parent = _wire_interface("port-channel10", "portChannel", "accessPoHost", ports=["Ethernet1/1", "Ethernet1/2"], portChannelMode="active", accessVlan=10)
    members = [
        {**_wire_interface(name, "ethernet", "accessPoMember", portChannelId="port-channel10"), "operData": {"portChannelId": 10}}
        for name in ("Ethernet1/1", "Ethernet1/2")
    ]
    planner, _recorder = _planner(responses=[{"interfaces": [parent, *members]}])
    _set_non_vpc_topology(planner)
    context = planner.fabric_context
    context._switch_records_by_id = {
        "SERIAL1": {
            "switchId": "SERIAL1",
            "fabricManagementIp": "192.0.2.1",
            "fabricName": "fabric_1",
            "fabricType": fabric_type,
            "switchRole": "leaf",
            "additionalData": {"platformType": "nx-os"},
        }
    }
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216}}
    queries = []
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda *_args, **_kwargs: {})

    def query_attachments(ethernet, *, path, verb, data):
        assert ethernet.rest_send.check_mode is False
        assert verb is HttpVerbEnum.POST
        assert "/networkAttachments/query" in path
        queries.append(data)
        endpoint = "Po10" if attached else "Eth1/48"
        return {"attachments": [{"switchId": "SERIAL1", "networkName": "Net1", "attach": True, "interfaces": [{"interfaceRange": endpoint}]}]}

    monkeypatch.setattr(EthernetBaseOrchestrator, "_request", query_attachments)
    desired = [{"type": "port_channel_access", "state": "replaced", "config": [_port_channel("192.0.2.1", members=["Ethernet1/2"])]}]
    if attached:
        with pytest.raises(InterfaceWorkflowValidationError, match="would change an attached interface"):
            planner.plan(desired)
    else:
        plan = planner.plan(desired)
        (retirement,) = plan.ai_ebgp_member_retirements
        assert retirement.parent_key == plan.execution_layers[0][0].key
        assert retirement.interface_name == "Ethernet1/1"
        assert retirement.old_channel_id == 10
        assert retirement.target[1]["policyType"] == "accessHost"
    assert queries == [{"switchIds": ["SERIAL1"]}]


@pytest.mark.parametrize("fabric_type", ["aimlVxlanEbgp", "aimlVxlanIbgp"])
def test_ai_vxlan_port_channel_delete_replay_requires_the_exact_member_default(monkeypatch, fabric_type):
    """An already staged removal can be resumed without sending a second DELETE or PUT."""
    name = "port-channel10"
    tombstone = {
        "switchId": "SERIAL1",
        "interfaceName": name,
        "interfaceType": "portChannel",
        "configData": {"networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "userDefined", "templateName": "interface_delete"}}},
    }
    member = {
        **_wire_interface(
            "Ethernet1/1",
            "ethernet",
            "accessHost",
            adminState=True,
            bpduFilter="default",
            bpduGuard="enable",
            linkType="auto",
            mtu="jumbo",
            netflow=False,
            portTypeEdgeTrunk=True,
            speed="auto",
        ),
        "switchId": "SERIAL1",
        "operData": {"portChannelId": 10},
    }
    planner, _recorder = _planner(responses=[{"interfaces": [tombstone, member]}])
    context = planner.fabric_context
    context._switch_records_by_id = {
        "SERIAL1": {
            "switchId": "SERIAL1",
            "fabricManagementIp": "192.0.2.1",
            "fabricName": "fabric_1",
            "fabricType": fabric_type,
            "switchRole": "leaf",
            "additionalData": {"platformType": "nx-os"},
        }
    }
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216}}
    preview = {
        "configurationDiffs": [
            {
                "switchId": "SERIAL1",
                "interfaceName": name,
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": f"interface {name}\ninterface Ethernet1/1\n channel-group 10 mode active\n", "lines": 3},
                    {
                        "configType": "pending",
                        "config": f"no interface {name}\ninterface Ethernet1/1\n no channel-group 10 force mode active\n switchport mode access\n",
                        "lines": 4,
                    },
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        ],
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    plan = planner.plan([{"type": "port_channel_access", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": name}]}])

    assert not plan.changed
    assert not plan.ai_ebgp_member_retirements
    (proof,) = plan.logical_staged_deletions
    assert proof.member_interfaces == ("Ethernet1/1",)


def test_ios_xe_host_conversion_precedes_port_channel_attach(monkeypatch) -> None:
    """The registry-required IOS-XE host policy transition runs before parent creation."""
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda self: {})
    member = _wire_interface("GigabitEthernet1/0/2", "ethernet", "iosXeTrunkHost")
    member["configData"]["networkOS"]["networkOSType"] = "ios-xe"
    member["operData"] = {"portChannelId": -1}
    planner, _recorder = _planner(
        responses=[{"interfaces": [member]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(member, "SERIAL1")]}},
    )
    desired_member = {
        "switch_ip": "192.0.2.1",
        "interface_names": ["GigabitEthernet1/0/2"],
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {"access_vlan": 100},
            }
        },
    }
    desired_parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "port-channel101",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {"access_vlan": 100, "ports": ["GigabitEthernet1/0/2"]},
            }
        },
    }

    _set_non_vpc_topology(planner)

    plan = planner.plan(
        [
            {"type": "port_channel_access", "state": "merged", "config": [desired_parent]},
            {"type": "ethernet_access", "state": "merged", "config": [desired_member]},
        ]
    )

    assert [(layer[0].action, layer[0].resource_type) for layer in plan.execution_layers] == [
        ("create", "ethernet_access"),
        ("create", "port_channel_access"),
    ]


def test_ios_xe_routed_host_conversion_precedes_routed_port_channel_attach(monkeypatch) -> None:
    """The final routed registry row drives IOS-XE l3 port-channel dependency ordering."""
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda self: {})
    member = _wire_interface(
        "GigabitEthernet1/0/3",
        "ethernet",
        "iosXeTrunkHost",
        network_os_type="ios-xe",
        mode="trunk",
    )
    member["operData"] = {"portChannelId": -1}
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [member]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(member, "SERIAL1")]}},
    )
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.IOS_XE}
    desired_member = {
        "switch_ip": "192.0.2.1",
        "interface_name": "GigabitEthernet1/0/3",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {},
            }
        },
    }
    desired_parent = {
        "switch_ip": "192.0.2.1",
        "interface_name": "port-channel103",
        "config_data": {
            "network_os": {
                "network_os_type": "ios-xe",
                "policy": {
                    "ip": "198.51.100.1",
                    "prefix": 30,
                    "ports": ["GigabitEthernet1/0/3"],
                },
            }
        },
    }

    _set_non_vpc_topology(planner)

    plan = planner.plan(
        [
            {"type": "port_channel_routed", "state": "merged", "config": [desired_parent]},
            {"type": "ethernet_routed", "state": "merged", "config": [desired_member]},
        ]
    )

    assert [(layer[0].action, layer[0].resource_type) for layer in plan.execution_layers] == [
        ("create", "ethernet_routed"),
        ("create", "port_channel_routed"),
    ]
    parent_policy = plan.execution_layers[1][0].model.config_data.network_os.policy
    assert parent_policy.policy_type == "iosXeL3PortChannel"


def test_untouched_owner_rejects_non_whitelisted_ethernet_member_update() -> None:
    """A stale operational ID cannot hide a VLAN change to an aggregate member."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
    )
    ethernet = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    ethernet["operData"] = {"portChannelId": -1}
    desired = _ethernet("192.0.2.1")
    desired["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, _recorder = _planner(responses=[{"interfaces": [parent, ethernet]}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan([{"type": "ethernet_access", "state": "merged", "config": [desired]}])

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


def test_operational_member_id_must_match_the_retained_owner() -> None:
    """A positive operational ID cannot be reconciled to a different retained parent."""
    parent = _wire_interface(
        "port-channel10",
        "portChannel",
        "accessPoHost",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        accessVlan=10,
    )
    ethernet = _wire_interface("Ethernet1/1", "ethernet", "trunkHost")
    ethernet["operData"] = {"portChannelId": 20}
    desired = _port_channel("192.0.2.1", "port-channel10", ["Ethernet1/1"])
    desired["config_data"]["network_os"]["policy"]["access_vlan"] = 20
    planner, _recorder = _planner(responses=[{"interfaces": [parent, ethernet]}])

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan([{"type": "port_channel_access", "state": "merged", "config": [desired]}])

    assert "operational_member_mismatch" in {conflict.code for conflict in exc_info.value.conflicts}


def test_matching_destination_policy_is_idempotent_without_summary() -> None:
    """A converged destination-family interface neither transitions nor fetches safety metadata."""
    current = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    plan = planner.plan([{"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]}])

    assert plan.changed is False
    assert plan.resources[0].transitions == ()
    assert plan.request_stats["interface_summary_gets"] == 0
    assert len(recorder.calls) == 1


def test_port_channel_trunk_host_integer_customer_vlan_echo_replays_as_a_no_op() -> None:
    """A GET echo with `customerVlanId: [100]` matches desired `customer_vlan_id: ["100"]`, so merged planning writes nothing (PR #619 review)."""
    current = _wire_interface(
        "port-channel10",
        "portChannel",
        "trunkPoHost",
        mode="trunk",
        ports=["Ethernet1/1"],
        portChannelMode="active",
        allowedVlans="10-20",
        vlanMapping=True,
        vlanMappingEntries=[{"customerVlanId": [100], "providerVlanId": 1000}],
    )
    planner, _recorder = _planner(responses=[{"interfaces": [current]}])
    desired = _port_channel("192.0.2.1")
    desired["config_data"]["network_os"]["policy"].update(
        {"allowed_vlans": "10-20", "vlan_mapping": True, "vlan_mapping_entries": [{"customer_vlan_id": ["100"], "provider_vlan_id": 1000}]}
    )

    plan = planner.plan([{"type": "port_channel_trunk_host", "state": "merged", "config": [desired]}])

    assert plan.changed is False
    assert plan.resources[0].transitions == ()
    assert not plan.resources[0].operations.updates


def test_vpc_trunk_host_integer_customer_vlan_echo_replays_as_a_no_op() -> None:
    """Both peers echo `customerVlanId: [100]`; desired `customer_vlan_id: ["100"]` merges as a no-op (PR #619 review)."""
    policy = {
        "mode": "trunk",
        "allowedVlans": "10-20",
        "vlanMapping": True,
        "vlanMappingEntries": [{"customerVlanId": [100], "providerVlanId": 1000}],
    }
    primary = _wire_interface("vpc10", "vpc", "trunkVpcHost", **policy)
    peer = _wire_interface("vpc10", "vpc", "trunkVpcHost", **policy)
    planner, _recorder = _planner(
        responses=[{"interfaces": [primary]}, {"interfaces": [peer]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )
    desired = _vpc("192.0.2.1", trunk=True)
    desired["config_data"]["network_os"]["policy"].update(
        {"vlan_mapping": True, "vlan_mapping_entries": [{"customer_vlan_id": ["100"], "provider_vlan_id": 1000}]}
    )

    plan = planner.plan([{"type": "vpc_trunk_host", "state": "merged", "config": [desired]}])

    assert plan.changed is False
    assert plan.resources[0].transitions == ()
    assert not plan.resources[0].operations.updates


def test_override_delete_conflicts_with_another_group_desiring_the_identity() -> None:
    """An override cannot remove an identity retained by a sibling group in the same task."""
    current = _wire_interface("Ethernet1/1", "ethernet", "accessHost", accessVlan=10)
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}, {"interfaces": []}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_access", "state": "overridden", "config": []},
                {"type": "ethernet_trunk_host", "state": "merged", "config": [_ethernet("192.0.2.1", trunk=True)]},
            ]
        )

    codes = {conflict.code for conflict in exc_info.value.conflicts}
    assert "delete_write_collision" in codes
    assert "overridden_ownership" in codes


def test_ethernet_mutation_cannot_race_a_new_port_channel_membership() -> None:
    """A physical port cannot be changed independently while a port-channel claims it."""
    planner, _recorder = _planner()

    _set_non_vpc_topology(planner)

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet("192.0.2.1")]},
                {"type": "port_channel_access", "state": "merged", "config": [_port_channel("192.0.2.1")]},
            ]
        )

    assert "ethernet_member_collision" in {conflict.code for conflict in exc_info.value.conflicts}


def test_same_vpc_name_on_different_pairs_is_not_a_global_identity_conflict() -> None:
    """Pair-aware keys preserve equal vPC names on independent pairs."""
    switches = {
        "192.0.2.1": "SERIAL1",
        "192.0.2.2": "SERIAL2",
        "192.0.2.3": "SERIAL3",
        "192.0.2.4": "SERIAL4",
    }
    pairs = {
        "192.0.2.1": ("192.0.2.1", "192.0.2.2"),
        "192.0.2.3": ("192.0.2.3", "192.0.2.4"),
    }
    planner, recorder = _planner(switches=switches, vpc_pairs=pairs)

    plan = planner.plan(
        [
            {"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1")]},
            {"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.3")]},
        ]
    )

    assert plan.mutation_count == 2
    assert plan.target_switch_ids == ("SERIAL1", "SERIAL2", "SERIAL3", "SERIAL4")
    assert len(recorder.calls) == 4


def test_overridden_preserves_same_vpc_name_as_two_pair_scoped_records() -> None:
    """Fabric-wide discovery does not collapse equal vPC names on independent pairs."""
    switches = {
        "192.0.2.1": "SERIAL1",
        "192.0.2.2": "SERIAL2",
        "192.0.2.3": "SERIAL3",
        "192.0.2.4": "SERIAL4",
    }
    pairs = {
        "192.0.2.1": ("192.0.2.1", "192.0.2.2"),
        "192.0.2.3": ("192.0.2.3", "192.0.2.4"),
    }
    records = [
        _wire_interface(
            "vpc10",
            "vpc",
            "accessVpcHost",
            accessVlan=10,
            peerSwitchId=peer_id,
        )
        for peer_id in ("SERIAL2", "SERIAL1", "SERIAL4", "SERIAL3")
    ]
    planner, recorder = _planner(
        switches=switches,
        responses=[
            {"interfaces": [records[0]]},
            {"interfaces": [records[1]]},
            {"interfaces": [records[2]]},
            {"interfaces": [records[3]]},
        ],
        vpc_pairs=pairs,
    )

    plan = planner.plan(
        [
            {
                "type": "vpc_access",
                "state": "overridden",
                "config": [],
            }
        ]
    )

    resource = plan.resources[0]
    assert len(resource.before) == 2
    assert len(resource.operations.deletes) == 2
    assert {(item.switch_ip, item.interface_name) for item in resource.operations.deletes} == {
        ("192.0.2.1", "vpc10"),
        ("192.0.2.3", "vpc10"),
    }
    assert len(recorder.calls) == 4


def test_opposite_primaries_on_the_same_vpc_pair_share_one_identity() -> None:
    """The unordered pair discriminator detects same-pair duplicate declarations."""
    pairs = {
        "192.0.2.1": ("192.0.2.1", "192.0.2.2"),
        "192.0.2.2": ("192.0.2.1", "192.0.2.2"),
    }
    planner, _recorder = _planner(vpc_pairs=pairs)

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1")]},
                {"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.2")]},
            ]
        )

    assert "duplicate_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


def test_twelve_family_plan_shares_one_inventory_fetch_per_switch() -> None:
    """The actual workflow path reduces twelve family inventories over two switches to two GETs."""

    def config(switch_ip: str, interface_name: str, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "switch_ip": switch_ip,
            "interface_name": interface_name,
            "config_data": {"network_os": {"policy": policy or {}}},
        }

    planner, recorder = _planner(
        responses=[
            {
                "interfaces": [
                    _wire_interface("Ethernet1/3", "ethernet", "routedHost", mode="routed", oper_mode="routed"),
                ]
            },
            {
                "interfaces": [
                    _wire_interface("Ethernet1/4", "ethernet", "routedHost", mode="routed", oper_mode="routed"),
                ]
            },
        ],
        vpc_pairs={"192.0.2.1": "192.0.2.2"},
    )
    resources = [
        {
            "type": "ethernet_access",
            "state": "merged",
            "config": [_ethernet("192.0.2.1", "Ethernet1/1")],
        },
        {
            "type": "ethernet_routed",
            "state": "merged",
            "config": [
                {
                    "switch_ip": "192.0.2.1",
                    "interface_name": "Ethernet1/5",
                    "config_data": {
                        "network_os": {
                            "network_os_type": "nx-os",
                            "policy": {"ip": "198.51.100.1", "prefix": 30},
                        }
                    },
                }
            ],
        },
        {
            "type": "ethernet_trunk_host",
            "state": "merged",
            "config": [_ethernet("192.0.2.2", "Ethernet1/2", trunk=True)],
        },
        {
            "type": "loopback",
            "state": "merged",
            "config": [_loopback("192.0.2.1", "loopback10")],
        },
        {
            "type": "port_channel_access",
            "state": "merged",
            "config": [config("192.0.2.1", "port-channel10", {"port_channel_mode": "active"})],
        },
        {
            "type": "port_channel_trunk_host",
            "state": "merged",
            "config": [config("192.0.2.2", "port-channel11", {"port_channel_mode": "active"})],
        },
        {
            "type": "port_channel_routed",
            "state": "merged",
            "config": [
                {
                    "switch_ip": "192.0.2.1",
                    "interface_name": "port-channel12",
                    "config_data": {
                        "network_os": {
                            "network_os_type": "nx-os",
                            "policy": {"port_channel_mode": "active"},
                        }
                    },
                }
            ],
        },
        {
            "type": "subinterface_managed",
            "state": "merged",
            "config": [config("192.0.2.1", "Ethernet1/3.10", {"vlan_id": 10})],
        },
        {
            "type": "subinterface_unmanaged",
            "state": "merged",
            "config": [config("192.0.2.2", "Ethernet1/4.20")],
        },
        {
            "type": "svi",
            "state": "merged",
            "config": [config("192.0.2.1", "vlan100")],
        },
        {
            "type": "vpc_access",
            "state": "merged",
            "config": [_vpc("192.0.2.1", "vpc10")],
        },
        {
            "type": "vpc_trunk_host",
            "state": "merged",
            "config": [config("192.0.2.1", "vpc11")],
        },
    ]

    plan = planner.plan(resources)

    assert len(plan.resources) == 12
    assert plan.mutation_count == 12
    assert plan.target_switch_ids == ("SERIAL1", "SERIAL2")
    assert plan.request_stats["interface_inventory_gets"] == 2
    assert len(recorder.calls) == 2


def test_overridden_still_rejects_an_unknown_configured_switch_before_inventory() -> None:
    """Fabric-wide scope cannot hide an invalid switch_ip in desired config."""
    planner, recorder = _planner()

    with pytest.raises(InterfaceWorkflowValidationError, match=r"resources\[0\].*192\.0\.2\.99"):
        planner.plan([{"type": "loopback", "state": "overridden", "config": [_loopback("192.0.2.99")]}])

    assert recorder.calls == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "deleted"])
def test_dot1q_empty_interface_group_fails_before_inventory(state: str) -> None:
    """An accidental empty group cannot turn into a fabric-wide override."""
    planner, recorder = _planner()

    with pytest.raises(InterfaceWorkflowValidationError, match="must name at least one interface"):
        planner.plan(
            [
                {
                    "type": "ethernet_dot1q_tunnel_host",
                    "state": state,
                    "config": [{"switch_ip": "192.0.2.1", "interface_names": []}],
                }
            ]
        )

    assert recorder.calls == []


@pytest.mark.parametrize("state", ["merged", "replaced"])
@pytest.mark.parametrize("source_policy,mode", [("accessHost", "access"), ("trunkHost", "trunk"), ("routedHost", "routed")])
def test_dot1q_transition_accepts_existing_nx_host_policies(state: str, source_policy: str, mode: str) -> None:
    """Dot1q uses the same guarded destination-family transition as other hosts."""
    current = _wire_interface("Ethernet1/1", "ethernet", source_policy, mode=mode, description="configured host")
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )

    plan = planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": state, "config": [_ethernet("192.0.2.1")]}])

    transition = plan.resources[0].transitions[0]
    assert transition.from_policy_type == source_policy
    assert transition.to_policy_type == "dot1qTunnelHost"
    assert plan.mutation_count == 1
    assert plan.request_stats["interface_inventory_gets"] == 1
    assert plan.request_stats["interface_summary_gets"] == 1
    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)


@pytest.mark.parametrize("state", ["merged", "replaced"])
@pytest.mark.parametrize(
    "resource_type,policy_type",
    [
        ("ethernet_access", "accessHost"),
        ("ethernet_trunk_host", "trunkHost"),
        ("ethernet_routed", "routedHost"),
    ],
)
def test_existing_ethernet_families_transition_out_of_dot1q(state: str, resource_type: str, policy_type: str) -> None:
    """Registering dot1q does not remove existing host transition paths."""
    current = _wire_interface("Ethernet1/1", "ethernet", "dot1qTunnelHost", mode="dot1qTunnel", accessVlan=150)
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    if resource_type == "ethernet_routed":
        config = {
            "switch_ip": "192.0.2.1",
            "interface_name": "Ethernet1/1",
            "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"ip": "198.51.100.1", "prefix": 30}}},
        }
    else:
        config = _ethernet("192.0.2.1", trunk=resource_type == "ethernet_trunk_host")

    plan = planner.plan([{"type": resource_type, "state": state, "config": [config]}])

    transition = plan.resources[0].transitions[0]
    assert transition.from_policy_type == "dot1qTunnelHost"
    assert transition.to_policy_type == policy_type
    assert plan.mutation_count == 1
    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)


@pytest.mark.parametrize(
    "policy_type,network_os_type",
    [
        ("iosXeTrunkHost", "ios-xe"),
        ("iosXeRoutedHost", "ios-xe"),
        ("foreignHost", "ios-xr"),
        ("foreignHost", "sonic"),
        ("foreignHost", "apic"),
        ("foreignHost", "other"),
    ],
)
@pytest.mark.parametrize("state", ["merged", "replaced", "deleted"])
def test_dot1q_rejects_observed_non_nx_os_interfaces_before_policy_rewrite(policy_type: str, network_os_type: str, state: str) -> None:
    """Identifier-only deletes must not enter another platform's reset path."""
    current = _wire_interface("Ethernet1/1", "ethernet", policy_type, network_os_type=network_os_type, adminState=True, speed="auto")
    planner, recorder = _planner(responses=[{"interfaces": [current]}])
    config = {"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]} if state == "deleted" else _ethernet("192.0.2.1")

    with pytest.raises(InterfaceWorkflowValidationError, match="supports NX-OS only"):
        planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": state, "config": [config]}])

    assert len(recorder.calls) == 1
    assert recorder.calls[0]["verb"] == HttpVerbEnum.GET


@pytest.mark.parametrize("platform", [PlatformType.IOS_XE, PlatformType.IOS_XR, PlatformType.SONIC, PlatformType.APIC, PlatformType.OTHER])
@pytest.mark.parametrize("state", ["merged", "replaced", "deleted"])
def test_dot1q_rejects_non_nx_os_switch_when_interface_is_absent(platform: PlatformType, state: str) -> None:
    """Cached platform evidence also protects an absent identifier-only target."""
    planner, recorder = _planner(responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": platform, "192.0.2.2": PlatformType.NX_OS}
    config = {"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]} if state == "deleted" else _ethernet("192.0.2.1")

    with pytest.raises(InterfaceWorkflowValidationError, match="supports NX-OS only"):
        planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": state, "config": [config]}])

    assert len(recorder.calls) == 1


@pytest.mark.parametrize("member_policy", ["dot1qTunnelPoMember", "dot1qTunnelVpcMember", "dot1qTunnelVpcPoMember"])
def test_dot1q_refuses_member_policy_transitions_before_summary(member_policy: str) -> None:
    """The new family owns Ethernet hosts, not dot1q aggregate members."""
    current = _wire_interface("Ethernet1/1", "ethernet", member_policy, portChannelId=10)
    current["operData"] = {"portChannelId": 10}
    planner, recorder = _planner(responses=[{"interfaces": [current]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="member of port-channel 10"):
        planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": "replaced", "config": [_ethernet("192.0.2.1")]}])

    assert len(recorder.calls) == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "deleted"])
def test_dot1q_refuses_fabric_owned_ethernet_policy(state: str) -> None:
    """A physical dot1q request cannot overwrite or reset an underlay link."""
    current = _wire_interface("Ethernet1/1", "ethernet", "numbered", mode="routed", ip="198.51.100.1", prefix=30)
    planner, recorder = _planner(
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    config = {"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]} if state == "deleted" else _ethernet("192.0.2.1")

    with pytest.raises(InterfaceWorkflowValidationError, match="system policy 'numbered'"):
        planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": state, "config": [config]}])

    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)


def test_dot1q_override_resets_only_omitted_host_policies(monkeypatch) -> None:
    """A fabric-wide dot1q override leaves other hosts and member policies alone."""
    dot1q = _wire_interface("Ethernet1/1", "ethernet", "dot1qTunnelHost", mode="dot1qTunnel", accessVlan=150)
    unrelated = [
        _wire_interface("Ethernet1/2", "ethernet", "accessHost", accessVlan=10),
        _wire_interface("Ethernet1/3", "ethernet", "trunkHost", allowedVlans="10-20"),
        _wire_interface("Ethernet1/4", "ethernet", "dot1qTunnelPoMember", portChannelId=10),
        _wire_interface("Ethernet1/5", "ethernet", "dot1qTunnelVpcMember", portChannelId=20),
        _wire_interface("Ethernet1/6", "ethernet", "dot1qTunnelVpcPoMember", portChannelId=30),
    ]
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"},
        responses=[{"interfaces": [dot1q, *unrelated]}, {"interfaces": []}],
    )
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: {})

    plan = planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": "overridden", "config": []}])

    assert plan.target_switch_ids == ("SERIAL1", "SERIAL2")
    assert [model.interface_name for model in plan.resources[0].operations.deletes] == ["Ethernet1/1"]
    assert len(plan.resources[0].before) == 1
    assert plan.request_stats["interface_inventory_gets"] == 2
    assert len(recorder.calls) == 2


@pytest.mark.parametrize("platform", [PlatformType.IOS_XE, PlatformType.IOS_XR, PlatformType.SONIC, PlatformType.APIC, PlatformType.OTHER])
@pytest.mark.parametrize("retain_primary", [False, True])
def test_dot1q_override_rejects_non_nx_os_omitted_targets(platform: PlatformType, retain_primary: bool) -> None:
    """Empty and partial overrides validate switch evidence for omitted resets."""
    primary = _wire_interface("Ethernet1/1", "ethernet", "dot1qTunnelHost", mode="dot1qTunnel", accessVlan=10)
    omitted = _wire_interface("Ethernet1/40", "ethernet", "dot1qTunnelHost", mode="dot1qTunnel", accessVlan=150)
    planner, recorder = _planner(responses=[{"interfaces": [primary]}, {"interfaces": [omitted]}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.NX_OS, "192.0.2.2": platform}
    desired = [_ethernet("192.0.2.1")] if retain_primary else []

    with pytest.raises(InterfaceWorkflowValidationError, match=r"supports NX-OS only; 192\.0\.2\.2/Ethernet1/40"):
        planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": "overridden", "config": desired}])

    assert len(recorder.calls) == 2
    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)


def test_dot1q_override_leaves_unrelated_non_nx_os_interfaces_untouched(monkeypatch) -> None:
    """The platform guard applies to selected dot1q hosts, not every fabric row."""
    dot1q = _wire_interface("Ethernet1/40", "ethernet", "dot1qTunnelHost", mode="dot1qTunnel", accessVlan=150)
    unrelated = _wire_interface("GigabitEthernet1/0/1", "ethernet", "iosXeRoutedHost", network_os_type="ios-xe")
    planner, recorder = _planner(responses=[{"interfaces": [dot1q]}, {"interfaces": [unrelated]}])
    planner.fabric_context._platform_map = {"192.0.2.1": PlatformType.NX_OS, "192.0.2.2": PlatformType.IOS_XE}
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: {})

    plan = planner.plan([{"type": "ethernet_dot1q_tunnel_host", "state": "overridden", "config": []}])

    assert [(item.switch_ip, item.interface_name) for item in plan.resources[0].operations.deletes] == [("192.0.2.1", "Ethernet1/40")]
    assert plan.request_stats["interface_inventory_gets"] == 2
    assert len(recorder.calls) == 2


def test_dot1q_absent_delete_keeps_unknown_platform_metadata_tolerance() -> None:
    """Missing platform metadata alone does not turn a safe no-op into a failure."""
    planner, recorder = _planner(responses=[{"interfaces": []}])
    planner.fabric_context._platform_map = {"192.0.2.1": None, "192.0.2.2": None}

    plan = planner.plan(
        [
            {
                "type": "ethernet_dot1q_tunnel_host",
                "state": "deleted",
                "config": [{"switch_ip": "192.0.2.1", "interface_names": ["Ethernet1/1"]}],
            }
        ]
    )

    assert plan.changed is False
    assert plan.mutation_count == 0
    assert len(recorder.calls) == 1


def _xe_tombstone(name: str, interface_type: str) -> dict[str, Any]:
    """Return the IOS-XE `interface_delete` row as ND 4.2.1.10 listed it on a Catalyst 9000v (lab capture 2026-11-10, issue #688)."""
    return {
        "configData": {
            "networkOS": {
                "networkOSType": "ios-xe",
                "policy": {"policyType": "userDefined", "templateConfig": {"ReadOnlyOnEdit": True}, "templateName": "interface_delete"},
            }
        },
        "interfaceName": name,
        "interfaceType": interface_type,
        "operData": {"adminStatus": "up", "operationalStatus": "up", "portChannelId": -1},
        "switchId": "SERIAL1",
    }


def _xe_preview(name: str, running: str, pending: str, expected: str, expected_lines: int) -> dict[str, Any]:
    """Return an `interfaceActions/preview` body in the shape ND 4.2.1.10 returned for an IOS-XE tombstone (issue #688)."""
    return {
        "configurationDiffs": [
            {
                "adminStatus": "up",
                "combinedConfigs": [
                    {"config": running, "configType": "RUNNING", "lines": len(running.splitlines())},
                    {"config": pending, "configType": "PENDING", "lines": len(pending.splitlines())},
                    {"config": expected, "configType": "EXPECTED", "lines": expected_lines},
                ],
                "fabricName": "fabric_1",
                "interfaceName": name,
                "message": "",
                "operationalStatus": "up",
                "status": "success",
                "switchId": "SERIAL1",
                "switchName": "C1_LE1",
            }
        ]
    }


@pytest.mark.parametrize(
    "family,requested,wire_name,interface_type,running,pending,expected,expected_lines,proof_published",
    [
        (
            "loopback",
            "loopback206",
            "Loopback206",
            "loopback",
            "interface Loopback206\r\n ip address 10.100.206.1 255.255.255.255\r\nend\r\n",
            "no interface Loopback206\n",
            "<font color='red'><strike>interface Loopback206\n</strike></font>",
            2,
            True,
        ),
        (
            "svi",
            "vlan982",
            "Vlan982",
            "svi",
            "interface Vlan982\r\n ip address 10.99.82.1 255.255.255.0\r\n no ip redirects\r\n no ipv6 redirects\r\nend\r\n",
            "no interface Vlan982\nno vlan 982\n",
            "<font color='red'><strike>interface vlan982\n</strike></font><font color='red'><strike>vlan 982\n</strike></font>",
            3,
            False,
        ),
    ],
)
def test_deleted_ios_xe_logical_tombstone_replays_staged_removal(
    monkeypatch, family, requested, wire_name, interface_type, running, pending, expected, expected_lines, proof_published
) -> None:
    """
    # Summary

    Verify a loopback or SVI deletion staged on IOS-XE is replayed as a staged delete target instead of failing safety validation (issue #688).

    ## Test

    - ND lists the canonical-case `userDefined` / `interface_delete` tombstone with `networkOSType` `ios-xe`
    - The scoped preview shows the running header and the pending `no interface` (plus `no vlan` for the SVI)
    - `plan()` reports no mutation, names the interface as a staged delete target, and requests no interface summary
    - The strict current-observation proof is published only when the expected CLI is one struck-through block

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    - InterfaceWorkflowPlanner._record_current_logical_deletion()
    """
    tombstone = _xe_tombstone(wire_name, interface_type)
    preview = _xe_preview(wire_name, running, pending, expected, expected_lines)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone]}])

    plan = planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": requested}]}])

    assert not plan.changed
    assert plan.staged_delete_targets == ((requested, "SERIAL1"),)
    assert [proof.interface_name for proof in plan.logical_staged_deletions] == ([requested] if proof_published else [])
    assert not any("/interfacesSummary" in str(call.get("path")) for call in recorder.calls)


def test_deleted_ios_xe_tombstone_with_foreign_pending_command_is_not_replayed(monkeypatch) -> None:
    """
    # Summary

    Verify the IOS-XE tombstone replay keeps the exact-preview requirement: any pending command beyond the removal refuses the replay.

    ## Test

    - ND lists an IOS-XE loopback tombstone
    - The scoped preview carries an extra pending command after `no interface`
    - `_staged_logical_delete_echo()` returns False

    ## Classes and Methods

    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    tombstone = _xe_tombstone("Loopback206", "loopback")
    preview = _xe_preview(
        "Loopback206",
        "interface Loopback206\r\nend\r\n",
        "no interface Loopback206\n",
        "<font color='red'><strike>interface Loopback206\n</strike></font>",
        2,
    )
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone]}])
    plan = planner.plan([{"type": "loopback", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "loopback206"}]}])
    assert plan.staged_delete_targets == (("loopback206", "SERIAL1"),)

    preview["configurationDiffs"][0]["combinedConfigs"][1]["config"] += "interface GigabitEthernet1/0/7\nshutdown\n"

    assert not planner._staged_logical_delete_echo(
        plan.resources[0], next(iter(plan.resources[0].proposed)), (("SERIAL1", tombstone),), planner._inventory(), set()
    )


def test_deleted_ios_xe_port_channel_tombstone_is_not_replayed(monkeypatch) -> None:
    """
    # Summary

    Verify the IOS-XE widening stops at loopback and SVI: the port-channel member validation is NX-OS CLI, so an IOS-XE port-channel tombstone is not replayed.

    ## Test

    - ND lists an IOS-XE port-channel tombstone with an exact pending removal
    - `_staged_logical_delete_echo()` returns False without requesting a preview

    ## Classes and Methods

    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    tombstone = _xe_tombstone("Port-channel21", "portChannel")
    previews: list[Any] = []
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, payload: previews.append(payload))
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone]}])
    resources = planner._validate_resource_groups(
        [{"type": "port_channel_routed", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel21"}]}]
    )
    _index, adapter, _state, proposed = resources[0]
    resource = SimpleNamespace(state="deleted", adapter=adapter, orchestrator=None, resource_index=0, resource_type="port_channel_routed")

    assert not planner._staged_logical_delete_echo(resource, next(iter(proposed)), (("SERIAL1", tombstone),), {}, {("SERIAL1", "21")})
    assert not previews


def _nothing_pending_preview(name: str) -> dict[str, Any]:
    """Return an `interfaceActions/preview` body that succeeds with zero pending lines (lab capture 2026-11-10, ND 4.2.1.10, issue #688)."""
    return {
        "configurationDiffs": [
            {
                "adminStatus": "up",
                "combinedConfigs": [{"config": "", "configType": "PENDING", "lines": 0}, {"config": "", "configType": "EXPECTED", "lines": 0}],
                "fabricName": "fabric_1",
                "interfaceName": name,
                "message": "",
                "operationalStatus": "up",
                "status": "success",
                "switchId": "SERIAL1",
                "switchName": "C1_LE1",
            }
        ]
    }


def _policyless_row(name: str, interface_type: str, network_os_type: str) -> dict[str, Any]:
    """Return a loopback or SVI row as ND lists it without a policy (`mode: unknown`, stale `operData`)."""
    return {
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": network_os_type}},
        "interfaceName": name,
        "interfaceType": interface_type,
        "operData": {"adminStatus": "up", "ipAddress": "10.100.207.1/32", "operationalStatus": "up"},
        "switchId": "SERIAL1",
    }


@pytest.mark.parametrize(
    "family,name,interface_type,network_os_type",
    [
        ("loopback", "loopback207", "loopback", "nx-os"),
        ("svi", "vlan983", "svi", "nx-os"),
        ("loopback", "Loopback207", "loopback", "ios-xe"),
        ("svi", "Vlan1", "svi", "ios-xe"),
    ],
)
def test_deleted_policyless_logical_row_is_already_absent(monkeypatch, family, name, interface_type, network_os_type) -> None:
    """
    # Summary

    Verify a loopback or SVI row that carries no policy is treated as already absent by `state: deleted`, as the standalone modules do (issue #688).

    ## Test

    - ND lists the interface with `mode: unknown`, no `policy`, and stale `operData` (the row it keeps after a deployed removal)
    - The scoped preview of that exact name succeeds and reports zero pending lines
    - `plan()` reports no mutation, no staged delete target, and raises no safety validation error
    - Exactly one preview is requested for the row, and no interface summary

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    row = _policyless_row(name, interface_type, network_os_type)
    previews: list[Any] = []

    def preview(_self, payload):
        previews.append(payload)
        return _nothing_pending_preview(name)

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", preview)
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [row]}])

    plan = planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": name.lower()}]}])

    assert not plan.changed
    assert not plan.staged_delete_targets
    assert not plan.resources[0].operations.deletes
    assert previews == [{"interfaces": [{"interfaceName": name.lower(), "switchId": "SERIAL1"}]}]
    assert len(recorder.calls) == 1


@pytest.mark.parametrize(
    "family,requested,wire_name,interface_type,network_os_type,running,pending",
    [
        ("loopback", "loopback207", "loopback207", "loopback", "nx-os", "interface loopback207\n  ip address 10.100.207.1/32\n", "no interface loopback207\n"),
        ("svi", "vlan983", "Vlan983", "svi", "ios-xe", "interface Vlan983\r\n no ip address\r\nend\r\n", "no interface Vlan983\nno vlan 983\n"),
    ],
)
def test_deleted_policyless_logical_row_with_pending_removal_is_staged(
    monkeypatch, family, requested, wire_name, interface_type, network_os_type, running, pending
) -> None:
    """
    # Summary

    Verify a policy-less loopback or SVI row whose removal is still pending is named as a staged delete target, whatever the switch sync status says.

    ## Test

    - ND lists the interface without a policy (a removal staged before ND discovered the interface)
    - The scoped preview shows the running header and the pending `no interface` (plus `no vlan` for the SVI)
    - The switch inventory carries no `configSyncStatus`
    - `plan()` reports no mutation and names the interface as a staged delete target, so the coordinator deploys it

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    row = _policyless_row(wire_name, interface_type, network_os_type)
    preview = _xe_preview(wire_name, running, pending, "", 0)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [row]}])

    plan = planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": requested}]}])

    assert not plan.changed
    assert plan.staged_delete_targets == ((requested, "SERIAL1"),)
    assert not plan.logical_staged_deletions
    assert not plan.resources[0].operations.deletes
    assert not any("/interfacesSummary" in str(call.get("path")) for call in recorder.calls)


@pytest.mark.parametrize(
    "pending",
    ["no interface loopback207\ninterface Ethernet1/7\nshutdown\n", "interface loopback207\n  ip address 10.100.207.9/32\n"],
)
def test_deleted_policyless_logical_row_with_foreign_pending_command_is_rejected(monkeypatch, pending) -> None:
    """
    # Summary

    Verify a policy-less loopback row is neither skipped nor deployed when its preview carries pending commands other than its own removal.

    ## Test

    - ND lists the loopback without a policy
    - The scoped preview carries a pending command that is not the removal of that interface
    - `plan()` raises `InterfaceWorkflowValidationError` naming the interface

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    row = _policyless_row("loopback207", "loopback", "nx-os")
    preview = _xe_preview("loopback207", "interface loopback207\n", pending, "", 0)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [row]}])

    with pytest.raises(InterfaceWorkflowValidationError, match="cannot delete loopback207: ND lists it without a policy"):
        planner.plan([{"type": "loopback", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "loopback207"}]}])


def test_deleted_policyless_port_channel_row_still_fails_safety_validation() -> None:
    """
    # Summary

    Verify the policy-less exemption is limited to loopback and SVI: a policy-less port-channel row keeps failing safety validation.

    ## Test

    - ND lists a port-channel with no `policy`
    - `plan()` raises `InterfaceWorkflowValidationError` naming the missing policy type

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._candidate_safety_errors()
    """
    row = {
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": "nx-os"}},
        "interfaceName": "port-channel21",
        "interfaceType": "portChannel",
        "switchId": "SERIAL1",
    }
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [row]}],
        summary_responses={"SERIAL1": {"interfaces": [{"interfaceName": "port-channel21", "interfaceType": "portChannel", "switchId": "SERIAL1"}]}},
    )
    _set_non_vpc_topology(planner)

    with pytest.raises(InterfaceWorkflowValidationError, match="the current policy type is missing"):
        planner.plan([{"type": "port_channel_routed", "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": "port-channel21"}]}])


@pytest.mark.parametrize(
    "family,requested,wire_name,interface_type",
    [("loopback", "loopback206", "Loopback206", "loopback"), ("svi", "vlan982", "Vlan982", "svi")],
)
def test_deleted_logical_tombstone_with_nothing_pending_is_already_absent(monkeypatch, family, requested, wire_name, interface_type) -> None:
    """
    # Summary

    Verify a tombstone ND still lists just after its removal was deployed is treated as already absent (issue #688).

    ## Test

    - ND lists the `userDefined` / `interface_delete` tombstone for a few seconds after the deploy that pushed `no interface`
    - The scoped preview succeeds and reports zero pending lines (lab capture 2026-11-10, ND 4.2.1.10)
    - `plan()` reports no mutation and no staged delete target, and requests no interface summary

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan()
    - InterfaceWorkflowPlanner._staged_logical_delete_echo()
    """
    tombstone = _xe_tombstone(wire_name, interface_type)
    preview = {
        "configurationDiffs": [
            {
                "adminStatus": "up",
                "combinedConfigs": [{"config": "", "configType": "PENDING", "lines": 0}, {"config": "", "configType": "EXPECTED", "lines": 0}],
                "fabricName": "fabric_1",
                "interfaceName": wire_name,
                "message": "",
                "operationalStatus": "up",
                "status": "success",
                "switchId": "SERIAL1",
                "switchName": "C1_LE1",
            }
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [tombstone]}])

    plan = planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": requested}]}])

    assert not plan.changed
    assert not plan.staged_delete_targets
    assert not plan.logical_staged_deletions
    assert not plan.resources[0].operations.deletes


# =============================================================================
# Test: MPLS Handoff precondition reaches the planner's safety hook (PR #596)
# =============================================================================

HANDOFF_OFF_PLAN = r"MPLS Handoff is disabled on fabric 'fabric_1'; mplsLoopback requires it for loopback207 \(192\.0\.2\.1\)"


def _mpls_loopback(switch_ip: str, name: str = "loopback207") -> dict[str, Any]:
    return _loopback(switch_ip, name, policy_type="mplsLoopback", policy={"ip": "10.3.3.1/32"})


def test_check_mode_planning_rejects_new_mpls_loopback_when_handoff_is_disabled() -> None:
    """The planner's safety hook applies the MPLS Handoff precondition, so a dry run refuses what normal execution refuses."""
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": []}])
    planner.fabric_context._fabric_details = {"name": "fabric_1", "management": {"type": "vxlanIbgp", "mplsHandoff": False}}

    with pytest.raises(InterfaceWorkflowValidationError, match=HANDOFF_OFF_PLAN):
        planner.plan([{"type": "loopback", "state": "merged", "config": [_mpls_loopback("192.0.2.1")]}])

    assert len(recorder.calls) == 1
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_check_mode_planning_rejects_mpls_conversion_when_handoff_is_disabled() -> None:
    """A `replaced` conversion of a plain loopback to `mplsLoopback` is refused by the same hook, before any write."""
    current = _wire_loopback("loopback207", "loopback", ip="10.3.3.1/32")
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [current]}],
        summary_responses={"SERIAL1": {"interfaces": [_summary_row(current, "SERIAL1")]}},
    )
    planner.fabric_context._fabric_details = {"name": "fabric_1", "management": {"type": "vxlanIbgp", "mplsHandoff": False}}

    with pytest.raises(InterfaceWorkflowValidationError, match=HANDOFF_OFF_PLAN):
        planner.plan([{"type": "loopback", "state": "replaced", "config": [_mpls_loopback("192.0.2.1")]}])

    assert len(recorder.calls) == 1
    assert {getattr(call["verb"], "value", call["verb"]) for call in recorder.calls} == {"GET"}


def test_check_mode_planning_keeps_an_unchanged_mpls_loopback_a_no_op() -> None:
    """An `mplsLoopback` that already is one plans as unchanged and never fetches the fabric body (the recorder holds no such response)."""
    current = _wire_loopback("loopback207", "mplsLoopback", ip="10.3.3.1/32", adminState=True, dciRoutingProtocol="isis", dciRoutingTag="MPLS_UNDERLAY")
    planner, recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": [current]}])

    plan = planner.plan([{"type": "loopback", "state": "merged", "config": [_mpls_loopback("192.0.2.1")]}])

    assert plan.changed is False
    assert len(recorder.calls) == 1


@pytest.mark.parametrize("family", ["port_channel_dot1q_tunnel_host", "vpc_dot1q_tunnel"])
@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_dot1q_aggregate_create_uses_one_cached_inventory_per_switch(family, state):
    """New parent families use the shared snapshot and never deploy during planning."""
    paired = family == "vpc_dot1q_tunnel"
    planner, recorder = _planner(vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")} if paired else None)
    planner.rest_send_factory = _versioned_rest_send_factory("4.3.1.175")
    configs = (
        [_vpc("192.0.2.1", peer1_members=["Ethernet1/10"], peer2_members=["Ethernet1/10"])]
        if paired
        else [_port_channel(address, "port-channel12", ["Ethernet1/10"]) for address in ("192.0.2.1", "192.0.2.2")]
    )
    plan = planner.plan([{"type": family, "state": state, "config": configs}])
    assert len(plan.resources[0].operations.creates) == (1 if paired else 2)
    assert plan.request_stats["interface_inventory_gets"] == 2
    assert all(call["verb"] == HttpVerbEnum.GET for call in recorder.calls)
    assert {item.config_data.network_os.policy.policy_type for item in plan.resources[0].operations.creates} == {
        "dot1qTunnelVpc" if paired else "dot1qTunnelPoHost"
    }


@pytest.mark.parametrize("family,name", [("port_channel_dot1q_tunnel_host", "port-channel12"), ("vpc_dot1q_tunnel", "vpc12")])
def test_dot1q_aggregate_identifier_delete_rejects_non_nx_os_inventory(family, name):
    current = _wire_interface(name, "vpc" if family.startswith("vpc") else "portChannel", "foreignPolicy", network_os_type="ios-xe")
    planner, _recorder = _planner(
        responses=[{"interfaces": [current]}, {"interfaces": [current]}],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")} if family.startswith("vpc") else None,
    )
    with pytest.raises(InterfaceWorkflowValidationError, match="supports NX-OS only"):
        planner.plan([{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": name}]}])


@pytest.mark.parametrize("with_member", [False, True, "implicit_default", "explicit1500", "explicit9000", "unproven_mode", "old_family"])
def test_dot1q_port_channel_staged_delete_publishes_exact_current_receipt(monkeypatch, with_member):
    """A retry can recognize an accepted parent removal without deleting it twice."""
    from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator

    name = "port-channel922"
    tombstone = {
        "switchId": "SERIAL1",
        "interfaceName": name,
        "interfaceType": "portChannel",
        "configData": {"networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "userDefined", "templateName": "interface_delete"}}},
    }
    preview = {
        "configurationDiffs": [
            {
                "switchId": "SERIAL1",
                "interfaceName": name,
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": f"interface {name}\n switchport mode dot1q-tunnel\n", "lines": 2},
                    {"configType": "pending", "config": f"no interface {name}\nconfigure terminal\n", "lines": 2},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        ],
    }
    inventory = [tombstone]
    if with_member:
        member = _wire_interface("Ethernet1/46", "ethernet", "trunkHost", mode="trunk", allowedVlans="none")
        member["switchId"] = "SERIAL1"
        member["operData"] = {"portChannelId": 922}
        inventory.append(member)
        preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] += (
            "interface Ethernet1/46\n channel-group 922 mode active\n mtu 9216\n" " spanning-tree bpdufilter enable\n switchport mode dot1q-tunnel\n"
        )
        if with_member == "implicit_default":
            preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] = preview["configurationDiffs"][0]["combinedConfigs"][0]["config"].replace(
                " mtu 9216\n", ""
            )
        elif with_member in {"explicit1500", "explicit9000", "unproven_mode"}:
            current_running = preview["configurationDiffs"][0]["combinedConfigs"][0]["config"]
            if with_member == "unproven_mode":
                current_running = current_running.replace(" switchport mode dot1q-tunnel\n", "")
            else:
                current_running = current_running.replace("mtu 9216", "mtu " + with_member.removeprefix("explicit"))
            preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] = current_running
        pending = (
            "no interface port-channel922\ninterface Ethernet1/46\n no channel-group 922 force mode active\n"
            " no mtu 9216\n no spanning-tree bpdufilter enable\n no switchport mode dot1q-tunnel\n"
            " switchport\n switchport mode trunk\n switchport trunk allowed vlan none\n"
            " spanning-tree port type edge trunk\n no shutdown\nconfigure terminal\n"
        )
        preview["configurationDiffs"][0]["combinedConfigs"][1].update(config=pending, lines=len(pending.splitlines()))
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: preview)
    planner, _recorder = _planner(switches={"192.0.2.1": "SERIAL1"}, responses=[{"interfaces": inventory}])
    family = "port_channel_access" if with_member == "old_family" else "port_channel_dot1q_tunnel_host"
    request = [{"type": family, "state": "deleted", "config": [{"switch_ip": "192.0.2.1", "interface_name": name}]}]
    if with_member in {"explicit1500", "explicit9000", "unproven_mode", "old_family"}:
        adapter = INTERFACE_FAMILY_ADAPTERS[family]
        desired = next(iter(adapter.validate_config(request[0]["config"], "deleted", 0)))
        resource = SimpleNamespace(
            state="deleted",
            adapter=adapter,
            resource_type=family,
            resource_index=0,
            orchestrator=adapter.build_orchestrator(rest_send=RestSend({"fabric_name": "fabric_1", "check_mode": True}), snapshot=planner.snapshot),
        )
        assert not planner._staged_logical_delete_echo(resource, desired, (("SERIAL1", tombstone),), planner._inventory(), {("SERIAL1", "922")})
        return
    plan = planner.plan(request)
    assert not plan.changed
    assert len(plan.logical_staged_deletions) == 1
    (receipt,) = InterfaceWorkflowCoordinator._staged_deletions(plan)
    assert receipt["type"] == "port_channel_dot1q_tunnel_host"
    assert receipt["interface_name"] == name and receipt["switch_id"] == "SERIAL1"
    assert receipt["status"] == "staged"


def test_planner_shares_discovered_pairs_with_every_vpc_orchestrator():
    """Issue #648: the pair-readiness gate must reuse the coordinator's discovered-pair read instead of fetching per orchestrator."""
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"},
        vpc_pairs={"192.0.2.1": "SERIAL2", "192.0.2.2": "SERIAL1"},
    )

    workflow_plan = planner.plan(
        [
            {
                "type": "vpc_access",
                "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc10", "config_data": {"network_os": {"policy": {"access_vlan": 10}}}}],
            },
            {
                "type": "vpc_trunk_host",
                "config": [{"switch_ip": "192.0.2.2", "interface_name": "vpc20", "config_data": {"network_os": {"policy": {"allowed_vlans": "10-20"}}}}],
            },
        ]
    )

    access_orchestrator, trunk_orchestrator = (resource.orchestrator for resource in workflow_plan.resources)
    assert access_orchestrator._discovered_pair_keys == {frozenset({"SERIAL1", "SERIAL2"})}
    assert trunk_orchestrator._discovered_pair_keys is access_orchestrator._discovered_pair_keys
    assert all("vpcPairs" not in request["path"] for request in recorder.calls)


def test_planner_without_discovered_pairs_rejects_intent_only_vpc_pair():
    """Issue #648: a vPC pair missing from the discovered set fails the plan before any mutation."""
    planner, _recorder = _planner(
        switches={"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"},
        vpc_pairs={"192.0.2.1": "SERIAL2", "192.0.2.2": "SERIAL1"},
    )
    planner.vpc_discovered_pairs = set()

    with pytest.raises(InterfaceWorkflowValidationError, match=r"not discovered on the switches.*nd_manage_vpc_pair"):
        planner.plan(
            [
                {
                    "type": "vpc_access",
                    "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc10", "config_data": {"network_os": {"policy": {"access_vlan": 10}}}}],
                }
            ]
        )


def test_planner_stages_vpc_on_undiscovered_pair_when_the_workflow_does_not_deploy():
    """A staging-only workflow passes no discovered set: the gate does not apply and no orchestrator reads the view itself."""
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"},
        vpc_pairs={"192.0.2.1": "SERIAL2", "192.0.2.2": "SERIAL1"},
    )
    planner.vpc_discovered_pairs = None

    workflow_plan = planner.plan(
        [
            {
                "type": "vpc_access",
                "config": [{"switch_ip": "192.0.2.1", "interface_name": "vpc10", "config_data": {"network_os": {"policy": {"access_vlan": 10}}}}],
            }
        ]
    )

    assert workflow_plan.changed is True
    assert workflow_plan.resources[0].orchestrator._discovered_pair_keys is None
    assert all("vpcPairs" not in request["path"] for request in recorder.calls)


@pytest.mark.parametrize("deploys", [True, False])
def test_planner_gates_unchanged_staged_vpc_only_when_the_workflow_deploys(deploys: bool):
    """A deploying workflow ships staged vPC intent it does not mutate, so an unchanged vPC on an undiscovered pair is refused too."""
    policy = {"mode": "trunk", "allowedVlans": "10-20"}
    planner, _recorder = _planner(
        responses=[
            {"interfaces": [_wire_interface("vpc10", "vpc", "trunkVpcHost", **policy)]},
            {"interfaces": [_wire_interface("vpc10", "vpc", "trunkVpcHost", **policy)]},
        ],
        vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")},
    )
    planner.vpc_discovered_pairs = set() if deploys else None
    resources = [{"type": "vpc_trunk_host", "state": "merged", "config": [_vpc("192.0.2.1", trunk=True)]}]

    if deploys:
        with pytest.raises(InterfaceWorkflowValidationError, match=r"not discovered on the switches.*nd_manage_vpc_pair"):
            planner.plan(resources)
    else:
        assert planner.plan(resources).changed is False


def _external_ethernet_planner(*, current=None, extra_rows=(), switch=None, summary=None, details=None):
    current = current or {
        "interfaceName": "Ethernet1/40",
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": "nx-os"}},
        "operData": {"portChannelId": -1},
    }
    planner, recorder = _planner(
        switches={"192.0.2.1": "SERIAL1"},
        responses=[{"interfaces": [current, *extra_rows]}],
        summary_responses={"SERIAL1": {"interfaces": [summary if summary is not None else _summary_row(current, "SERIAL1")]}},
    )
    context = planner.fabric_context
    context._fabric_summary = {"local": True, "type": "externalConnectivity", "fabricStatus": "default"}
    context._fabric_details = (
        details
        if details is not None
        else {
            "name": "fabric_1",
            "category": "fabric",
            "management": {"type": "externalConnectivity", "monitoredMode": False},
        }
    )
    context._switches = [
        (
            switch
            if switch is not None
            else {
                "switchId": "SERIAL1",
                "serialNumber": "SERIAL1",
                "fabricName": "fabric_1",
                "fabricType": "externalConnectivity",
                "fabricManagementIp": "192.0.2.1",
                "additionalData": {"platformType": "nx-os", "configSyncStatus": "inSync"},
            }
        )
    ]
    return planner, recorder


def _external_ethernet_resources(family="ethernet_access", state="replaced"):
    mode, policy = {
        "ethernet_access": ("access", "accessHost"),
        "ethernet_trunk_host": ("trunk", "trunkHost"),
        "ethernet_routed": ("routed", "routedHost"),
        "ethernet_dot1q_tunnel_host": ("dot1qTunnel", "dot1qTunnelHost"),
    }[family]
    selector = {"interface_name": "Ethernet1/40"} if mode == "routed" else {"interface_names": ["Ethernet1/40"]}
    return [
        {
            "type": family,
            "state": state,
            "config": [
                {
                    "switch_ip": "192.0.2.1",
                    **selector,
                    "config_data": {
                        "mode": mode,
                        "network_os": {
                            "network_os_type": "nx-os",
                            "policy": {"policy_type": policy, "description": "External host port"},
                        },
                    },
                }
            ],
        }
    ]


@pytest.mark.parametrize("family", ("ethernet_access", "ethernet_trunk_host", "ethernet_routed", "ethernet_dot1q_tunnel_host"))
@pytest.mark.parametrize("state", ("merged", "replaced"))
def test_external_policyless_nxos_ethernet_retains_guarded_native_create(monkeypatch, family, state):
    planner, recorder = _external_ethernet_planner()
    link_calls = []

    def read_links(_self, path, verb, *_args, **_kwargs):
        assert verb is HttpVerbEnum.GET
        assert "/links?" in path
        link_calls.append(path)
        return {"links": [], "meta": {"counts": {"total": 0, "remaining": 0}}}

    monkeypatch.setattr(EthernetBaseOrchestrator, "_request", read_links)

    plan = planner.plan(_external_ethernet_resources(family, state))

    (resource,) = plan.resources
    assert not resource.before
    assert [(item.switch_ip, item.interface_name) for item in resource.operations.creates] == [("192.0.2.1", "Ethernet1/40")]
    assert not resource.transitions and not resource.operations.deletes
    assert plan.request_stats["interface_summary_gets"] == 1
    assert len(link_calls) == 1
    assert all(call["verb"] is HttpVerbEnum.GET for call in recorder.calls)


@pytest.mark.parametrize(
    "change,error",
    [
        ("fabric-type", "current policy type is missing"),
        ("monitor-mode", "verified managed External fabric"),
        ("platform", "one managed External NX-OS switch"),
        ("block", "blockConfig is not false"),
        ("rbac", "rbacAccessible is not true"),
        ("summary-conflict", "raw and summary records disagree"),
        ("aggregate", "while it is a member of port-channel 61"),
        ("child", "while child subinterfaces exist"),
        ("uplink", "endpoint of an observed fabric link"),
        ("incomplete-links", "requires complete fabric link pagination"),
    ],
)
@pytest.mark.parametrize("family", ("ethernet_access", "ethernet_routed", "ethernet_dot1q_tunnel_host"))
def test_external_policyless_ethernet_creation_refuses_unproven_ports(monkeypatch, change, error, family):
    current = {
        "interfaceName": "Ethernet1/40",
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": "nx-os"}},
        "operData": {"portChannelId": 61 if change == "aggregate" else -1},
    }
    summary = _summary_row(current, "SERIAL1")
    if change == "block":
        summary["blockConfig"] = True
    if change == "rbac":
        summary["rbacAccessible"] = False
    if change == "summary-conflict":
        summary["policyType"] = "trunkHost"
    children = (
        (
            {
                "interfaceName": "Ethernet1/40.100",
                "interfaceType": "subInterface",
                "switchId": "SERIAL1",
                "configData": {"mode": "unknown", "networkOS": {"networkOSType": "nx-os"}},
            },
        )
        if change == "child"
        else ()
    )
    planner, recorder = _external_ethernet_planner(current=current, extra_rows=children, summary=summary)
    context = planner.fabric_context
    if change == "fabric-type":
        context._fabric_summary["type"] = "vxlanIbgp"
    if change == "monitor-mode":
        context._fabric_details["management"]["monitoredMode"] = True
    if change == "platform":
        context._switches[0]["additionalData"]["platformType"] = "ios-xe"

    def read_links(_self, path, verb, *_args, **_kwargs):
        assert verb is HttpVerbEnum.GET
        assert "/links?" in path
        links = (
            [{"linkId": "UL-40", "srcSwitchId": "SERIAL1", "srcInterfaceName": "Eth1/40", "dstSwitchId": "NEIGHBOR", "dstInterfaceName": "Ethernet1/2"}]
            if change == "uplink"
            else []
        )
        remaining = 1 if change == "incomplete-links" else 0
        return {"links": links, "meta": {"counts": {"total": len(links) + remaining, "remaining": remaining}}}

    monkeypatch.setattr(EthernetBaseOrchestrator, "_request", read_links)

    with pytest.raises((InterfaceWorkflowValidationError, ValueError), match=error):
        planner.plan(_external_ethernet_resources(family))
    assert all(call["verb"] is HttpVerbEnum.GET for call in recorder.calls)
