# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the switch-role default in the aggregate interface workflow (issue #723).

A physical ethernet delete is a no-op only when the port already is the default for its switch role; a defaults-only port of the other
mode is reset to the role default.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_reset import ai_ebgp_reset_target
from ansible_collections.cisco.nd.plugins.module_utils.interface_observed_satisfaction import observed_satisfaction
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.test_ethernet_role_reset_target import NX_ROUTED_421, NX_ROUTED_431
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_planner import _planner

# Untouched default trunk ports as ND lists them on a leaf (lab echo 2026-12-01); 4.3.1 omits `ptp`.
NX_TRUNK_421 = {
    "adminState": True,
    "allowedVlans": "none",
    "bpduGuard": "default",
    "mtu": "jumbo",
    "netflow": False,
    "policyType": "trunkHost",
    "portTypeEdgeTrunk": True,
    "ptp": False,
    "speed": "auto",
}
NX_TRUNK_431 = {key: value for key, value in NX_TRUNK_421.items() if key != "ptp"}

SWITCH_IP = "192.0.2.1"
SWITCH_ID = "SERIAL1"
NAME = "Ethernet1/60"


def _row(mode: str, policy: dict) -> dict:
    """Build one interface inventory row."""
    return {
        "interfaceName": NAME,
        "interfaceType": "ethernet",
        "switchId": SWITCH_ID,
        "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": deepcopy(policy)}},
    }


def _plan(resource_type: str, role, row: dict):
    """Plan `state: deleted` for the one port on a switch with `role`."""
    planner, recorder = _planner(switches={SWITCH_IP: SWITCH_ID}, responses=[{"interfaces": [deepcopy(row)]}])
    record = {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP}
    if role is not None:
        record["switchRole"] = role
    planner.fabric_context._switch_records_by_id = {SWITCH_ID: record}
    item = {"switch_ip": SWITCH_IP, "interface_name": NAME} if resource_type == "ethernet_routed" else {"switch_ip": SWITCH_IP, "interface_names": [NAME]}
    resources = [{"type": resource_type, "state": "deleted", "config": [item]}]
    return planner, planner.plan(resources), recorder, resources


@pytest.mark.parametrize(
    ("resource_type", "role", "mode", "policy", "mutations"),
    [
        ("ethernet_routed", "borderGateway", "routed", NX_ROUTED_421, 0),
        ("ethernet_routed", "borderGateway", "routed", NX_ROUTED_431, 0),
        ("ethernet_routed", "spine", "routed", NX_ROUTED_431, 0),
        ("ethernet_routed", "leaf", "routed", NX_ROUTED_421, 1),
        ("ethernet_routed", None, "routed", NX_ROUTED_421, 1),
        ("ethernet_trunk_host", "leaf", "trunk", NX_TRUNK_421, 0),
        ("ethernet_trunk_host", None, "trunk", NX_TRUNK_431, 0),
        ("ethernet_trunk_host", "borderGateway", "trunk", NX_TRUNK_421, 1),
        ("ethernet_trunk_host", "spine", "trunk", NX_TRUNK_431, 1),
    ],
)
def test_interface_workflow_role_default_00100(resource_type, role, mode, policy, mutations) -> None:
    """
    # Summary

    Verify the workflow planner treats a named physical delete as a no-op only when the port already is the default for its switch
    role, and plans a reset when the port sits at the defaults of the other mode.

    ## Test

    - One defaults-only port is deleted through the workflow on a switch with each role
    - Routed default on a spine or border role, trunk default on a leaf or role-less switch: no mutation
    - Routed default on a leaf or role-less switch, trunk default on a spine or border role: one mutation

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    _planner_instance, plan, _recorder, _resources = _plan(resource_type, role, _row(mode, policy))
    assert plan.mutation_count == mutations
    assert plan.changed is bool(mutations)


def test_interface_workflow_role_default_00110() -> None:
    """
    # Summary

    Verify a workflow delete of a defaults-only trunk port on a border gateway is queued for the routed reset PUT, not normalize.

    ## Test

    - The planned delete is executed on the resource's orchestrator
    - The pair is in the per-interface reset queue and the normalize queue is empty

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - EthernetBaseOrchestrator.delete
    """
    row = _row("trunk", NX_TRUNK_421)
    _planner_instance, plan, _recorder, _resources = _plan("ethernet_trunk_host", "borderGateway", row)
    resource = plan.resources[0]
    resource.orchestrator.delete(next(iter(resource.operations.deletes)), existing_data=row)
    assert resource.orchestrator.pending_resets == ((NAME, SWITCH_ID),)
    assert resource.orchestrator.pending_normalizes == ()


@pytest.mark.parametrize(
    ("resource_type", "role", "mode", "policy", "declined_for_role"),
    [
        ("ethernet_trunk_host", "leaf", "trunk", NX_TRUNK_421, False),
        ("ethernet_routed", "borderGateway", "routed", NX_ROUTED_421, True),
    ],
    ids=["trunk-default-on-leaf", "routed-default-on-border-gateway"],
)
def test_interface_workflow_role_default_00120(resource_type, role, mode, policy, declined_for_role) -> None:
    """
    # Summary

    Verify the observed-satisfaction proof declines (falls back to the normal path) for a physical delete on a routed-default role
    instead of judging it against the trunk reset target, and does not decline a trunk-default role for that reason.

    ## Test

    - The no-op delete plan is passed to `observed_satisfaction` in read-only preplan mode
    - Border gateway: the proof is incomplete with the routed-role reason. Leaf: the routed-role reason is never given

    ## Classes and Methods

    - observed_satisfaction
    """
    planner, plan, _recorder, resources = _plan(resource_type, role, _row(mode, policy))
    assert plan.mutation_count == 0
    params = {"fabric_name": "fabric_1", "resources": resources, "config_actions": {"deploy": False}, "verify": {"enabled": False}}
    proof = observed_satisfaction(params=params, plan=plan, snapshot=planner.snapshot, rest_send_factory=RestSend, check_mode=True)
    if declined_for_role:
        assert proof["complete"] is False
        assert proof["reason"] == "Physical deletion on a routed role default is not qualified"
    else:
        assert "routed role default" not in (proof.get("reason") or "")


@pytest.mark.parametrize(
    ("network_os_type", "mode", "expected_mode", "expected_policy_type"),
    [
        ("nx-os", "trunk", "trunk", "trunkHost"),
        ("nx-os", "routed", "routed", "routedHost"),
        ("ios-xe", "trunk", "trunk", "iosXeTrunkHost"),
        ("ios-xe", "routed", "routed", "iosXeRoutedHost"),
    ],
)
def test_interface_workflow_role_default_00130(network_os_type, mode, expected_mode, expected_policy_type) -> None:
    """
    # Summary

    Verify the workflow's planned `after` for a physical delete (check mode) projects the default for the switch role, not always a trunk
    host on NX-OS and a routed host on IOS-XE.

    ## Test

    - The prospective reset target is built for each platform and reset mode
    - Its `mode` and `policy_type` are the role default for that platform

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._default_ethernet_target
    """
    desired = SimpleNamespace(interface_name=NAME, switch_ip=SWITCH_IP)
    current = {"configData": {"networkOS": {"networkOSType": network_os_type}}}
    target = InterfaceWorkflowCoordinator._default_ethernet_target(desired, current, mode=mode)
    assert target["config_data"]["mode"] == expected_mode
    assert target["policy_type"] == expected_policy_type
    assert target["interface_name"] == NAME
    assert target["switch_ip"] == SWITCH_IP


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize(
    ("role", "mode", "policy"),
    [("leaf", "trunk", NX_TRUNK_421), ("borderGateway", "routed", NX_ROUTED_421), ("borderGateway", "routed", NX_ROUTED_431)],
    ids=["leaf-trunk-default", "border-gateway-routed-default-421", "border-gateway-routed-default-431"],
)
def test_interface_workflow_role_default_00140(state, role, mode, policy) -> None:
    """
    # Summary

    Verify a port at its switch-role default is unconfigured to the workflow's create paths on every role: configuring it as a trunk
    host is a plain create, not a policy transition away from another family, and `overridden` does not reject it as owned by the
    routed family.

    ## Test

    - A defaults-only port (trunk default on a leaf, routed default on a border gateway) is named by `ethernet_trunk_host`
    - The plan is a change with no policy transition, under `merged`, `replaced` and `overridden`

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    planner, recorder = _planner(switches={SWITCH_IP: SWITCH_ID}, responses=[{"interfaces": [_row(mode, policy)]}])
    planner.fabric_context._switch_records_by_id = {SWITCH_ID: {"switchId": SWITCH_ID, "switchRole": role}}
    item = {
        "switch_ip": SWITCH_IP,
        "interface_names": [NAME],
        "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"admin_state": True, "allowed_vlans": "100-200"}}},
    }
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": state, "config": [item]}])
    assert plan.changed is True
    assert plan.resources[0].transitions == ()
    assert plan.request_stats["interface_summary_gets"] == 0


@pytest.mark.parametrize(
    ("fabric_type", "switch_fabric_type", "switch_fabric_name", "platform"),
    [
        ("aimlVxlanEbgp", None, "fabric_1", "nx-os"),
        ("aimlVxlanEbgp", "vxlanEbgp", "fabric_1", "nx-os"),
        ("aimlVxlanIbgp", None, "fabric_1", "nx-os"),
        ("aimlVxlanIbgp", "vxlanIbgp", "fabric_1", "nx-os"),
        ("aimlVxlanIbgp", "aimlVxlanEbgp", "fabric_1", "nx-os"),
        ("aimlVxlanIbgp", "aimlVxlanIbgp", "other_fabric", "nx-os"),
        ("aimlVxlanIbgp", "aimlVxlanIbgp", "fabric_1", "ios-xe"),
    ],
)
def test_ai_vxlan_reset_requires_same_fabric_and_platform(fabric_type, switch_fabric_type, switch_fabric_name, platform) -> None:
    """Invalid inventory cannot cause a reset or fall back to the generic reset policy."""
    planner, recorder = _planner()
    context = planner.fabric_context
    context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "l2HostInterfaceMtu": 9216}}
    context._switch_records_by_id = {
        SWITCH_ID: {
            "switchId": SWITCH_ID,
            "fabricManagementIp": SWITCH_IP,
            "fabricName": switch_fabric_name,
            "fabricType": switch_fabric_type,
            "switchRole": "leaf",
            "additionalData": {"platformType": platform},
        }
    }

    with pytest.raises(RuntimeError, match="verified same-fabric NX-OS switch identity"):
        ai_ebgp_reset_target(context, SWITCH_ID)

    assert not recorder.calls


@pytest.mark.parametrize(
    ("role", "overrides", "message"),
    [
        ("leaf", {"hostInterfaceAdminState": False}, "enabled host interface default"),
        ("tor", {"l2HostInterfaceMtu": 1500}, "9216-byte host MTU"),
        ("borderGateway", {"fabricMtu": 1500}, "9216-byte fabric MTU"),
    ],
)
def test_ai_ibgp_reset_rejects_unverified_custom_defaults(role, overrides, message) -> None:
    """Keep a fabric's custom defaults away from the fixed role-specific reset."""
    planner, recorder = _planner()
    context = planner.fabric_context
    context._fabric_details = {
        "name": "fabric_1",
        "management": {"type": "aimlVxlanIbgp", "l2HostInterfaceMtu": 9216, "fabricMtu": 9216, **overrides},
    }
    context._switch_records_by_id = {
        SWITCH_ID: {
            "switchId": SWITCH_ID,
            "fabricManagementIp": SWITCH_IP,
            "fabricName": "fabric_1",
            "fabricType": "aimlVxlanIbgp",
            "switchRole": role,
            "additionalData": {"platformType": "nx-os"},
        }
    }

    with pytest.raises(RuntimeError, match=message):
        ai_ebgp_reset_target(context, SWITCH_ID)

    assert not recorder.calls
