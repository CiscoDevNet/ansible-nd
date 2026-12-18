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
from ansible_collections.cisco.nd.plugins.module_utils.interface_family_adapters import InterfaceWorkflowValidationError
from ansible_collections.cisco.nd.plugins.module_utils.interface_observed_satisfaction import observed_satisfaction
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_planner import InterfaceWorkflowConflictError
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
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


def _preview_row(name: str, pending_lines: int) -> dict:
    """Build one successful `interfaceActions/preview` row with `pending_lines` pending lines."""
    return {
        "interfaceName": name,
        "switchId": SWITCH_ID,
        "status": "success",
        "combinedConfigs": [{"configType": "pending", "lines": pending_lines, "config": "interface x\n" * pending_lines}],
    }


def _routed_plan(rows: list[dict], names: list[str], role: str = "spine", sync_status: str = "inSync"):
    """Plan one `ethernet_routed` `state: deleted` resource per name on a switch with `role` and `sync_status`."""
    planner, recorder = _planner(switches={SWITCH_IP: SWITCH_ID}, responses=[{"interfaces": deepcopy(rows)}])
    planner.fabric_context._switch_records_by_id = {
        SWITCH_ID: {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP, "switchRole": role, "additionalData": {"configSyncStatus": sync_status}}
    }
    resources = [{"type": "ethernet_routed", "state": "deleted", "config": [{"switch_ip": SWITCH_IP, "interface_name": name}]} for name in names]
    return planner, recorder, resources


def _named_row(name: str, mode: str, policy: dict, network_os_type: str = "nx-os") -> dict:
    """Build one inventory row for `name`."""
    row = _row(mode, policy)
    row["interfaceName"] = name
    row["configData"]["networkOS"]["networkOSType"] = network_os_type
    return row


@pytest.mark.parametrize(
    ("resource_type", "role", "mode", "policy"),
    [("ethernet_routed", "spine", "routed", NX_ROUTED_431), ("ethernet_trunk_host", "leaf", "trunk", NX_TRUNK_421)],
    ids=["routed-default-on-spine", "trunk-default-on-leaf"],
)
def test_interface_workflow_role_default_00150(resource_type, role, mode, policy) -> None:
    """
    # Summary

    Verify a requested delete of a port already at its switch-role default plans no reset and is recorded as a deploy-only candidate.

    ## Test

    - One role-default port is deleted through the workflow
    - No mutation is planned and the port is the resource's only `deploy_only_deletes` entry

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    _planner_instance, plan, _recorder, _resources = _plan(resource_type, role, _row(mode, policy))
    assert plan.mutation_count == 0
    assert [model.interface_name for model in plan.resources[0].deploy_only_deletes] == [NAME]


def test_interface_workflow_role_default_00160(monkeypatch) -> None:
    """
    # Summary

    Verify a protected fabric link that reads as a default routed port is rejected while planning, even though it needs no reset and
    another port in the same task does (PR #726 review).

    ## Test

    - `GigabitEthernet3` is a defaults-only IOS-XE routed port on a routed-default role and an endpoint of a fabric link
    - `Ethernet1/61` on the same switch is a configured routed port
    - Both are deleted in one workflow task
    - Planning fails on the fabric link; only the inventory GET was sent

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - EthernetBaseOrchestrator.preflight_delete
    """
    link_port = _named_row("GigabitEthernet3", "routed", {"policyType": "iosXeRoutedHost", "adminState": True, "speed": "auto"}, "ios-xe")
    configured = _named_row("Ethernet1/61", "routed", {**NX_ROUTED_431, "ip": "198.51.100.1", "prefix": 30})
    planner, recorder, resources = _routed_plan([link_port, configured], ["GigabitEthernet3", "Ethernet1/61"])
    link = {
        "linkId": "LINK-UUID-1",
        "configData": {"policyType": "ebgpVrfLite"},
        "srcSwitchName": "WAN1",
        "srcInterfaceName": "GigabitEthernet3",
        "dstSwitchName": "BORDER1",
        "dstInterfaceName": "Ethernet1/3",
    }
    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: {(SWITCH_ID, "gigabitethernet3"): link})

    with pytest.raises(InterfaceWorkflowValidationError, match=r"endpoint of fabric link LINK-UUID-1"):
        planner.plan(resources)
    assert len(recorder.calls) == 1


def test_interface_workflow_role_default_00170() -> None:
    """
    # Summary

    Verify a routed parent already at its role default is rejected while a child subinterface still exists, as a parent that needs a
    reset is.

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on a spine and `Ethernet1/60.110` exists in the inventory
    - The parent is deleted through the workflow
    - Planning fails on the child subinterface

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    child = _named_row(f"{NAME}.110", "routed", {"policyType": "subinterface"})
    child["interfaceType"] = "subInterface"
    planner, _recorder, resources = _routed_plan([_row("routed", NX_ROUTED_431), child], [NAME])

    with pytest.raises(InterfaceWorkflowValidationError, match="child subinterfaces exist"):
        planner.plan(resources)


def test_interface_workflow_role_default_00180() -> None:
    """
    # Summary

    Verify a port already at its role default is rejected while the switch reports it as a port-channel member.

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on a spine whose `operData.portChannelId` is 10
    - The port is deleted through the workflow
    - Planning fails on the membership

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    member = _row("routed", NX_ROUTED_431)
    member["operData"] = {"portChannelId": 10}
    planner, _recorder, resources = _routed_plan([member], [NAME])

    with pytest.raises(InterfaceWorkflowValidationError, match="member of port-channel 10"):
        planner.plan(resources)


@pytest.mark.parametrize(
    ("sync_status", "pending_lines", "expected"),
    [("inSync", 4, ((NAME, SWITCH_ID),)), ("outOfSync", 0, ()), ("outOfSync", 4, ((NAME, SWITCH_ID),)), ("inSync", 0, ())],
    ids=["staged-reset-on-in-sync-switch", "no-reset-on-out-of-sync-switch", "staged-reset-on-out-of-sync-switch", "converged"],
)
def test_interface_workflow_role_default_00190(monkeypatch, sync_status, pending_lines, expected) -> None:
    """
    # Summary

    Verify a deploying workflow selects a port already at its role default only when the preview of that exact port reports pending
    lines, whatever the switch-wide sync status says (PR #726 review).

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on a spine; the switch reads in sync or out of sync
    - The preview of the port reports pending lines or none
    - The port is a deployment target exactly when its preview has pending lines, and one preview naming only that port was sent

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._pending_deployment_targets
    - InterfaceWorkflowCoordinator._pending_role_default_reset_targets
    """
    planner, _recorder, resources = _routed_plan([_row("routed", NX_ROUTED_431)], [NAME], sync_status=sync_status)
    plan = planner.plan(resources)
    assert plan.mutation_count == 0
    previews = []

    def preview(_self, payload):
        previews.append(payload)
        return {"configurationDiffs": [_preview_row(NAME, pending_lines)]}

    monkeypatch.setattr(EthernetBaseOrchestrator, "_preview_interfaces", preview)

    assert InterfaceWorkflowCoordinator._pending_deployment_targets(plan) == expected
    assert previews == [{"interfaces": [{"interfaceName": NAME, "switchId": SWITCH_ID}]}]


def test_interface_workflow_role_default_00200(monkeypatch) -> None:
    """
    # Summary

    Verify one preview covers every role-default delete target of the workflow and only the ports with pending lines are selected.

    ## Test

    - Two defaults-only routed ports on a spine are deleted by two resources of one task
    - The single preview reports pending lines for the second port only
    - Only the second port is a deployment target

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._pending_role_default_reset_targets
    """
    other = "Ethernet1/61"
    planner, _recorder, resources = _routed_plan(
        [_row("routed", NX_ROUTED_431), _named_row(other, "routed", NX_ROUTED_431)], [NAME, other], sync_status="outOfSync"
    )
    plan = planner.plan(resources)
    previews = []

    def preview(_self, payload):
        previews.append(payload)
        return {"configurationDiffs": [_preview_row(NAME, 0), _preview_row(other, 3)]}

    monkeypatch.setattr(EthernetBaseOrchestrator, "_preview_interfaces", preview)

    assert InterfaceWorkflowCoordinator._pending_deployment_targets(plan) == ((other, SWITCH_ID),)
    assert len(previews) == 1


@pytest.mark.parametrize(
    ("preview", "expected"),
    [({"configurationDiffs": []}, ()), ({"configurationDiffs": [{"interfaceName": NAME, "switchId": SWITCH_ID, "status": "failed"}]}, None)],
    ids=["empty-preview-is-converged", "unusable-preview-is-rejected"],
)
def test_interface_workflow_role_default_00210(monkeypatch, preview, expected) -> None:
    """
    # Summary

    Verify an empty preview selects nothing and a preview that cannot prove the port's pending state fails the workflow instead of
    guessing.

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on an out-of-sync spine
    - Empty preview: no deployment target. Row without a success status: `InterfaceWorkflowValidationError`

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._pending_role_default_reset_targets
    """
    planner, _recorder, resources = _routed_plan([_row("routed", NX_ROUTED_431)], [NAME], sync_status="outOfSync")
    plan = planner.plan(resources)
    monkeypatch.setattr(EthernetBaseOrchestrator, "_preview_interfaces", lambda _self, _payload: deepcopy(preview))

    if expected is None:
        with pytest.raises(InterfaceWorkflowValidationError, match="cannot determine whether a staged reset is pending"):
            InterfaceWorkflowCoordinator._pending_deployment_targets(plan)
    else:
        assert InterfaceWorkflowCoordinator._pending_deployment_targets(plan) == expected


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


def _default_parent_plan(extra_resource: dict):
    """Plan a delete of `Ethernet1/60`, a defaults-only routed port on a spine, together with `extra_resource`."""
    parent = _row("routed", NX_ROUTED_431)
    parent["operData"] = {"mode": "routed"}
    planner, recorder, resources = _routed_plan([parent], [NAME])
    return planner, recorder, [*resources, extra_resource]


def test_interface_workflow_role_default_00220() -> None:
    """
    # Summary

    Verify a task cannot finish the reset of a routed parent already at its role default and create a subinterface on that parent
    (PR #726 review).

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on a spine
    - One task deletes the parent and merges `Ethernet1/60.110`
    - Planning fails with `subinterface_parent_prerequisite` naming both resources; only the inventory GET was sent

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._find_subinterface_parent_prerequisite_conflicts
    """
    child = {"switch_ip": SWITCH_IP, "interface_name": f"{NAME}.110", "config_data": {"network_os": {"policy": {"vlan_id": 110}}}}
    planner, recorder, resources = _default_parent_plan({"type": "subinterface_managed", "state": "merged", "config": [child]})

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(resources)

    conflicts = [conflict for conflict in exc_info.value.conflicts if conflict.code == "subinterface_parent_prerequisite"]
    assert len(conflicts) == 1
    assert conflicts[0].resource_indices == (0, 1)
    assert "the same workflow deletes the parent" in conflicts[0].message
    assert len(recorder.calls) == 1


def test_interface_workflow_role_default_00230() -> None:
    """
    # Summary

    Verify a task cannot finish the reset of a port already at its role default and claim that port for a new routed port-channel
    (PR #726 review).

    ## Test

    - `Ethernet1/60` is a defaults-only routed port on a spine
    - One task deletes the port and merges a routed `port-channel10` whose only member is that port
    - Planning fails with `ethernet_member_collision` naming both resources; only the inventory GET was sent

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._find_member_conflicts
    """
    port_channel = {
        "switch_ip": SWITCH_IP,
        "interface_name": "port-channel10",
        "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"policy_type": "l3Po", "ports": [NAME], "port_channel_mode": "active"}}},
    }
    planner, recorder, resources = _default_parent_plan({"type": "port_channel_routed", "state": "merged", "config": [port_channel]})

    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(resources)

    conflicts = [conflict for conflict in exc_info.value.conflicts if conflict.code == "ethernet_member_collision"]
    assert len(conflicts) == 1
    assert conflicts[0].resource_indices == (0, 1)
    assert len(recorder.calls) == 1


def test_interface_workflow_role_default_00240() -> None:
    """
    # Summary

    Verify the conflict checks leave an isolated replay alone: an unrelated subinterface in the same task does not turn a deploy-only
    delete into a conflict or a scheduled mutation.

    ## Test

    - `Ethernet1/60` and `Ethernet1/61` are defaults-only routed ports on a spine
    - One task deletes `Ethernet1/60` and merges `Ethernet1/61.110`
    - Planning succeeds; the only mutation is the child create and `Ethernet1/60` stays a deploy-only delete

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    other = _named_row("Ethernet1/61", "routed", NX_ROUTED_431)
    other["operData"] = {"mode": "routed"}
    child = {"switch_ip": SWITCH_IP, "interface_name": "Ethernet1/61.110", "config_data": {"network_os": {"policy": {"vlan_id": 110}}}}
    planner, _recorder, resources = _routed_plan([_row("routed", NX_ROUTED_431), other], [NAME])

    plan = planner.plan([*resources, {"type": "subinterface_managed", "state": "merged", "config": [child]}])

    assert plan.mutation_count == 1
    assert [model.interface_name for model in plan.resources[0].deploy_only_deletes] == [NAME]


def _staged_child_tombstone(name: str) -> dict:
    """Build the `ethernet` / `interface_delete` row ND lists for a subinterface whose removal is staged but not deployed."""
    return {
        "interfaceName": name,
        "interfaceType": "ethernet",
        "switchId": SWITCH_ID,
        "configData": {
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {"policyType": "userDefined", "templateName": "interface_delete", "templateConfig": {"ReadOnlyOnEdit": True}},
            }
        },
    }


def test_interface_workflow_role_default_00250() -> None:
    """
    # Summary

    Verify a parent already at its role default is rejected while the removal of a child subinterface is staged but not deployed and
    the task does not name that child (PR #726 review).

    ## Test

    - `Ethernet1/60` is a defaults-only trunk port on a leaf: an earlier run staged its reset with `config_actions.deploy: false`
    - `Ethernet1/60.110` is listed as the `ethernet` / `interface_delete` row of a staged removal
    - Only the parent is deleted through the workflow
    - Planning fails on the child subinterface; only the inventory GET was sent

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._children_by_parent
    """
    child_name = f"{NAME}.110"
    planner, recorder, resources = _routed_plan([_row("trunk", NX_TRUNK_421), _staged_child_tombstone(child_name)], [NAME], role="leaf")

    with pytest.raises(InterfaceWorkflowValidationError, match=rf"child subinterfaces exist on switch {SWITCH_ID}: {child_name}"):
        planner.plan(resources)
    assert len(recorder.calls) == 1


def test_interface_workflow_role_default_00260(monkeypatch) -> None:
    """
    # Summary

    Verify the same parent is still planned as a deploy-only delete when the task also names the child whose removal is staged.

    ## Test

    - `Ethernet1/60` is a defaults-only trunk port on a leaf and `Ethernet1/60.110` is listed as a staged-removal row
    - The preview of the child reports only its own `no interface` command pending
    - Both are deleted in one workflow task
    - The child is a staged delete target and the parent is a deploy-only delete

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._children_after_planned_deletes
    """
    child_name = f"{NAME}.110"
    child_preview = {
        "configurationDiffs": [
            {
                "switchId": SWITCH_ID,
                "interfaceName": child_name,
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": f"interface {child_name}\n  encapsulation dot1q 110\n", "lines": 2},
                    {"configType": "pending", "config": f"no interface {child_name}\nconfigure terminal\n", "lines": 2},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        ]
    }
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_preview_interfaces", lambda _self, _payload: deepcopy(child_preview))
    planner, _recorder, resources = _routed_plan([_row("trunk", NX_TRUNK_421), _staged_child_tombstone(child_name)], [NAME], role="leaf")
    resources.insert(0, {"type": "subinterface_managed", "state": "deleted", "config": [{"switch_ip": SWITCH_IP, "interface_name": child_name}]})

    plan = planner.plan(resources)

    assert plan.staged_delete_targets == ((child_name, SWITCH_ID),)
    assert [model.interface_name for model in plan.resources[1].deploy_only_deletes] == [NAME]
