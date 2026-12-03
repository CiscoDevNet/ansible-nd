# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-relative `state: overridden` sweep through the aggregate interface workflow (issue #725).

An `overridden` trunk-host or routed resource group returns an unnamed wrong-mode default port to the switch-role default, unless another
resource group in the same task claims the port directly or as an aggregate member.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_planner import InterfaceWorkflowConflictError
from ansible_collections.cisco.nd.tests.unit.module_utils.test_ethernet_role_reset_target import NX_ROUTED_421
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_planner import _ethernet, _planner, _port_channel, _summary_row, _vpc
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_role_default import NX_TRUNK_421, SWITCH_ID, SWITCH_IP

NAME = "Ethernet1/60"


def _row(mode: str, policy: dict, name: str = NAME) -> dict:
    """Build one interface inventory row."""
    return {
        "interfaceName": name,
        "interfaceType": "ethernet",
        "switchId": SWITCH_ID,
        "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": deepcopy(policy)}},
    }


def _planner_for(role: str, rows: list[dict]):
    """Build a planner over one switch with `role` whose inventory is `rows`."""
    planner, _recorder = _planner(switches={SWITCH_IP: SWITCH_ID}, responses=[{"interfaces": deepcopy(rows)}])
    planner.fabric_context._switch_records_by_id = {SWITCH_ID: {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP, "switchRole": role}}
    return planner


def _deleted_names(resource) -> list[str]:
    return sorted(item.interface_name for item in resource.operations.deletes)


@pytest.mark.parametrize(
    ("resource_type", "role", "mode", "policy", "reset_queue"),
    [
        ("ethernet_trunk_host", "borderGateway", "trunk", NX_TRUNK_421, "pending_resets"),
        ("ethernet_routed", "leaf", "routed", NX_ROUTED_421, "pending_normalizes"),
    ],
)
def test_interface_workflow_overridden_role_scope_00100(resource_type, role, mode, policy, reset_queue) -> None:
    """
    # Summary

    Verify a single `overridden` group sweeps an unnamed wrong-mode default port and the delete takes the role's reset path.

    ## Test

    - One unnamed defaults-only port of the wrong mode for the switch role; the group's config is empty
    - The plan holds one delete for that port
    - Executing the delete queues the reset PUT on a routed-default role and normalize on a trunk-default role

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - EthernetBaseOrchestrator.delete
    """
    row = _row(mode, policy)
    plan = _planner_for(role, [row]).plan([{"type": resource_type, "state": "overridden", "config": []}])
    resource = plan.resources[0]
    assert _deleted_names(resource) == [NAME]
    assert plan.mutation_count == 1

    resource.orchestrator.delete(next(iter(resource.operations.deletes)), existing_data=row)
    other_queue = "pending_normalizes" if reset_queue == "pending_resets" else "pending_resets"
    assert getattr(resource.orchestrator, reset_queue) == ((NAME, SWITCH_ID),)
    assert getattr(resource.orchestrator, other_queue) == ()


@pytest.mark.parametrize(
    "claim",
    [
        {"type": "ethernet_access", "state": "merged", "config": [_ethernet(SWITCH_IP, NAME)]},
        {"type": "ethernet_access", "state": "merged", "config": [_ethernet(SWITCH_IP, "eth1/60")]},
        {"type": "port_channel_trunk_host", "state": "merged", "config": [_port_channel(SWITCH_IP, "port-channel60", [NAME])]},
        {"type": "port_channel_trunk_host", "state": "merged", "config": [_port_channel(SWITCH_IP, "port-channel60", ["ethernet1/60"])]},
    ],
    ids=["access", "access-abbreviated-name", "port-channel-member", "port-channel-member-lowercase"],
)
def test_interface_workflow_overridden_role_scope_00110(claim) -> None:
    """
    # Summary

    Verify a wrong-mode default port another resource group claims is not swept and raises no conflict.

    ## Test

    - A border gateway holds two unnamed defaults-only trunk ports, `Ethernet1/60` and `Ethernet1/61`
    - The trunk-host group is `overridden` with an empty config; a second group claims `Ethernet1/60` directly, by an abbreviated or
      lower-case name, or as a port-channel member
    - Planning does not raise; the trunk-host group deletes only `Ethernet1/61`; the claiming group plans its own write

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._role_sweep_exclusions
    """
    planner = _planner_for("borderGateway", [_row("trunk", NX_TRUNK_421), _row("trunk", NX_TRUNK_421, "Ethernet1/61")])
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "overridden", "config": []}, deepcopy(claim)])

    assert _deleted_names(plan.resources[0]) == ["Ethernet1/61"]
    assert plan.resources[1].operations.mutation_count >= 1


@pytest.mark.parametrize("deleting_type", ["ethernet_access", "ethernet_routed"])
def test_interface_workflow_overridden_role_scope_00120(deleting_type) -> None:
    """
    # Summary

    Verify an `overridden` group and a `deleted` group that names the same wrong-mode default port plan together: the deleted group
    resets the port to the role default and the overridden group leaves it to that group.

    ## Test

    - A border gateway holds one unnamed defaults-only trunk port
    - The trunk-host group is `overridden` with an empty config; another ethernet group names the port with `state: deleted`
    - Planning does not raise; the trunk-host group deletes nothing; the deleted group plans the one reset

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._role_sweep_exclusions
    """
    row = _row("trunk", NX_TRUNK_421)
    planner, _recorder = _planner(
        switches={SWITCH_IP: SWITCH_ID},
        responses=[{"interfaces": [deepcopy(row)]}],
        summary_responses={SWITCH_ID: {"interfaces": [_summary_row(row, SWITCH_ID)]}},
    )
    planner.fabric_context._switch_records_by_id = {SWITCH_ID: {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP, "switchRole": "borderGateway"}}
    item = {"switch_ip": SWITCH_IP, "interface_name": NAME} if deleting_type == "ethernet_routed" else {"switch_ip": SWITCH_IP, "interface_names": [NAME]}
    plan = planner.plan(
        [
            {"type": "ethernet_trunk_host", "state": "overridden", "config": []},
            {"type": deleting_type, "state": "deleted", "config": [item]},
        ]
    )

    assert _deleted_names(plan.resources[0]) == []
    assert _deleted_names(plan.resources[1]) == [NAME]
    assert plan.mutation_count == 1


def test_interface_workflow_overridden_role_scope_00125() -> None:
    """
    # Summary

    Verify vPC member ports another group takes are claimed on the switch that owns each member list.

    ## Test

    - Two switches form a vPC pair; a vPC group on the first names `eth1/61` as its own member and `eth1/60` as the peer's member
    - The exclusion set shared with an `overridden` trunk-host group holds `Ethernet1/61` on the first switch and `Ethernet1/60` on the peer

    ## Classes and Methods

    - InterfaceWorkflowPlanner._role_sweep_exclusions
    """
    planner, _recorder = _planner(vpc_pairs={"192.0.2.1": ("192.0.2.1", "192.0.2.2")})
    resources = [
        {"type": "ethernet_trunk_host", "state": "overridden", "config": []},
        {"type": "vpc_access", "state": "merged", "config": [_vpc("192.0.2.1", peer1_members=["eth1/61"], peer2_members=["eth1/60"])]},
    ]
    validated = planner._validate_resource_groups(resources)
    assert planner._role_sweep_exclusions(validated, validated[0][0]) == {("192.0.2.1", "Ethernet1/61"), ("192.0.2.2", "Ethernet1/60")}


def test_interface_workflow_overridden_role_scope_00130() -> None:
    """
    # Summary

    Verify the claim exclusion is limited to defaults-only ports: a configured port another group names still conflicts.

    ## Test

    - A border gateway holds a configured trunk port
    - The trunk-host group is `overridden` with an empty config; an access group names the port
    - Planning raises `InterfaceWorkflowConflictError` with `overridden_ownership`, as before

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    """
    row = _row("trunk", {**NX_TRUNK_421, "allowedVlans": "10-20", "description": "configured"})
    planner, _recorder = _planner(
        switches={SWITCH_IP: SWITCH_ID},
        responses=[{"interfaces": [deepcopy(row)]}],
        summary_responses={SWITCH_ID: {"interfaces": [_summary_row(row, SWITCH_ID)]}},
    )
    planner.fabric_context._switch_records_by_id = {SWITCH_ID: {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP, "switchRole": "borderGateway"}}
    with pytest.raises(InterfaceWorkflowConflictError) as exc_info:
        planner.plan(
            [
                {"type": "ethernet_trunk_host", "state": "overridden", "config": []},
                {"type": "ethernet_access", "state": "merged", "config": [_ethernet(SWITCH_IP, NAME)]},
            ]
        )
    assert "overridden_ownership" in {conflict.code for conflict in exc_info.value.conflicts}


def test_interface_workflow_overridden_role_scope_00140() -> None:
    """
    # Summary

    Verify the parent of a subinterface another group creates in the same task is not swept.

    ## Test

    - A leaf holds an unnamed defaults-only routed port; the routed group is `overridden` with an empty config
    - A subinterface group creates `Ethernet1/60.10` (named in lower case)
    - The exclusion set shared with the routed group holds the parent `Ethernet1/60`

    ## Classes and Methods

    - InterfaceWorkflowPlanner._role_sweep_exclusions
    """
    planner = _planner_for("leaf", [_row("routed", NX_ROUTED_421)])
    policy = {"vlan_id": 10, "ip": "10.0.0.1", "prefix": 30}
    child = {"switch_ip": SWITCH_IP, "interface_name": "ethernet1/60.10", "config_data": {"network_os": {"policy": policy}}}
    resources = [
        {"type": "ethernet_routed", "state": "overridden", "config": []},
        {"type": "subinterface_managed", "state": "merged", "config": [child]},
    ]
    validated = planner._validate_resource_groups(resources)
    assert planner._role_sweep_exclusions(validated, validated[0][0]) == {(SWITCH_IP, NAME)}
