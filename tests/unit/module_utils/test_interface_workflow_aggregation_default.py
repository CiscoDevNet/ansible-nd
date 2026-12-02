# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-aware trunk default in `nd_interfaces_workflow` planning (issue #728): a free port on an aggregation switch
(`portTypeEdgeTrunk` false) is at its default, and a delete on that role plans a reset to that value.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_coordinator import InterfaceWorkflowCoordinator
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_overridden_role_scope import NAME, _deleted_names, _planner_for, _row
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_role_default import NX_TRUNK_421, SWITCH_IP

AGG_DEFAULT = NX_TRUNK_421 | {"portTypeEdgeTrunk": False}


@pytest.mark.parametrize(
    ("role", "policy", "swept"),
    [
        ("aggregation", AGG_DEFAULT, False),
        ("aggregation", NX_TRUNK_421, True),
        ("access", NX_TRUNK_421, False),
        ("access", AGG_DEFAULT, True),
    ],
    ids=["aggregation-false", "aggregation-true", "access-true", "access-false"],
)
def test_interface_workflow_aggregation_default_00100(role, policy, swept) -> None:
    """
    # Summary

    Verify an `overridden` trunk-host group leaves a port at its role's trunk default alone and removes one that differs from it.

    ## Test

    - One defaults-only trunk port sits on an aggregation or an access switch with `portTypeEdgeTrunk` true or false
    - The trunk-host group is `overridden` with an empty config
    - A port at the role default plans no mutation; a port with the other value is deleted

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - EthernetTrunkHostInterfaceOrchestrator.query_all
    """
    planner = _planner_for(role, [_row("trunk", policy)])

    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "overridden", "config": []}])

    assert _deleted_names(plan.resources[0]) == ([NAME] if swept else [])
    assert plan.mutation_count == (1 if swept else 0)


@pytest.mark.parametrize(("policy", "resets"), [(AGG_DEFAULT, False), (NX_TRUNK_421, True)], ids=["at-default", "edge-true"])
def test_interface_workflow_aggregation_default_00110(policy, resets) -> None:
    """
    # Summary

    Verify a `deleted` group naming a port on an aggregation switch plans nothing when the port is at the aggregation default and a
    reset when it is not.

    ## Test

    - One defaults-only trunk port sits on an aggregation switch with `portTypeEdgeTrunk` false or true
    - A `deleted` trunk-host group names it
    - False is the role default: no mutation. True differs from it: one delete is planned

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - InterfaceWorkflowPlanner._is_unconfigured_ethernet_default
    - InterfaceWorkflowPlanner._is_ethernet_role_default
    """
    planner = _planner_for("aggregation", [_row("trunk", policy)])

    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "deleted", "config": [{"switch_ip": SWITCH_IP, "interface_names": [NAME]}]}])

    assert plan.mutation_count == (1 if resets else 0)


@pytest.mark.parametrize(("edge_default", "expected"), [(False, False), (True, True)])
def test_interface_workflow_aggregation_default_00120(edge_default, expected) -> None:
    """
    # Summary

    Verify the prospective state after a trunk reset carries the switch role's `portTypeEdgeTrunk`.

    ## Test

    - `_default_ethernet_target` is called for a trunk reset with the aggregation value and with the value of every other role
    - The projected policy carries that value

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._default_ethernet_target
    """
    planner = _planner_for("aggregation", [_row("trunk", deepcopy(NX_TRUNK_421))])
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "deleted", "config": [{"switch_ip": SWITCH_IP, "interface_names": [NAME]}]}])
    desired = next(iter(plan.resources[0].proposed))

    target = InterfaceWorkflowCoordinator._default_ethernet_target(desired, None, edge_trunk_default=edge_default)

    assert _find(target, "port_type_edge_trunk", "portTypeEdgeTrunk") is expected


def _find(node, *keys):
    """Return the first value stored under any of `keys` anywhere in a nested structure."""
    if isinstance(node, dict):
        for key in keys:
            if key in node:
                return node[key]
        for value in node.values():
            found = _find(value, *keys)
            if found is not None:
                return found
    elif isinstance(node, (list, tuple)):
        for value in node:
            found = _find(value, *keys)
            if found is not None:
                return found
    return None


@pytest.mark.parametrize(
    ("role", "expected"),
    [("aggregation", ("trunk", False)), ("access", ("trunk", True)), ("leaf", ("trunk", True)), ("spine", ("routed", True))],
)
def test_interface_workflow_aggregation_default_00130(role, expected) -> None:
    """
    # Summary

    Verify the coordinator derives the reset mode and the trunk default's edge-port value from the switch role of a planned delete.

    ## Test

    - A `deleted` trunk-host group names a configured port on a switch with the given role
    - `_role_reset_defaults` returns the role's reset mode and `portTypeEdgeTrunk` default: false only on aggregation

    ## Classes and Methods

    - InterfaceWorkflowCoordinator._role_reset_defaults
    """
    planner = _planner_for(role, [_row("trunk", NX_TRUNK_421 | {"description": "configured"})])
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": "deleted", "config": [{"switch_ip": SWITCH_IP, "interface_names": [NAME]}]}])
    resource = plan.resources[0]

    assert InterfaceWorkflowCoordinator._role_reset_defaults(resource, next(iter(resource.proposed))) == expected
