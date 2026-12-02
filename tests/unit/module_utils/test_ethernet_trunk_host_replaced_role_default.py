# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role value of an unset `port_type_edge_trunk` under `replaced` and `overridden` (issue #731).

An unconfigured trunk port on an aggregation switch has `portTypeEdgeTrunk` false. A replaced item that leaves the option unset must
keep that value instead of falling back to the template default, true.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_access_interface import EthernetAccessInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceOrchestrator
from ansible_collections.cisco.nd.tests.unit.module_utils.test_ethernet_aggregation_trunk_default import (
    AGG_DEFAULT,
    IP_AGG,
    IP_LEAF,
    SN_AGG,
    _seed,
    _two_switches,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.test_interface_workflow_aggregation_default import NAME, SWITCH_IP, _planner_for, _row

PORT = "Ethernet1/1"


def _item(orchestrator, switch_ip: str, state: str, policy: dict, network_os_type: str | None = None):
    """Build one proposed item for the orchestrator's model."""
    network_os: dict = {"policy": policy}
    if network_os_type:
        network_os["network_os_type"] = network_os_type
    config = {"switch_ip": switch_ip, "interface_name": PORT, "config_data": {"network_os": network_os}}
    return orchestrator.model_class.from_config(config, context={"state": state})


@pytest.mark.parametrize(
    ("state", "switch_ip", "given", "expected"),
    [
        ("replaced", IP_AGG, None, False),
        ("overridden", IP_AGG, None, False),
        ("merged", IP_AGG, None, None),
        ("replaced", IP_AGG, True, True),
        ("replaced", IP_AGG, False, False),
        ("replaced", IP_LEAF, None, None),
        ("overridden", IP_LEAF, None, None),
        ("replaced", IP_LEAF, False, False),
    ],
)
def test_ethernet_trunk_host_replaced_role_default_00100(state, switch_ip, given, expected) -> None:
    """
    # Summary

    Verify an unset `port_type_edge_trunk` takes the aggregation value only under `replaced` and `overridden`.

    ## Test

    - A proposed NX-OS trunk item sits on the aggregation switch or the leaf, with the option unset, true or false
    - After `apply_role_defaults` the option is false for an unset option on the aggregation switch under `replaced` or `overridden`
    - It is unchanged under `merged`, on the leaf, and whenever the task set it
    - No request is sent

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.apply_role_defaults
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, state=state)
    policy: dict = {"description": "configured"}
    if given is not None:
        policy["port_type_edge_trunk"] = given
    item = _item(orchestrator, switch_ip, state, policy)

    orchestrator.apply_role_defaults([item], state)

    assert item.config_data.network_os.policy.port_type_edge_trunk is expected
    assert orchestrator.rest_send.response_count == 0


def test_ethernet_trunk_host_replaced_role_default_00110() -> None:
    """
    # Summary

    Verify the replaced request for an aggregation port names `portTypeEdgeTrunk` false and no longer reports a change.

    ## Test

    - An aggregation port carries the role default plus a description
    - A `replaced` item repeats the description and leaves `port_type_edge_trunk` unset
    - Without the role default the item differs from the port; with it applied it does not, and the write body carries false

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.apply_role_defaults
    - NDBaseModel.get_diff
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, state="replaced")
    record = _seed(orchestrator, SN_AGG, AGG_DEFAULT | {"description": "configured"}, PORT)
    existing = orchestrator.model_class.from_response(record | {"switchIp": IP_AGG})
    item = _item(orchestrator, IP_AGG, "replaced", {"description": "configured"})

    before = existing.get_diff(item.prepare_for_replacement(existing))
    orchestrator.apply_role_defaults([item], "replaced")
    after = existing.get_diff(item.prepare_for_replacement(existing))

    assert before != after
    assert orchestrator._bulk_modify_payload(item, SN_AGG)["configData"]["networkOS"]["policy"]["portTypeEdgeTrunk"] is False


def test_ethernet_trunk_host_replaced_role_default_00120() -> None:
    """
    # Summary

    Verify an IOS-XE trunk item and an access item on the aggregation switch are left alone.

    ## Test

    - An IOS-XE trunk item and an NX-OS access item are replaced on the aggregation switch with the edge option unset
    - `apply_role_defaults` changes neither and sends nothing

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.apply_role_defaults
    - EthernetBaseOrchestrator.apply_role_defaults
    """
    trunk = _two_switches(EthernetTrunkHostInterfaceOrchestrator, state="replaced")
    xe_item = _item(trunk, IP_AGG, "replaced", {"description": "configured"}, network_os_type="ios-xe")
    xe_before = xe_item.model_dump()
    trunk.apply_role_defaults([xe_item], "replaced")
    assert xe_item.model_dump() == xe_before

    access = _two_switches(EthernetAccessInterfaceOrchestrator, state="replaced")
    access_item = _item(access, IP_AGG, "replaced", {"access_vlan": 10})
    access_before = access_item.model_dump()
    access.apply_role_defaults([access_item], "replaced")
    assert access_item.model_dump() == access_before
    assert trunk.rest_send.response_count == 0 and access.rest_send.response_count == 0


@pytest.mark.parametrize(("role", "state", "expected"), [("aggregation", "replaced", False), ("aggregation", "merged", None), ("leaf", "replaced", None)])
def test_ethernet_trunk_host_replaced_role_default_00130(role, state, expected) -> None:
    """
    # Summary

    Verify `nd_interfaces_workflow` planning applies the role value to a replaced trunk-host group.

    ## Test

    - A trunk-host group names a port on a switch with the given role and leaves `port_type_edge_trunk` unset
    - The planned item carries false only for `replaced` on an aggregation switch, and the resource's config echoes it

    ## Classes and Methods

    - InterfaceWorkflowPlanner.plan
    - EthernetTrunkHostInterfaceOrchestrator.apply_role_defaults
    """
    planner = _planner_for(role, [_row("trunk", AGG_DEFAULT if role == "aggregation" else AGG_DEFAULT | {"portTypeEdgeTrunk": True})])
    config = [{"switch_ip": SWITCH_IP, "interface_names": [NAME], "config_data": {"network_os": {"policy": {"description": "configured"}}}}]
    plan = planner.plan([{"type": "ethernet_trunk_host", "state": state, "config": config}])
    resource = plan.resources[0]
    item = next(iter(resource.proposed))

    assert item.config_data.network_os.policy.port_type_edge_trunk is expected
    echoed = resource.orchestrator.rest_send.params["config"][0]["config_data"]["network_os"]["policy"].get("port_type_edge_trunk")
    assert echoed is expected
