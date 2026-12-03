# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-relative `state: overridden` scope of the trunk-host and routed ethernet orchestrators (issue #725).

An unnamed defaults-only port is out of scope only when it is the default for its switch role; a defaults-only port of the other mode is
in scope, so `overridden` deletes it and the reset returns it to the role default.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name
# pylint: disable=too-many-arguments
# pylint: disable=too-many-positional-arguments

from __future__ import annotations

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import EthernetRoutedInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceOrchestrator
from ansible_collections.cisco.nd.tests.unit.module_utils.test_ethernet_role_reset_target import (
    NX_ROUTED_421,
    NX_ROUTED_431,
    NX_TRUNK_421,
    NX_TRUNK_431,
    SWITCH_ID,
    SWITCH_IP,
    XE_ROUTED_AFTER_RESET,
    XE_TRUNK,
    _delete_model,
    _existing,
    _orchestrator,
    _put_response,
)

NAME = "Ethernet1/60"

SWEEP_CASES = [
    # (module, role, mode, policy, name, expected in scope when unnamed under overridden)
    (EthernetTrunkHostInterfaceOrchestrator, "leaf", "trunk", NX_TRUNK_421, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, "tor", "trunk", NX_TRUNK_431, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, None, "trunk", NX_TRUNK_421, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, "tier2Leaf", "trunk", NX_TRUNK_421, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, "spine", "trunk", NX_TRUNK_421, NAME, True),
    (EthernetTrunkHostInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_431, NAME, True),
    (EthernetTrunkHostInterfaceOrchestrator, "borderSpine", "trunk", NX_TRUNK_421, NAME, True),
    (EthernetRoutedInterfaceOrchestrator, "spine", "routed", NX_ROUTED_421, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "borderGateway", "routed", NX_ROUTED_431, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "borderSpine", "routed", NX_ROUTED_421, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "leaf", "routed", NX_ROUTED_421, NAME, True),
    (EthernetRoutedInterfaceOrchestrator, "tor", "routed", NX_ROUTED_431, NAME, True),
    (EthernetRoutedInterfaceOrchestrator, "access", "routed", NX_ROUTED_421, NAME, True),
    (EthernetRoutedInterfaceOrchestrator, "aggregation", "routed", NX_ROUTED_431, NAME, True),
    # A switch with no known default is never swept: a missing, blank or unrecognized role is not evidence of a trunk default
    # (PR #729 review). Without this an empty override sent every free routed port of a role-less spine to a trunk host.
    (EthernetRoutedInterfaceOrchestrator, None, "routed", NX_ROUTED_421, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "", "routed", NX_ROUTED_421, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "  ", "routed", NX_ROUTED_431, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "tier2Leaf", "routed", NX_ROUTED_431, NAME, False),
    (EthernetRoutedInterfaceOrchestrator, "somethingNew", "routed", NX_ROUTED_421, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, "", "trunk", NX_TRUNK_421, NAME, False),
    (EthernetTrunkHostInterfaceOrchestrator, "somethingNew", "trunk", NX_TRUNK_431, NAME, False),
    # IOS-XE is merge-only under overridden: an unnamed port is never in scope.
    (EthernetTrunkHostInterfaceOrchestrator, "spine", "trunk", XE_TRUNK, "GigabitEthernet1/0/22", False),
    (EthernetRoutedInterfaceOrchestrator, "leaf", "routed", XE_ROUTED_AFTER_RESET, "GigabitEthernet1/0/22", False),
]
SWEPT_NX_CASES = [case[:5] for case in SWEEP_CASES if case[5]]


def _case_id(case) -> str:
    return f"{case[0].__name__[8:-21]}-{case[1]}-{case[3]['policyType']}"


def _quiet_context(monkeypatch) -> None:
    """Skip the fabric prerequisite reads; these tests seed the inventory directly."""
    monkeypatch.setattr(FabricContext, "validate_for_read", lambda self: None)
    monkeypatch.setattr(FabricContext, "validate_for_mutation", lambda self: None)


def _names(orchestrator) -> list:
    return [iface.get("interfaceName") for iface in orchestrator.query_all()]


@pytest.mark.parametrize(("orchestrator_class", "role", "mode", "policy", "name", "in_scope"), SWEEP_CASES, ids=[_case_id(case) for case in SWEEP_CASES])
def test_ethernet_overridden_role_scope_00100(monkeypatch, orchestrator_class, role, mode, policy, name, in_scope) -> None:
    """
    # Summary

    Verify `query_all` under `state: overridden` hides an unnamed defaults-only port only when it is the default for its switch role.

    ## Test

    - One defaults-only port is in the switch inventory and the task names nothing
    - Trunk module: hidden on leaf and tor; in scope on spine and border roles
    - Routed module: hidden on spine and border roles; in scope on leaf, tor, access and aggregation
    - Either module: hidden on a switch whose role is missing, blank or unrecognized, because its default is not known
    - An unnamed IOS-XE port is never in scope
    - No request is sent beyond the seeded inventory

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetRoutedInterfaceOrchestrator.query_all
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(orchestrator_class, role, state="overridden")
    orchestrator.rest_send.params["config"] = []
    _existing(orchestrator, mode, policy, name)

    assert _names(orchestrator) == ([name] if in_scope else [])
    assert orchestrator.rest_send.response_count == 0


@pytest.mark.parametrize(("orchestrator_class", "role", "mode", "policy", "name"), SWEPT_NX_CASES, ids=[_case_id(case) for case in SWEPT_NX_CASES])
def test_ethernet_overridden_role_scope_00110(monkeypatch, orchestrator_class, role, mode, policy, name) -> None:
    """
    # Summary

    Verify the sweep is limited to an unnamed port under `state: overridden`: naming the port, or any other state, behaves as before.

    ## Test

    - A wrong-mode defaults-only port named in the task under `overridden` is in scope (a named default converges, unchanged)
    - The same port unnamed under `merged` and `replaced` is out of scope
    - The trunk module's `gathered` hides it

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetRoutedInterfaceOrchestrator.query_all
    """
    _quiet_context(monkeypatch)
    named = _orchestrator(orchestrator_class, role, state="overridden")
    named.rest_send.params["config"] = [{"switch_ip": SWITCH_IP, "interface_name": name}]
    _existing(named, mode, policy, name)
    assert _names(named) == [name]

    for state in ("merged", "replaced"):
        other = _orchestrator(orchestrator_class, role, state=state)
        other.rest_send.params["config"] = [{"switch_ip": SWITCH_IP, "interface_name": "Ethernet1/1"}]
        _existing(other, mode, policy, name)
        assert _names(other) == [], state

    if orchestrator_class is EthernetTrunkHostInterfaceOrchestrator:
        gathered = _orchestrator(orchestrator_class, role, state="gathered")
        gathered.rest_send.params["config"] = [{"switch_ip": SWITCH_IP}]
        _existing(gathered, mode, policy, name)
        assert _names(gathered) == []


def test_ethernet_overridden_role_scope_00120(monkeypatch) -> None:
    """
    # Summary

    Verify a port handed to `share_role_sweep_exclusions` is not swept, while its unclaimed neighbour is.

    ## Test

    - Two unnamed defaults-only trunk ports on a border gateway, trunk module, `overridden`
    - `Ethernet1/60` is shared as claimed by another workflow group; `Ethernet1/61` is not
    - Only `Ethernet1/61` is in scope

    ## Classes and Methods

    - EthernetBaseOrchestrator.share_role_sweep_exclusions
    - EthernetTrunkHostInterfaceOrchestrator.query_all
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(EthernetTrunkHostInterfaceOrchestrator, "borderGateway", state="overridden")
    orchestrator.rest_send.params["config"] = []
    _existing(orchestrator, "trunk", NX_TRUNK_421, "Ethernet1/60")
    _existing(orchestrator, "trunk", NX_TRUNK_421, "Ethernet1/61")
    orchestrator.share_role_sweep_exclusions({(SWITCH_IP, "Ethernet1/60")})

    assert _names(orchestrator) == ["Ethernet1/61"]


@pytest.mark.parametrize(
    ("role", "sweeper", "wrong_mode", "wrong_policy", "role_mode", "role_policy"),
    [
        ("borderGateway", EthernetTrunkHostInterfaceOrchestrator, "trunk", NX_TRUNK_421, "routed", NX_ROUTED_421),
        ("borderGateway", EthernetTrunkHostInterfaceOrchestrator, "trunk", NX_TRUNK_431, "routed", NX_ROUTED_431),
        ("leaf", EthernetRoutedInterfaceOrchestrator, "routed", NX_ROUTED_421, "trunk", NX_TRUNK_421),
        ("leaf", EthernetRoutedInterfaceOrchestrator, "routed", NX_ROUTED_431, "trunk", NX_TRUNK_431),
    ],
)
def test_ethernet_overridden_role_scope_00130(monkeypatch, role, sweeper, wrong_mode, wrong_policy, role_mode, role_policy) -> None:
    """
    # Summary

    Verify the two modules cannot ping-pong: once a swept port carries the role default, neither module has it in scope.

    ## Test

    - The wrong-mode default is in scope for the module of that mode
    - After the port carries the role default, the trunk module and the routed module both return nothing under `overridden`

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetRoutedInterfaceOrchestrator.query_all
    """
    _quiet_context(monkeypatch)
    before = _orchestrator(sweeper, role, state="overridden")
    before.rest_send.params["config"] = []
    _existing(before, wrong_mode, wrong_policy, NAME)
    assert _names(before) == [NAME]

    for orchestrator_class in (EthernetTrunkHostInterfaceOrchestrator, EthernetRoutedInterfaceOrchestrator):
        after = _orchestrator(orchestrator_class, role, state="overridden")
        after.rest_send.params["config"] = []
        _existing(after, role_mode, role_policy, NAME)
        assert _names(after) == [], orchestrator_class.__name__


def _swept_models(orchestrator) -> list:
    """Return delete models for everything `query_all` put in scope; `delete_bulk` reads each record from the inventory, as in a run."""
    return [_delete_model(orchestrator, iface["interfaceName"]) for iface in orchestrator.query_all()]


def test_ethernet_overridden_role_scope_00140(monkeypatch) -> None:
    """
    # Summary

    Verify swept ports on a routed-default role are reset one PUT each with no per-port read, and a PUT that fails midway leaves
    the failed and not-attempted ports queued so the failure-path finalizer never deploys them.

    ## Test

    - Three unnamed defaults-only trunk ports on a border gateway are in scope under `overridden` and deleted in bulk
    - All three are queued for the reset PUT, none for normalize; nothing is sent while queueing
    - The second PUT answers HTTP 500: `remove_pending` raises, exactly two requests were sent
    - The first pair left `_pending_resets`; the second and third are still there and in `_unsent_delete_pairs`

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetBaseOrchestrator.delete_bulk
    - EthernetBaseOrchestrator._reset_interfaces
    """
    _quiet_context(monkeypatch)
    names = ["Ethernet1/60", "Ethernet1/61", "Ethernet1/62"]
    orchestrator = _orchestrator(
        EthernetTrunkHostInterfaceOrchestrator, "borderGateway", [_put_response(names[0]), _put_response(names[1], 500)], state="overridden"
    )
    orchestrator.rest_send.params["config"] = []
    for name in names:
        _existing(orchestrator, "trunk", NX_TRUNK_421, name)
    models = _swept_models(orchestrator)
    assert [model.interface_name for model in models] == names

    orchestrator.delete_bulk(models)
    pairs = [(name, SWITCH_ID) for name in names]
    assert orchestrator._pending_resets == pairs
    assert orchestrator._pending_normalizes == []
    assert orchestrator.rest_send.response_count == 0

    with pytest.raises(RuntimeError, match="Reset failed at Ethernet1/61"):
        orchestrator.remove_pending()

    assert orchestrator.rest_send.response_count == 2
    assert orchestrator._pending_resets == pairs[1:]
    assert set(pairs[1:]) <= orchestrator._unsent_delete_pairs()
    assert pairs[0] not in orchestrator._unsent_delete_pairs()


@pytest.mark.parametrize("policy", [NX_ROUTED_421, NX_ROUTED_431], ids=["4.2.1", "4.3.1"])
def test_ethernet_overridden_role_scope_00150(monkeypatch, policy) -> None:
    """
    # Summary

    Verify a swept routed default on a trunk-default role takes the normalize path and is queued for deploy.

    ## Test

    - One unnamed defaults-only routed port on a leaf is in scope under `overridden` in the routed module
    - After `delete_bulk` the pair is in `_pending_normalizes` and `_pending_deploys`, not in `_pending_resets`

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all
    - EthernetBaseOrchestrator.delete_bulk
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(EthernetRoutedInterfaceOrchestrator, "leaf", state="overridden")
    orchestrator.rest_send.params["config"] = []
    _existing(orchestrator, "routed", policy, NAME)
    models = _swept_models(orchestrator)

    orchestrator.delete_bulk(models)
    pair = (NAME, SWITCH_ID)
    assert orchestrator._pending_normalizes == [pair]
    assert orchestrator._pending_resets == []
    assert orchestrator._pending_deploys == [pair]
    assert orchestrator.rest_send.response_count == 0


def test_ethernet_overridden_role_scope_00160(monkeypatch) -> None:
    """
    # Summary

    Verify check mode reports the sweep and sends nothing.

    ## Test

    - A border gateway trunk default is swept under `overridden` with check mode on
    - The port is in scope and queued; `remove_pending` records only RestSend's check-mode simulation and sends nothing

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetBaseOrchestrator.remove_pending
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(EthernetTrunkHostInterfaceOrchestrator, "borderGateway", state="overridden")
    orchestrator.rest_send.params["config"] = []
    orchestrator.rest_send.check_mode = True
    _existing(orchestrator, "trunk", NX_TRUNK_421, NAME)
    models = _swept_models(orchestrator)
    assert [model.interface_name for model in models] == [NAME]

    orchestrator.delete_bulk(models)
    orchestrator.remove_pending()
    # The sender has no responses to serve, so a real request would have raised: the one recorded response is RestSend's simulation.
    assert [response.get("CHECK_MODE") for response in orchestrator.rest_send.responses] == [True]
    assert orchestrator._pending_resets == []


@pytest.mark.parametrize(
    ("orchestrator_class", "role", "mode", "policy"),
    [(EthernetRoutedInterfaceOrchestrator, "leaf", "routed", NX_ROUTED_421), (EthernetTrunkHostInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_431)],
    ids=["routed-on-leaf", "trunk-on-border-gateway"],
)
def test_ethernet_overridden_role_scope_00170(monkeypatch, orchestrator_class, role, mode, policy) -> None:
    """
    # Summary

    Verify a wrong-mode defaults-only port that is the parent of a subinterface is not swept: it is in use, and the reset would be
    refused or would strand the child.

    ## Test

    - `Ethernet1/60` and `Ethernet1/61` are unnamed wrong-mode defaults; the inventory also holds the subinterface `Ethernet1/60.10`
    - Only `Ethernet1/61` is in scope under `overridden`

    ## Classes and Methods

    - EthernetBaseOrchestrator._in_default_scope
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(orchestrator_class, role, state="overridden")
    orchestrator.rest_send.params["config"] = []
    _existing(orchestrator, mode, policy, "Ethernet1/60")
    _existing(orchestrator, mode, policy, "Ethernet1/61")
    child = {
        "interfaceName": "Ethernet1/60.10",
        "interfaceType": "subInterface",
        "switchId": SWITCH_ID,
        "configData": {"mode": "managed", "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "subInterface"}}},
    }
    snapshot = orchestrator.state_snapshot
    snapshot._interfaces_by_switch[SWITCH_ID]["ethernet1/60.10"] = child
    snapshot._original_interfaces_by_switch[SWITCH_ID]["ethernet1/60.10"] = dict(child)

    assert _names(orchestrator) == ["Ethernet1/61"]


def test_ethernet_overridden_role_scope_00180(monkeypatch) -> None:
    """
    # Summary

    Verify the subinterface-parent check indexes a switch inventory once per inventory revision rather than scanning it for every
    candidate, and that a new revision rebuilds the index (PR #729 review).

    ## Test

    - `Ethernet1/60` parents `Ethernet1/60.10`; `Ethernet1/61` and `Ethernet1/6` parent nothing (`Ethernet1/6` is a prefix of both)
    - Each port is checked: only `Ethernet1/60` is a parent, and the index object is built once and reused
    - `Ethernet1/61.20` appears under a new inventory revision: the index is rebuilt and `Ethernet1/61` is a parent too
    - No request is sent

    ## Classes and Methods

    - EthernetBaseOrchestrator._parents_subinterface
    """
    _quiet_context(monkeypatch)
    orchestrator = _orchestrator(EthernetRoutedInterfaceOrchestrator, "leaf", state="overridden")
    records = {name: _existing(orchestrator, "routed", NX_ROUTED_421, name) for name in ("Ethernet1/6", "Ethernet1/60", "Ethernet1/61")}
    snapshot = orchestrator.state_snapshot

    def _add_child(name: str) -> None:
        child = {"interfaceName": name, "interfaceType": "subInterface", "switchId": SWITCH_ID}
        snapshot._interfaces_by_switch[SWITCH_ID][name.lower()] = child
        snapshot._original_interfaces_by_switch[SWITCH_ID][name.lower()] = dict(child)

    _add_child("Ethernet1/60.10")

    assert [orchestrator._parents_subinterface(records[name]) for name in records] == [False, True, False]
    index = orchestrator._subinterface_parents[SWITCH_ID]
    assert index[1] == frozenset({"ethernet1/60"})
    assert orchestrator._parents_subinterface(records["Ethernet1/60"]) is True
    assert orchestrator._subinterface_parents[SWITCH_ID] is index

    _add_child("Ethernet1/61.20")
    snapshot._revisions_by_switch[SWITCH_ID] += 1

    assert [orchestrator._parents_subinterface(records[name]) for name in records] == [False, True, True]
    assert orchestrator._subinterface_parents[SWITCH_ID][1] == frozenset({"ethernet1/60", "ethernet1/61"})
    assert orchestrator.rest_send.response_count == 0
