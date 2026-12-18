# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-aware trunk default of the ethernet orchestrators (issue #728).

ND gives the free ports of an aggregation switch a `trunkHost` policy with `portTypeEdgeTrunk` false; every other role gets true. The
default signature, the normalize body and the per-interface reset body follow the switch role.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceOrchestrator
from ansible_collections.cisco.nd.tests.unit.module_utils.test_ethernet_role_reset_target import NX_TRUNK_421, NX_TRUNK_431, _orchestrator, _record

SN_AGG = "SERIAL1"
IP_AGG = "192.0.2.10"
SN_LEAF = "SERIAL2"
IP_LEAF = "192.0.2.20"
AGG_DEFAULT = NX_TRUNK_421 | {"portTypeEdgeTrunk": False}
# A fresh aggregation port as ND 4.2.1 returns it before anything touches it (lab, 2026-12-02).
AGG_FRESH = {
    "adminState": True,
    "allowedVlans": "none",
    "bpduGuard": "default",
    "mtu": "jumbo",
    "netflow": False,
    "policyType": "trunkHost",
    "portTypeEdgeTrunk": False,
    "ptp": False,
    "speed": "auto",
}


def _two_switches(orchestrator_class, responses=(), state: str = "deleted"):
    """Build an orchestrator over an aggregation switch (`SN_AGG`) and a leaf (`SN_LEAF`)."""
    orchestrator = _orchestrator(orchestrator_class, "aggregation", responses, state=state)
    context = orchestrator.fabric_context
    context._switch_map[IP_LEAF] = SN_LEAF
    context._switch_map_by_id[SN_LEAF] = IP_LEAF
    context._platform_map[IP_LEAF] = None
    context._switch_records_by_id[SN_LEAF] = {"switchId": SN_LEAF, "fabricManagementIp": IP_LEAF, "switchRole": "leaf"}
    return orchestrator


def _seed(orchestrator, switch_id: str, policy: dict, name: str) -> dict:
    """Seed one switch's inventory with one trunk record and return it."""
    record = _record("trunk", "nx-os", policy, name) | {"switchId": switch_id}
    snapshot = orchestrator.state_snapshot
    snapshot._interfaces_by_switch.setdefault(switch_id, {})[name.lower()] = deepcopy(record)
    snapshot._original_interfaces_by_switch.setdefault(switch_id, {})[name.lower()] = deepcopy(record)
    snapshot._revisions_by_switch[switch_id] = 1
    return record


def _quiet(monkeypatch) -> None:
    """Skip the fabric prerequisite reads and the negotiation-preview bookkeeping; these tests exercise the reset bodies only."""
    monkeypatch.setattr(FabricContext, "validate_for_read", lambda self: None)
    monkeypatch.setattr(FabricContext, "validate_for_mutation", lambda self: None)
    monkeypatch.setattr(EthernetBaseOrchestrator, "_retain_reset_auto_negotiation", lambda self, *args, **kwargs: False)
    monkeypatch.setattr(EthernetBaseOrchestrator, "_refresh_retained_reset_context", lambda self, pairs: None)
    monkeypatch.setattr(EthernetBaseOrchestrator, "_verify_reset_auto_negotiation", lambda self, pairs: None)


def _capture_requests(monkeypatch, orchestrator) -> list:
    """Record the body of every request the orchestrator sends."""
    sent: list = []
    original = orchestrator._request

    def spy(*args, **kwargs):
        sent.append(deepcopy(kwargs.get("data")))
        return original(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "_request", spy)
    return sent


def _normalize_response(items: list[tuple[str, str]]) -> dict:
    """Build an `interfaceActions/normalize` HTTP 207 response from `(name, status)` items."""
    return {
        "RETURN_CODE": 207,
        "METHOD": "POST",
        "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/normalize",
        "MESSAGE": "Multi-Status",
        "DATA": {"results": [{"name": name, "status": status} for name, status in items]},
    }


def _put_response(switch_id: str, name: str) -> dict:
    return {
        "RETURN_CODE": 200,
        "METHOD": "PUT",
        "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/switches/{switch_id}/interfaces/{name.replace('/', '%2F')}",
        "MESSAGE": "OK",
        "DATA": {},
    }


def _edge(payload: dict):
    return payload["configData"]["networkOS"]["policy"].get("portTypeEdgeTrunk")


SIGNATURE_CASES = [
    # (wire portTypeEdgeTrunk, edge_trunk_default argument, expected unconfigured default)
    (False, False, True),
    (True, False, False),
    (True, True, True),
    (False, True, False),
    (None, False, True),
    (False, "omitted", False),
    (True, "omitted", True),
]


@pytest.mark.parametrize("base", [NX_TRUNK_421, NX_TRUNK_431, AGG_FRESH], ids=["4.2.1", "4.3.1", "fresh"])
@pytest.mark.parametrize(("wire", "edge_default", "expected"), SIGNATURE_CASES)
def test_ethernet_aggregation_trunk_default_00100(base, wire, edge_default, expected) -> None:
    """
    # Summary

    Verify the trunk default signature judges `portTypeEdgeTrunk` against the switch role's value.

    ## Test

    - A defaults-only trunk record carries `portTypeEdgeTrunk` true, false or no such key
    - With the aggregation value (false): false and absent are the default, true is configured intent
    - With the value of every other role (true): true is the default, false is configured intent
    - Without the argument the signature behaves as before (true is the default)

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator._is_unconfigured_default
    """
    policy = {key: value for key, value in base.items() if key != "portTypeEdgeTrunk"}
    if wire is not None:
        policy["portTypeEdgeTrunk"] = wire
    record = _record("trunk", "nx-os", policy)
    if edge_default == "omitted":
        assert EthernetTrunkHostInterfaceOrchestrator._is_unconfigured_default(record) is expected
    else:
        assert EthernetTrunkHostInterfaceOrchestrator._is_unconfigured_default(record, edge_default) is expected


@pytest.mark.parametrize("state", ["gathered", "overridden"])
def test_ethernet_aggregation_trunk_default_00105(monkeypatch, state) -> None:
    """
    # Summary

    Verify `query_all` hides a free port on an aggregation switch and on a leaf, each judged by its own role, and reads nothing extra.

    ## Test

    - The aggregation switch holds a free port (edge false) and a port with edge true and nothing else
    - The leaf holds a free port (edge true) and a port with edge false and nothing else
    - Under `gathered`, and under `overridden` with an empty config, only the two ports that differ from their role default are returned
    - No request is sent beyond the seeded inventory

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetBaseOrchestrator._interface_edge_trunk_default
    """
    _quiet(monkeypatch)
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, state=state)
    orchestrator.rest_send.params["config"] = [{"switch_ip": IP_AGG}, {"switch_ip": IP_LEAF}] if state == "gathered" else []
    _seed(orchestrator, SN_AGG, AGG_FRESH, "Ethernet1/1")
    _seed(orchestrator, SN_AGG, NX_TRUNK_421, "Ethernet1/2")
    _seed(orchestrator, SN_LEAF, NX_TRUNK_421, "Ethernet1/3")
    _seed(orchestrator, SN_LEAF, AGG_DEFAULT, "Ethernet1/4")

    found = sorted((iface["switchId"], iface["interfaceName"]) for iface in orchestrator.query_all())

    assert found == [(SN_AGG, "Ethernet1/2"), (SN_LEAF, "Ethernet1/4")]
    assert orchestrator.rest_send.response_count == 0


def test_ethernet_aggregation_trunk_default_00110(monkeypatch) -> None:
    """
    # Summary

    Verify a normalize queue that mixes an aggregation switch and a leaf is sent as one request per role default, each with its value.

    ## Test

    - One pair on the aggregation switch and one on the leaf are queued for normalize, with distinct interface names
    - Two normalize requests are sent: the aggregation pair with `portTypeEdgeTrunk` false, the leaf pair with true
    - The normalize queue is empty afterwards

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_groups
    - EthernetBaseOrchestrator._normalize_interfaces
    """
    _quiet(monkeypatch)
    responses = [_normalize_response([("Ethernet1/1", "success")]), _normalize_response([("Ethernet1/3", "success")])]
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, responses)
    _seed(orchestrator, SN_AGG, AGG_DEFAULT | {"description": "configured"}, "Ethernet1/1")
    _seed(orchestrator, SN_LEAF, NX_TRUNK_421 | {"description": "configured"}, "Ethernet1/3")
    orchestrator._pending_normalizes = [("Ethernet1/1", SN_AGG), ("Ethernet1/3", SN_LEAF)]
    sent = _capture_requests(monkeypatch, orchestrator)

    assert orchestrator._normalize_groups() == [[("Ethernet1/1", SN_AGG)], [("Ethernet1/3", SN_LEAF)]]
    orchestrator._normalize_interfaces()

    assert [(body["switchInterfaces"], _edge(body)) for body in sent] == [
        ([{"interfaceName": "Ethernet1/1", "switchId": SN_AGG}], False),
        ([{"interfaceName": "Ethernet1/3", "switchId": SN_LEAF}], True),
    ]
    assert orchestrator._pending_normalizes == []


def test_ethernet_aggregation_trunk_default_00112(monkeypatch) -> None:
    """
    # Summary

    Verify the role grouping adds no request when every queued switch shares one role default.

    ## Test

    - Two pairs on the leaf and none on the aggregation switch are queued for normalize
    - `_normalize_groups` returns one group

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_groups
    """
    _quiet(monkeypatch)
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    pairs = [("Ethernet1/3", SN_LEAF), ("Ethernet1/4", SN_LEAF)]
    for name, switch_id in pairs:
        _seed(orchestrator, switch_id, NX_TRUNK_421 | {"description": "configured"}, name)
    orchestrator._pending_normalizes = list(pairs)

    assert orchestrator._normalize_groups() == [pairs]


def test_ethernet_aggregation_trunk_default_00115(monkeypatch) -> None:
    """
    # Summary

    Verify the per-interface reset PUT names `portTypeEdgeTrunk` false on an aggregation switch and omits the key on a leaf.

    ## Test

    - One pair on the aggregation switch and one on the leaf are queued for the per-interface reset
    - The aggregation PUT body carries `portTypeEdgeTrunk` false; the leaf PUT body has no such key
    - The reset queue is empty afterwards

    ## Classes and Methods

    - EthernetBaseOrchestrator._reset_interfaces
    """
    _quiet(monkeypatch)
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, [_put_response(SN_AGG, "Ethernet1/1"), _put_response(SN_LEAF, "Ethernet1/3")])
    _seed(orchestrator, SN_AGG, AGG_DEFAULT | {"bandwidth": 1000}, "Ethernet1/1")
    _seed(orchestrator, SN_LEAF, NX_TRUNK_421 | {"bandwidth": 1000}, "Ethernet1/3")
    orchestrator._pending_resets = [("Ethernet1/1", SN_AGG), ("Ethernet1/3", SN_LEAF)]
    sent = _capture_requests(monkeypatch, orchestrator)

    orchestrator._reset_interfaces()

    assert [(body["switchId"], "portTypeEdgeTrunk" in body["configData"]["networkOS"]["policy"], _edge(body)) for body in sent] == [
        (SN_AGG, True, False),
        (SN_LEAF, False, None),
    ]
    assert orchestrator._pending_resets == []


def test_ethernet_aggregation_trunk_default_00120(monkeypatch) -> None:
    """
    # Summary

    Verify a mixed HTTP 207 in the aggregation group dequeues per accepted item and leaves the later role group unsent.

    ## Test

    - Two pairs on the aggregation switch and one on the leaf are queued for normalize
    - The aggregation request answers 207 with one item `success` and one `failed`
    - `_normalize_interfaces` raises; the accepted pair left the queue, the rejected pair and the not-attempted leaf pair are still queued
    - Exactly one request was sent

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_interfaces
    - EthernetBaseOrchestrator._unsent_delete_pairs
    """
    _quiet(monkeypatch)
    responses = [_normalize_response([("Ethernet1/1", "success"), ("Ethernet1/2", "failed")])]
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator, responses)
    for name in ("Ethernet1/1", "Ethernet1/2"):
        _seed(orchestrator, SN_AGG, AGG_DEFAULT | {"description": "configured"}, name)
    _seed(orchestrator, SN_LEAF, NX_TRUNK_421 | {"description": "configured"}, "Ethernet1/3")
    orchestrator._pending_normalizes = [("Ethernet1/1", SN_AGG), ("Ethernet1/2", SN_AGG), ("Ethernet1/3", SN_LEAF)]

    with pytest.raises(RuntimeError, match="Bulk normalize failed"):
        orchestrator._normalize_interfaces()

    assert orchestrator.rest_send.response_count == 1
    assert orchestrator._pending_normalizes == [("Ethernet1/2", SN_AGG), ("Ethernet1/3", SN_LEAF)]
    assert ("Ethernet1/1", SN_AGG) not in orchestrator._unsent_delete_pairs()
    assert {("Ethernet1/2", SN_AGG), ("Ethernet1/3", SN_LEAF)} <= orchestrator._unsent_delete_pairs()


@pytest.mark.parametrize(
    ("switch_id", "policy", "expected"),
    [
        (SN_AGG, AGG_DEFAULT, True),
        (SN_AGG, NX_TRUNK_421, False),
        (SN_LEAF, NX_TRUNK_421, True),
        (SN_LEAF, AGG_DEFAULT, False),
    ],
    ids=["aggregation-false", "aggregation-true", "leaf-true", "leaf-false"],
)
def test_ethernet_aggregation_trunk_default_00130(switch_id, policy, expected) -> None:
    """
    # Summary

    Verify the already-reset check, which authorizes an absent delete and verifies a normalize, follows the switch role's trunk default.

    ## Test

    - A full defaults-only trunk record sits on the aggregation switch or the leaf with `portTypeEdgeTrunk` true or false
    - It is an exact reset target only when the value is the role's default

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    - EthernetBaseOrchestrator._edge_trunk_default
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    # The replay check reads the cached switch inventory for child subinterfaces, as `reconcile_absent_deletes` has loaded it.
    record = _seed(orchestrator, switch_id, policy, "Ethernet1/60")

    assert orchestrator._is_absent_delete_reset_target(record, "trunk", orchestrator._edge_trunk_default(switch_id)) is expected
    assert orchestrator._can_replay_absent_delete(record) is expected


def test_ethernet_aggregation_trunk_default_00135() -> None:
    """
    # Summary

    Verify a staged aggregation trunk reset is replayed when its interface record omits `switchId` (PR #726 review). The aggregation
    default differs from the fallback in `portTypeEdgeTrunk`, so without the switch the task resolved the record was judged against
    the wrong default and a `deploy: true` rerun reported no change.

    ## Test

    - The aggregation switch's inventory holds the role's defaults-only trunk record without a `switchId`
    - With the switch ID the caller resolved, the record is a replay target; `reconcile_absent_deletes` passes that ID
    - A record that names the leaf is not a replay target for the aggregation switch

    ## Classes and Methods

    - EthernetBaseOrchestrator._can_replay_absent_delete
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    # The replay check reads the cached switch inventory for child subinterfaces, as `reconcile_absent_deletes` has loaded it.
    for seeded_switch in (SN_AGG, SN_LEAF):
        _seed(orchestrator, seeded_switch, AGG_DEFAULT, "Ethernet1/60")
    record = _record("trunk", "nx-os", AGG_DEFAULT)
    del record["switchId"]

    assert orchestrator._can_replay_absent_delete(record, SN_AGG) is True
    assert orchestrator._can_replay_absent_delete(record | {"switchId": SN_LEAF}, SN_AGG) is False
    assert orchestrator._can_replay_absent_delete(record, SN_LEAF) is False
    assert orchestrator.rest_send.response_count == 0


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"switchId": SN_AGG}, False),
        ({"switchIp": IP_AGG}, False),
        ({"switchId": SN_LEAF}, True),
        ({"switchIp": IP_LEAF}, True),
        ({"switchIp": "198.51.100.9"}, True),
        ({}, True),
    ],
    ids=["id-aggregation", "ip-aggregation", "id-leaf", "ip-leaf", "unknown-ip", "no-identifier"],
)
def test_ethernet_aggregation_trunk_default_00140(record, expected) -> None:
    """
    # Summary

    Verify the role lookup for an interface record resolves `switchId` or `switchIp`, falls back to true, and sends nothing.

    ## Test

    - A record names its switch by `switchId`, by `switchIp` only, by an address no switch has, or not at all
    - The aggregation switch gives false; the leaf, an unknown address and a record without an identifier give true
    - No request is sent

    ## Classes and Methods

    - EthernetBaseOrchestrator._interface_edge_trunk_default
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)

    assert orchestrator._interface_edge_trunk_default(record) is expected
    assert orchestrator.rest_send.response_count == 0


def test_ethernet_aggregation_trunk_default_00150(monkeypatch) -> None:
    """
    # Summary

    Verify the post-normalize routed-residue check accepts a port that reads back at the aggregation default.

    ## Test

    - A port on the aggregation switch was normalized from a routed host and reads back as a clean trunk default with
      `portTypeEdgeTrunk` false
    - `_correct_normalized_routed_residue` sends no correction and does not raise
    - The same read-back with `portTypeEdgeTrunk` true is not the role default and has no routed residue: it raises

    ## Classes and Methods

    - EthernetBaseOrchestrator._correct_normalized_routed_residue
    """
    monkeypatch.setattr(FabricContext, "validate_for_read", lambda self: None)
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    pair = ("Ethernet1/1", SN_AGG)
    _seed(orchestrator, SN_AGG, AGG_DEFAULT, "Ethernet1/1")
    # The fresh read-back is the seeded record; only the re-read itself is skipped.
    monkeypatch.setattr(orchestrator.state_snapshot, "refresh", lambda serials: None)

    assert orchestrator._correct_normalized_routed_residue([pair]) == []
    assert orchestrator.rest_send.response_count == 0

    wrong = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    _seed(wrong, SN_AGG, NX_TRUNK_421, "Ethernet1/1")
    monkeypatch.setattr(wrong.state_snapshot, "refresh", lambda serials: None)
    with pytest.raises(RuntimeError, match="unexpected fresh policy fields"):
        wrong._correct_normalized_routed_residue([pair])


@pytest.mark.parametrize(
    ("switch_ip", "switch_id", "policy", "reaches_preview"),
    [
        (IP_AGG, SN_AGG, AGG_DEFAULT, True),
        (IP_AGG, SN_AGG, NX_TRUNK_421, False),
        (IP_LEAF, SN_LEAF, NX_TRUNK_421, True),
        (IP_LEAF, SN_LEAF, AGG_DEFAULT, False),
    ],
    ids=["aggregation-false", "aggregation-true", "leaf-true", "leaf-false"],
)
def test_ethernet_aggregation_trunk_default_00160(monkeypatch, switch_ip, switch_id, policy, reaches_preview) -> None:
    """
    # Summary

    Verify the negotiation-repair planning treats only the switch role's trunk default as an accepted reset echo.

    ## Test

    - A full defaults-only trunk record sits on the aggregation switch or the leaf with `portTypeEdgeTrunk` true or false
    - `requires_reset_auto_negotiation` consults the negotiation preview only when the record is the role's default

    ## Classes and Methods

    - EthernetBaseOrchestrator.requires_reset_auto_negotiation
    """
    orchestrator = _two_switches(EthernetTrunkHostInterfaceOrchestrator)
    record = _seed(orchestrator, switch_id, policy, "Ethernet1/1")
    model = orchestrator.model_class.from_config({"switch_ip": switch_ip, "interface_name": "Ethernet1/1"}, context={"state": "deleted"})
    previewed: list = []
    monkeypatch.setattr(
        EthernetBaseOrchestrator, "_retain_reset_auto_negotiation", lambda self, name, sid, current, **kwargs: previewed.append((name, sid)) or False
    )

    assert orchestrator.requires_reset_auto_negotiation(model, record) is False
    assert previewed == ([("Ethernet1/1", switch_id)] if reaches_preview else [])
