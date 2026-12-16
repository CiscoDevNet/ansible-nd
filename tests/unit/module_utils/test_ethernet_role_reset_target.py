# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-aware ethernet reset-target check (issue #723).

The interface records below are the lab echoes captured on ND 4.2.1.10 and ND 4.3.1.175 on 2026-12-01: an untouched default
`routedHost` border-gateway port, the same port after a `trunkHost` reset PUT, and the Catalyst 9000v leaf and spine defaults.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import is_default_routed_host_policy
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.interface_default_config import InterfaceDefaultConfig
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_access_interface import EthernetAccessInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_dot1q_tunnel_host_interface import (
    EthernetDot1qTunnelHostInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import EthernetRoutedInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender

ORCHESTRATORS = [EthernetBaseOrchestrator, EthernetAccessInterfaceOrchestrator, EthernetTrunkHostInterfaceOrchestrator, EthernetRoutedInterfaceOrchestrator]


def _record(mode: str, network_os_type: str, policy: dict, name: str = "Ethernet1/60") -> dict:
    """Build an interface GET record around a policy."""
    return {
        "interfaceName": name,
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"mode": mode, "networkOS": {"networkOSType": network_os_type, "policy": deepcopy(policy)}},
    }


NX_ROUTED_421 = {
    "adminState": True,
    "fec": "auto",
    "ipRedirects": False,
    "mtu": 9216,
    "netflow": False,
    "pfc": False,
    "pimDrPriority": 1,
    "pimSparse": False,
    "policyType": "routedHost",
    "ptp": False,
    "qos": False,
    "speed": "auto",
}
NX_ROUTED_431 = {key: value for key, value in NX_ROUTED_421.items() if key != "pimDrPriority"} | {"ptp": "false"}
NX_TRUNK_421 = {
    "adminState": True,
    "allowedVlans": "none",
    "bpduFilter": "default",
    "bpduGuard": "default",
    "cdp": True,
    "debounceTimer": 100,
    "duplexMode": "auto",
    "errorDetectionAcl": True,
    "fec": "auto",
    "linkType": "auto",
    "monitor": False,
    "mtu": "jumbo",
    "negotiateAuto": True,
    "netflow": False,
    "orphanPort": False,
    "pfc": False,
    "policyType": "trunkHost",
    "portTypeEdgeTrunk": True,
    "ptp": False,
    "qos": False,
    "speed": "auto",
    "stormControl": False,
    "stormControlAction": "default",
    "vlanMapping": False,
}
NX_TRUNK_431 = {key: value for key, value in NX_TRUNK_421.items() if key != "debounceTimer"} | {"ptp": "false"}
XE_TRUNK = {"adminState": True, "allowedVlans": "none", "bpduGuard": "default", "mtu": 1500, "policyType": "iosXeTrunkHost", "speed": "auto"}
XE_ROUTED_AFTER_RESET = {"adminState": True, "mtu": 1500, "policyType": "iosXeRoutedHost", "speed": "auto"}
XE_ROUTED_421 = XE_ROUTED_AFTER_RESET | {"ptp": False}
XE_ROUTED_431 = XE_ROUTED_AFTER_RESET | {"ptp": "false"}

CASES = [
    ("nx routed 4.2.1", _record("routed", "nx-os", NX_ROUTED_421), "routed"),
    ("nx routed 4.3.1", _record("routed", "nx-os", NX_ROUTED_431), "routed"),
    ("nx trunk 4.2.1", _record("trunk", "nx-os", NX_TRUNK_421), "trunk"),
    ("nx trunk 4.3.1", _record("trunk", "nx-os", NX_TRUNK_431), "trunk"),
    ("xe trunk", _record("trunk", "ios-xe", XE_TRUNK, "GigabitEthernet1/0/22"), "trunk"),
    ("xe routed after reset", _record("routed", "ios-xe", XE_ROUTED_AFTER_RESET, "GigabitEthernet1/0/22"), "routed"),
    ("xe routed 4.2.1", _record("routed", "ios-xe", XE_ROUTED_421, "GigabitEthernet1/0/22"), "routed"),
    ("xe routed 4.3.1", _record("routed", "ios-xe", XE_ROUTED_431, "GigabitEthernet1/0/22"), "routed"),
]


@pytest.mark.parametrize("orchestrator_class", ORCHESTRATORS)
@pytest.mark.parametrize(("label", "record", "own_mode"), CASES, ids=[case[0] for case in CASES])
def test_ethernet_role_reset_target_00100(orchestrator_class, label, record, own_mode) -> None:
    """
    # Summary

    Verify a defaults-only record is "already reset" only for the reset mode it belongs to, identically in every ethernet module.

    ## Test

    - Each lab default echo is checked against its own mode and against the other mode
    - The own mode is `True`; the other mode is `False` (a default `trunkHost` on a routed-default role is not reset, and vice versa)

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    """
    other_mode = "trunk" if own_mode == "routed" else "routed"
    assert orchestrator_class._is_absent_delete_reset_target(deepcopy(record), own_mode) is True
    assert orchestrator_class._is_absent_delete_reset_target(deepcopy(record), other_mode) is False


@pytest.mark.parametrize(
    "extra",
    [
        {"ip": "10.99.99.1", "prefix": 30},
        {"description": "probe723"},
        {"somethingNew": 1},
        {"ptp": "true"},
        {"ptp": True},
        {"mtu": 1500},
        {"adminState": False},
    ],
)
@pytest.mark.parametrize("base", [NX_ROUTED_421, NX_ROUTED_431], ids=["4.2.1", "4.3.1"])
def test_ethernet_role_reset_target_00110(base, extra) -> None:
    """
    # Summary

    Verify a `routedHost` record carrying configuration, an unknown key or a non-default value is not the routed reset target.

    ## Test

    - A default routed echo is given an address, a description, an unknown key, an enabled `ptp`, a non-default `mtu` or admin-down
    - The check fails closed for the routed mode

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    - is_default_routed_host_policy
    """
    record = _record("routed", "nx-os", base | extra)
    assert EthernetBaseOrchestrator._is_absent_delete_reset_target(record, "routed") is False
    assert is_default_routed_host_policy(record["configData"]["networkOS"]["policy"]) is False


def test_ethernet_role_reset_target_00120() -> None:
    """
    # Summary

    Verify the routed reset target requires `mode: routed` and an ethernet record, not only a default policy.

    ## Test

    - A default `routedHost` policy under `mode: trunk` is rejected
    - A default `routedHost` policy on a non-ethernet record is rejected
    - A record with an unknown `configData` key is rejected

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    """
    wrong_mode = _record("trunk", "nx-os", NX_ROUTED_421)
    not_ethernet = _record("routed", "nx-os", NX_ROUTED_421) | {"interfaceType": "portChannel"}
    unknown_key = _record("routed", "nx-os", NX_ROUTED_421)
    unknown_key["configData"]["surprise"] = True
    for record in (wrong_mode, not_ethernet, unknown_key):
        assert EthernetBaseOrchestrator._is_absent_delete_reset_target(record, "routed") is False


@pytest.mark.parametrize("policy", [NX_ROUTED_421, NX_ROUTED_431, XE_ROUTED_AFTER_RESET, XE_ROUTED_421, XE_ROUTED_431])
def test_ethernet_role_reset_target_00130(policy) -> None:
    """
    # Summary

    Verify the shared routed default signature and the routed module's scope filter agree on every lab default echo.

    ## Test

    - `is_default_routed_host_policy` accepts each default routed policy
    - `EthernetRoutedInterfaceOrchestrator._is_unconfigured_default` accepts the same record

    ## Classes and Methods

    - is_default_routed_host_policy
    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default
    """
    assert is_default_routed_host_policy(deepcopy(policy)) is True
    assert EthernetRoutedInterfaceOrchestrator._is_unconfigured_default(_record("routed", "nx-os", policy)) is True


# =============================================================================
# Delete queues and reset stages by switch role
# =============================================================================

MODULES = [EthernetAccessInterfaceOrchestrator, EthernetTrunkHostInterfaceOrchestrator, EthernetRoutedInterfaceOrchestrator]
SWITCH_ID = "SERIAL1"
SWITCH_IP = "192.0.2.10"


def _put_response(name: str, return_code: int = 200) -> dict:
    """Build a per-interface PUT response."""
    return {
        "RETURN_CODE": return_code,
        "METHOD": "PUT",
        "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/switches/{SWITCH_ID}/interfaces/{name.replace('/', '%2F')}",
        "MESSAGE": "OK" if return_code == 200 else "Internal Server Error",
        "DATA": {},
    }


def _orchestrator(orchestrator_class, role, responses=(), state: str = "deleted"):
    """Build an ethernet orchestrator whose one switch has `role`; `responses` are served in order and nothing else is."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(iter(responses))
    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()
    rest_send = RestSend({"check_mode": False, "fabric_name": "fabric_1", "state": state})
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    orchestrator = orchestrator_class(rest_send=rest_send)
    context = orchestrator.fabric_context
    context._switch_map = {SWITCH_IP: SWITCH_ID}
    context._switch_map_by_id = {SWITCH_ID: SWITCH_IP}
    context._platform_map = {SWITCH_IP: None}
    record = {"switchId": SWITCH_ID, "fabricManagementIp": SWITCH_IP}
    if role is not None:
        record["switchRole"] = role
    context._switch_records_by_id = {SWITCH_ID: record}
    return orchestrator


def _delete_model(orchestrator, name: str = "Ethernet1/60"):
    """Build the family's deleted-state model for one interface."""
    return orchestrator.model_class.from_config({"switch_ip": SWITCH_IP, "interface_name": name}, context={"state": "deleted"})


def _existing(orchestrator, mode: str, policy: dict, name: str = "Ethernet1/60") -> dict:
    """Seed the switch inventory with one interface record and return it."""
    record = _record(mode, "nx-os" if "iosXe" not in policy["policyType"] else "ios-xe", policy, name)
    snapshot = orchestrator.state_snapshot
    snapshot._interfaces_by_switch.setdefault(SWITCH_ID, {})[name.lower()] = deepcopy(record)
    snapshot._original_interfaces_by_switch.setdefault(SWITCH_ID, {})[name.lower()] = deepcopy(record)
    snapshot._revisions_by_switch[SWITCH_ID] = 1
    return record


CONFIGURED_ROUTED = NX_ROUTED_421 | {"ip": "10.99.99.1", "prefix": 30, "description": "configured"}
CONFIGURED_TRUNK = NX_TRUNK_421 | {"description": "configured"}


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize("bulk", [False, True], ids=["delete", "delete_bulk"])
@pytest.mark.parametrize(
    ("role", "expect_reset"),
    [("borderGateway", True), ("spine", True), ("superSpine", True), ("borderSpine", True), ("leaf", False), ("tor", False), (None, False)],
)
def test_ethernet_role_reset_target_00200(orchestrator_class, bulk, role, expect_reset) -> None:
    """
    # Summary

    Verify an NX-OS delete is queued for the per-interface reset PUT on a routed-default role and for normalize otherwise.

    ## Test

    - A configured port is deleted through `delete` and through `delete_bulk`, in each ethernet module
    - On spine and border roles the pair is in `_pending_resets` only; on leaf, tor and a role-less switch in `_pending_normalizes` only
    - The pair is queued for deploy and no request is sent while queueing

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete
    - EthernetBaseOrchestrator.delete_bulk
    """
    orchestrator = _orchestrator(orchestrator_class, role)
    existing = _existing(orchestrator, "trunk", CONFIGURED_TRUNK)
    model = _delete_model(orchestrator)
    if bulk:
        orchestrator.delete_bulk([model], existing_data=existing)
    else:
        orchestrator.delete(model, existing_data=existing)
    pair = ("Ethernet1/60", SWITCH_ID)
    assert orchestrator._pending_resets == ([pair] if expect_reset else [])
    assert orchestrator._pending_normalizes == ([] if expect_reset else [pair])
    assert orchestrator._pending_deploys == [pair]
    assert orchestrator.rest_send.response_count == 0


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize(("mode", "policy"), [("trunk", CONFIGURED_TRUNK), ("routed", CONFIGURED_ROUTED)], ids=["from-trunk", "from-routed"])
def test_ethernet_role_reset_target_00210(orchestrator_class, mode, policy) -> None:
    """
    # Summary

    Verify `remove_pending` on a routed-default role sends exactly one PUT per port carrying the routed reset body.

    ## Test

    - A configured port on a border gateway is deleted and `remove_pending` runs with a single PUT response available
    - The committed payload is `InterfaceDefaultConfig.to_routed_reset_payload`; no normalize, preview or GET is sent (the generator
      would be exhausted)
    - The reset queue is empty afterwards and the pair stays queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending
    - EthernetBaseOrchestrator._reset_interfaces
    """
    orchestrator = _orchestrator(orchestrator_class, "borderGateway", [_put_response("Ethernet1/60")])
    existing = _existing(orchestrator, mode, policy)
    orchestrator.delete(_delete_model(orchestrator), existing_data=existing)

    orchestrator.remove_pending()

    assert orchestrator.rest_send.response_count == 1
    assert orchestrator.rest_send.committed_payload == InterfaceDefaultConfig.to_routed_reset_payload("Ethernet1/60", SWITCH_ID)
    assert orchestrator._pending_resets == []
    assert orchestrator._pending_deploys == [("Ethernet1/60", SWITCH_ID)]


def test_ethernet_role_reset_target_00220(monkeypatch) -> None:
    """
    # Summary

    Verify a routed reset that fails mid-batch leaves the failed and not-attempted pairs queued, and the failure-path finalizer
    deploys only the pair whose reset was accepted.

    ## Test

    - Three ports on a border gateway are deleted; the second PUT answers HTTP 500
    - `remove_pending` raises naming the failed port; `_pending_resets` holds the second and third pairs only
    - `deploy_accepted_mutations` deploys exactly the first pair

    ## Classes and Methods

    - EthernetBaseOrchestrator._reset_interfaces
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations
    """
    names = ["Ethernet1/60", "Ethernet1/61", "Ethernet1/62"]
    orchestrator = _orchestrator(EthernetRoutedInterfaceOrchestrator, "borderGateway", [_put_response(names[0]), _put_response(names[1], 500)])
    orchestrator.deploy = True
    for name in names:
        existing = _existing(orchestrator, "routed", CONFIGURED_ROUTED, name)
        orchestrator.delete(_delete_model(orchestrator, name), existing_data=existing)

    with pytest.raises(RuntimeError, match="Reset failed at Ethernet1/61"):
        orchestrator.remove_pending()

    assert orchestrator._pending_resets == [(names[1], SWITCH_ID), (names[2], SWITCH_ID)]
    deployed: list = []
    monkeypatch.setattr(type(orchestrator), "deploy_targets", lambda self, targets: deployed.append(list(targets)))
    assert orchestrator.deploy_accepted_mutations() == [(names[0], SWITCH_ID)]
    assert deployed == [[(names[0], SWITCH_ID)]]


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize(("role", "mode"), [("leaf", "trunk"), ("tor", "trunk"), ("spine", "routed"), ("borderGateway", "routed"), (None, "trunk")])
def test_ethernet_role_reset_target_00230(orchestrator_class, role, mode) -> None:
    """
    # Summary

    Verify the IOS-XE reset PUT carries the body for the switch role's mode, whichever ethernet module deletes the port.

    ## Test

    - An IOS-XE pair is queued for the XE reset on a switch with each role and `remove_pending` runs with one PUT response
    - The committed payload is `_xe_reset_payload` for the role's mode (`iosXeTrunkHost` on leaf-like roles, `iosXeRoutedHost` on spine
      and border roles)

    ## Classes and Methods

    - EthernetBaseOrchestrator._xe_reset_interfaces
    """
    name = "GigabitEthernet1/0/22"
    orchestrator = _orchestrator(orchestrator_class, role, [_put_response(name)])
    orchestrator._queue_xe_reset(name, SWITCH_ID)

    orchestrator.remove_pending()

    assert orchestrator.rest_send.committed_payload == EthernetBaseOrchestrator._xe_reset_payload(name, SWITCH_ID, mode)
    assert orchestrator._pending_xe_resets == []


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize("bulk", [False, True], ids=["delete", "delete_bulk"])
@pytest.mark.parametrize(
    ("mode", "policy", "message"),
    [
        ("routed", {"policyType": "multiSiteLinkMember", "adminState": True}, "protected or unsupported member policy"),
        ("routed", {"policyType": "numbered", "adminState": True}, "owned by the fabric"),
        ("routed", {"policyType": "l3PoMember", "adminState": True}, "port-channel"),
    ],
    ids=["fabric-link-member", "fabric-owned", "port-channel-member"],
)
def test_ethernet_role_reset_target_00240(orchestrator_class, bulk, mode, policy, message) -> None:
    """
    # Summary

    Verify the delete guards still refuse a fabric-owned port and a port-channel member on a routed-default role before anything is
    queued.

    ## Test

    - A fabric-link member and a port-channel member on a border gateway are named under `state: deleted`
    - `delete` / `delete_bulk` raise and no normalize, reset or deploy pair is queued

    ## Classes and Methods

    - EthernetBaseOrchestrator.delete
    - EthernetBaseOrchestrator.delete_bulk
    """
    orchestrator = _orchestrator(orchestrator_class, "borderGateway")
    existing = _existing(orchestrator, mode, policy)
    model = _delete_model(orchestrator)
    with pytest.raises(RuntimeError, match=message):
        if bulk:
            orchestrator.delete_bulk([model], existing_data=existing)
        else:
            orchestrator.delete(model, existing_data=existing)
    assert orchestrator._pending_resets == []
    assert orchestrator._pending_normalizes == []
    assert orchestrator._pending_deploys == []


# =============================================================================
# Replaying a staged reset when the interface record omits its switch ID (PR #726 review)
# =============================================================================


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize(
    ("record_switch_id", "expect_replay"),
    [(SWITCH_ID, True), (None, True), ("OTHERSERIAL", False)],
    ids=["switch-id-echoed", "switch-id-omitted", "switch-id-of-another-switch"],
)
def test_ethernet_role_reset_target_00250(monkeypatch, orchestrator_class, record_switch_id, expect_replay) -> None:
    """
    # Summary

    Verify a staged reset on a routed-default role is replayed for deployment when the interface record omits `switchId`. The
    response schema permits the omission, and the replay check used the record's own ID to find the switch role: without it the role
    fell back to `trunk`, the routed reset echo was judged another policy's intent, and a `deploy: true` rerun reported no change
    while the reset stayed pending.

    ## Test

    - A spine port carries the defaults-only `routedHost` policy a `deploy: false` delete left staged
    - `reconcile_absent_deletes` runs for that port with the record echoing the switch ID, omitting it, and naming another switch
    - The port is handed to the deploy replay in the first two cases and never when the record names a different switch

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.reconcile_absent_deletes
    - EthernetBaseOrchestrator._can_replay_absent_delete
    """
    orchestrator = _orchestrator(orchestrator_class, "spine")
    orchestrator.deploy = True
    _existing(orchestrator, "routed", NX_ROUTED_431)
    for records in (orchestrator.state_snapshot._interfaces_by_switch, orchestrator.state_snapshot._original_interfaces_by_switch):
        if record_switch_id is None:
            del records[SWITCH_ID]["ethernet1/60"]["switchId"]
        else:
            records[SWITCH_ID]["ethernet1/60"]["switchId"] = record_switch_id
    replayed: list = []

    def _capture(self, model_instances, *, empty_preview_is_converged):
        replayed.extend(model.interface_name for model in model_instances)
        return bool(model_instances)

    monkeypatch.setattr(type(orchestrator), "_reconcile_deploy_models", _capture)

    assert orchestrator.reconcile_absent_deletes([_delete_model(orchestrator)]) is expect_replay
    assert replayed == (["Ethernet1/60"] if expect_replay else [])
    assert orchestrator.rest_send.response_count == 0


@pytest.mark.parametrize("orchestrator_class", MODULES)
@pytest.mark.parametrize("with_child", [True, False], ids=["child-subinterface-exists", "no-child"])
@pytest.mark.parametrize("fabric_type", [None, "aimlVxlanEbgp", "aimlVxlanIbgp"])
def test_ethernet_role_reset_target_00260(monkeypatch, orchestrator_class, with_child, fabric_type) -> None:
    """
    # Summary

    Verify a routed parent already at its role default is not handed to the deploy replay while a child subinterface still exists
    under it, and is handed to it when no child exists (PR #726 review).

    ## Test

    - A spine port carries the defaults-only `routedHost` policy; `Ethernet1/60.110` is, or is not, in the switch inventory
    - `Ethernet1/600` is in the inventory too and is not a child of `Ethernet1/60`
    - `reconcile_absent_deletes` runs for the parent with deploy enabled
    - With the child: `RuntimeError`, nothing replayed, no request. Without it: the parent is replayed

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.reconcile_absent_deletes
    - EthernetBaseOrchestrator._can_replay_absent_delete
    """
    orchestrator = _orchestrator(orchestrator_class, "spine")
    orchestrator.deploy = True
    policy = NX_ROUTED_431
    if fabric_type:
        context = orchestrator.fabric_context
        context._fabric_details = {"name": "fabric_1", "management": {"type": fabric_type, "fabricMtu": 9216}}
        context._switch_records_by_id[SWITCH_ID].update(
            {"fabricName": "fabric_1", "fabricType": fabric_type, "additionalData": {"platformType": "nx-os"}}
        )
        policy = {"adminState": True, "mtu": 9216, "netflow": False, "policyType": "routedHost", "speed": "auto"}
    _existing(orchestrator, "routed", policy)
    _existing(orchestrator, "routed", NX_ROUTED_431, name="Ethernet1/600")
    if with_child:
        child = {"interfaceName": "Ethernet1/60.110", "interfaceType": "subInterface", "switchId": SWITCH_ID, "configData": {"mode": "routed"}}
        for records in (orchestrator.state_snapshot._interfaces_by_switch, orchestrator.state_snapshot._original_interfaces_by_switch):
            records[SWITCH_ID]["ethernet1/60.110"] = deepcopy(child)
    replayed: list = []

    def _capture(self, model_instances, *, empty_preview_is_converged):
        replayed.extend(model.interface_name for model in model_instances)
        return bool(model_instances)

    monkeypatch.setattr(type(orchestrator), "_reconcile_deploy_models", _capture)
    verified = []
    monkeypatch.setattr(type(orchestrator), "verify_ai_ebgp_resets", lambda _self, targets: verified.extend(targets))

    if with_child:
        with pytest.raises(RuntimeError, match=r"Ethernet1/60 on switch SERIAL1 .* child subinterfaces still exist"):
            orchestrator.reconcile_absent_deletes([_delete_model(orchestrator)])
        assert replayed == []
    else:
        assert orchestrator.reconcile_absent_deletes([_delete_model(orchestrator)]) is True
        assert replayed == ["Ethernet1/60"]
    assert verified == ([("Ethernet1/60", SWITCH_ID)] if fabric_type and not with_child else [])
    assert orchestrator.rest_send.response_count == 0


# =============================================================================
# A named port already at its role default under state: deleted
# =============================================================================

SCOPE_CASES = [
    # (module, role, mode, policy, name, expected in scope)
    (EthernetRoutedInterfaceOrchestrator, "borderGateway", "routed", NX_ROUTED_421, "Ethernet1/60", False),
    (EthernetRoutedInterfaceOrchestrator, "borderGateway", "routed", NX_ROUTED_431, "Ethernet1/60", False),
    (EthernetRoutedInterfaceOrchestrator, "spine", "routed", NX_ROUTED_431, "Ethernet1/60", False),
    (EthernetRoutedInterfaceOrchestrator, "leaf", "routed", NX_ROUTED_421, "Ethernet1/60", True),
    (EthernetRoutedInterfaceOrchestrator, None, "routed", NX_ROUTED_421, "Ethernet1/60", True),
    (EthernetTrunkHostInterfaceOrchestrator, "leaf", "trunk", NX_TRUNK_421, "Ethernet1/60", False),
    (EthernetTrunkHostInterfaceOrchestrator, None, "trunk", NX_TRUNK_431, "Ethernet1/60", False),
    (EthernetTrunkHostInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_421, "Ethernet1/60", True),
    (EthernetTrunkHostInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_431, "Ethernet1/60", True),
    (EthernetAccessInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_421, "Ethernet1/60", False),
    (EthernetDot1qTunnelHostInterfaceOrchestrator, "borderGateway", "trunk", NX_TRUNK_421, "Ethernet1/60", False),
    (EthernetRoutedInterfaceOrchestrator, "spine", "routed", XE_ROUTED_421, "GigabitEthernet1/0/22", False),
    (EthernetRoutedInterfaceOrchestrator, "spine", "routed", XE_ROUTED_431, "GigabitEthernet1/0/22", False),
    (EthernetRoutedInterfaceOrchestrator, "spine", "routed", XE_ROUTED_AFTER_RESET, "GigabitEthernet1/0/22", False),
    (EthernetRoutedInterfaceOrchestrator, "leaf", "routed", XE_ROUTED_AFTER_RESET, "GigabitEthernet1/0/22", True),
    (EthernetTrunkHostInterfaceOrchestrator, "leaf", "trunk", XE_TRUNK, "GigabitEthernet1/0/22", False),
    (EthernetTrunkHostInterfaceOrchestrator, "spine", "trunk", XE_TRUNK, "GigabitEthernet1/0/22", True),
]


@pytest.mark.parametrize(
    ("orchestrator_class", "role", "mode", "policy", "name", "in_scope"),
    SCOPE_CASES,
    ids=[f"{case[0].__name__[8:-21]}-{case[1]}-{case[3]['policyType']}-{index}" for index, case in enumerate(SCOPE_CASES)],
)
def test_ethernet_role_reset_target_00300(monkeypatch, orchestrator_class, role, mode, policy, name, in_scope) -> None:
    """
    # Summary

    Verify `query_all` under `state: deleted` keeps a named defaults-only port out of scope exactly when it already is the default
    for its switch role, so a second `deleted` run is a no-op, and keeps it in scope when the role default is the other mode.

    ## Test

    - One defaults-only port is in the switch inventory and named in the task under `state: deleted`
    - Routed module: out of scope on spine and border roles, in scope on a leaf or a role-less switch (reset to trunk)
    - Trunk module: out of scope on a leaf or a role-less switch, in scope on a border gateway or spine (reset to routed)
    - Access and dot1q modules never see a defaults-only `trunkHost` port: it is not their policy type
    - No request is sent beyond the seeded inventory

    ## Classes and Methods

    - EthernetTrunkHostInterfaceOrchestrator.query_all
    - EthernetRoutedInterfaceOrchestrator.query_all
    """
    monkeypatch.setattr(FabricContext, "validate_for_read", lambda self: None)
    monkeypatch.setattr(FabricContext, "validate_for_mutation", lambda self: None)
    orchestrator = _orchestrator(orchestrator_class, role)
    orchestrator.rest_send.params["config"] = [{"switch_ip": SWITCH_IP, "interface_name": name}]
    _existing(orchestrator, mode, policy, name)

    result = orchestrator.query_all()

    names = [iface.get("interfaceName") for iface in result]
    assert names == ([name] if in_scope else [])
    assert orchestrator.rest_send.response_count == 0
