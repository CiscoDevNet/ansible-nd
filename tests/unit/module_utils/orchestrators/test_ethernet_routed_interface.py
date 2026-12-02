# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for ethernet_routed_interface orchestrator (issue #447).

Verifies that `EthernetRoutedInterfaceOrchestrator` correctly:
- declares the right `model_class` and `_managed_policy_types`
- opts OUT of the `capableSwitches` capability preflight (the endpoint returns an empty set for every
  ethernet mode on a VXLAN fabric even though writes succeed; vault: capable-switches-empty-for-ethernet-on-vxlan)
- filters `query_all` to the managed policy types only, excluding system routed policy types
  (`numbered`, `multiSiteLinkMember`, `vrfLiteLinkMember`, `csrMultisiteIfcMember`) whose intent
  `state: overridden` must never touch (underlay safety)

Uses the file-based `Sender` from `tests/unit/module_utils/sender_file.py` as the
`sender` dependency injected into a real `RestSend`. Responses are read from
`tests/unit/module_utils/fixtures/fixture_data/test_ethernet_routed_interface.json`.
"""

# pylint: disable=line-too-long
# pylint: disable=protected-access
# pylint: disable=redefined-outer-name
# pylint: disable=too-many-lines

from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import (
    EthernetRoutedConfigDataModel,
    EthernetRoutedInterfaceModel,
    NexusEthernetRoutedNetworkOSModel,
    NexusEthernetRoutedPolicyModel,
    XeEthernetRoutedNetworkOSModel,
    XeEthernetRoutedPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import (
    EthernetRoutedInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_ethernet_routed(key: str):
    """Load fixture data for the orchestrator's test_ethernet_routed_interface.json file."""
    return load_fixture("test_ethernet_routed_interface")[key]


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


def _build_orchestrator(gen_responses: ResponseGenerator, fabric_name: str = "fabric_1", params: dict | None = None) -> EthernetRoutedInterfaceOrchestrator:
    """Construct an orchestrator with the file-based RestSend injected."""
    rest_send = _build_rest_send(gen_responses, fabric_name=fabric_name, params=params)
    return EthernetRoutedInterfaceOrchestrator(rest_send=rest_send)


# =============================================================================
# Test: ClassVar / model_class
# =============================================================================


def test_ethernet_routed_orchestrator_00010() -> None:
    """
    # Summary

    Verify `model_class` points to `EthernetRoutedInterfaceModel`.

    ## Test

    - model_class is EthernetRoutedInterfaceModel

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.model_class
    """
    assert EthernetRoutedInterfaceOrchestrator.model_class is EthernetRoutedInterfaceModel


def test_ethernet_routed_orchestrator_00020() -> None:
    """
    # Summary

    Verify bulk-support flags inherited from `EthernetBaseOrchestrator`.

    ## Test

    - supports_bulk_create is True
    - supports_bulk_delete is True

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator
    """
    assert EthernetRoutedInterfaceOrchestrator.supports_bulk_create is True
    assert EthernetRoutedInterfaceOrchestrator.supports_bulk_delete is True


def test_ethernet_routed_orchestrator_00030() -> None:
    """
    # Summary

    Verify the orchestrator opts OUT of the `capableSwitches` capability preflight: the endpoint returns an empty
    `switches[]` for every ethernet mode on a VXLAN fabric (lab-verified 2026-07-27) even though the write paths
    succeed, so adopting it would veto every switch. `validate_switches_capable` must no-op without any API call.

    ## Test

    - `interface_type` and `interface_mode` ClassVars are both "" (the opt-out signal)
    - `validate_switches_capable` returns without consuming any response from an EMPTY response generator
      (any API attempt would raise)

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.interface_type
    - EthernetRoutedInterfaceOrchestrator.interface_mode
    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    assert EthernetRoutedInterfaceOrchestrator.interface_type == ""
    assert EthernetRoutedInterfaceOrchestrator.interface_mode == ""

    def responses():
        yield from ()

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    model = EthernetRoutedInterfaceModel(switch_ip="192.168.1.1", interface_name="Ethernet1/7")
    with does_not_raise():
        orchestrator.validate_switches_capable([model])


# =============================================================================
# Test: _managed_policy_types
# =============================================================================


def test_ethernet_routed_orchestrator_00100() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns exactly the union of the NX-OS and IOS-XE managed routed policy types.

    ## Test

    - Returned set is exactly {"routedHost", "iosXeRoutedHost"}

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    assert orchestrator._managed_policy_types() == {"routedHost", "iosXeRoutedHost"}


# =============================================================================
# Test: _is_unconfigured_default (static)
# =============================================================================


NX_DEFAULTS_ONLY_POLICY = {
    "policyType": "routedHost",
    "adminState": True,
    "fec": "auto",
    "ipRedirects": False,
    "mtu": 9216,
    "netflow": False,
    "pfc": False,
    "pimDrPriority": 1,
    "pimSparse": False,
    "ptp": False,
    "qos": False,
    "speed": "auto",
}


@pytest.mark.parametrize(
    "policy_overrides,expected",
    [
        ({}, True),
        ({"policyType": "iosXeRoutedHost", "mtu": 1500}, True),
        ({"ip": "10.99.31.1"}, False),
        ({"prefix": 30}, False),
        ({"description": "routed uplink"}, False),
        ({"routingTag": "54321"}, False),
        ({"vrfInterface": "blue"}, False),
        ({"extraConfig": "no ip redirects"}, False),
        ({"adminState": False}, False),
        ({"mtu": 1500}, False),
        ({"speed": "100Gb"}, False),
        ({"pimSparse": True}, False),
        ({"pimDrPriority": 100}, False),
        ({"netflow": True}, False),
        ({"qos": True}, False),
        ({"fec": "off"}, False),
        ({"ipRedirects": True}, False),
        ({"ptp": "false"}, True),
        ({"ptp": True}, False),
        ({"ptp": "true"}, False),
        ({"ptp": 0}, False),
    ],
    ids=[
        "nx_defaults_only",
        "xe_defaults_only",
        "ip_set",
        "prefix_set",
        "description_set",
        "routing_tag_set",
        "vrf_set",
        "extra_config_set",
        "admin_down",
        "mtu_nondefault",
        "speed_nondefault",
        "pim_sparse_on",
        "pim_dr_priority_set",
        "netflow_on",
        "qos_on",
        "fec_nondefault",
        "ip_redirects_on",
        "ptp_string_false_nd431",
        "ptp_on",
        "ptp_string_true",
        "ptp_zero_not_boolean",
    ],
)
def test_ethernet_routed_orchestrator_00200(policy_overrides, expected) -> None:
    """
    # Summary

    Exercise the truth table for `_is_unconfigured_default`. On switches whose fabric default interface policy is
    routed (lab-verified 2026-07-27: EVERY unused port on a borderGateway defaults to a defaults-only `routedHost`;
    core-router IOS-XE ports default to `iosXeRoutedHost`), this predicate is the only thing keeping those ports out
    of `before[]` - without it, `state: overridden` would normalize every unused port on the switch. Treat any
    loosening as review-blocking. The ND-injected `ptp` key counts as default as the boolean `False` (ND 4.2.1) or the
    string `"false"` (ND 4.3.1, issue #722) and as nothing else; the XE variant's `mtu` default is 1500 (per-policy-type
    defaults).

    ## Test

    - Matrix over the NX defaults-only signature with single-field overrides
    - Defaults-only (NX and XE) -> True; any configured field or non-default value -> False

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default()
    """
    policy = dict(NX_DEFAULTS_ONLY_POLICY)
    if policy_overrides.get("policyType") == "iosXeRoutedHost":
        policy = {"policyType": "iosXeRoutedHost", "adminState": True, "speed": "auto"}
    policy.update(policy_overrides)
    iface = {"configData": {"mode": "routed", "networkOS": {"policy": policy}}}
    assert EthernetRoutedInterfaceOrchestrator._is_unconfigured_default(iface) is expected


@pytest.mark.parametrize(
    "policy",
    [
        {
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
        },
        {"policyType": "routedHost", "adminState": True, "mtu": 9216, "netflow": False, "ptp": False, "speed": "auto"},
    ],
    ids=["nd431_border_gateway_and_spine_free_port", "nd421_border_gateway_port_never_modified"],
)
def test_ethernet_routed_orchestrator_00201(policy) -> None:
    """
    # Summary

    Verify `_is_unconfigured_default` recognizes the role-default routed policies ND echoes for free ports, in the exact wire
    shapes read from the lab on 2026-12-01 (issue #722). ND 4.3.1.175 echoes `ptp` as the string `"false"` and omits
    `pimDrPriority`; before the fix every free port on a border gateway and a spine failed the predicate there, so
    `state: overridden` would have reset all of them to `trunkHost`.

    ## Test

    - The ND 4.3.1.175 free-port policy (border gateway and spine) -> True
    - The sparse ND 4.2.1.10 policy of a border-gateway port never modified since the switch was added -> True

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default()
    """
    iface = {"configData": {"mode": "routed", "networkOS": {"networkOSType": "nx-os", "policy": policy}}}
    assert EthernetRoutedInterfaceOrchestrator._is_unconfigured_default(iface) is True


# =============================================================================
# Test: delete_bulk — IOS-XE interfaces are merge-only under state:overridden
# =============================================================================


def _nx_model(interface_name: str = "Ethernet1/31", switch_ip: str = "192.168.1.1") -> EthernetRoutedInterfaceModel:
    """Build a configured NX-OS routed model as it would come from before[]."""
    return EthernetRoutedInterfaceModel.from_response(
        {
            "switchIp": switch_ip,
            "interfaceName": interface_name,
            "interfaceType": "ethernet",
            "configData": {
                "mode": "routed",
                "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "routedHost", "ip": "10.99.31.1", "prefix": 30}},
            },
        }
    )


def _xe_model(interface_name: str = "GigabitEthernet2") -> EthernetRoutedInterfaceModel:
    """Build a configured IOS-XE routed model as it would come from before[]."""
    return EthernetRoutedInterfaceModel.from_response(
        {
            "switchIp": "192.168.1.2",
            "interfaceName": interface_name,
            "interfaceType": "ethernet",
            "configData": {
                "mode": "routed",
                "networkOS": {"networkOSType": "ios-xe", "policy": {"policyType": "iosXeRoutedHost", "ip": "10.10.1.1", "prefix": 30}},
            },
        }
    )


def test_ethernet_routed_orchestrator_00300() -> None:
    """
    # Summary

    Verify `state: overridden` never queues an IOS-XE interface for reset (XE merge-only). IOS-XE fabric links can carry
    plain configured `iosXeRoutedHost` with no intent-side ownership marker (lab-verified 2026-07-27: WAN1's multisite
    link GigabitEthernet2), so a fabric-wide overridden delete set computed from policy-type scope would strip real
    fabric links. Treat any loosening as review-blocking.

    ## Test

    - state is `overridden`; delete_bulk receives one NX-OS model and one IOS-XE model
    - Only the NX-OS interface is queued for normalize; the IOS-XE interface is skipped

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.delete_bulk()
    """

    def responses():
        yield responses_ethernet_routed("test_delete_bulk_00300a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, params={"state": "overridden"})
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model(), _xe_model()], existing_data={"interfaceName": "probe"})
    assert ("Ethernet1/31", "FDO11111AAA") in orchestrator._pending_normalizes
    assert all("GigabitEthernet2" not in pair for pair in orchestrator._pending_normalizes)


def test_ethernet_routed_orchestrator_00310() -> None:
    """
    # Summary

    Verify an explicitly named IOS-XE interface under `state: deleted` IS queued for reset — via the XE reset queue,
    never the normalize queue: `interfaceActions/normalize` is structurally unusable for IOS-XE (its body requires
    `mtu`, which C8000V rejects per-port; vault: c8000v-rejects-per-port-mtu). NX-OS interfaces keep the family
    normalize path. The merge-only skip applies only to the fabric-wide `overridden` delete set, not to interfaces
    the user asked for by name.

    ## Test

    - state is `deleted`; delete_bulk receives one NX-OS model and one IOS-XE model
    - The fabric links (consulted once for the IOS-XE ownership check) list no link, so the IOS-XE interface is not fabric-owned
    - The NX-OS interface is queued for normalize; the IOS-XE interface is queued for XE reset (and NOT normalize)
    - Both are queued for deploy

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.delete_bulk()
    """

    def responses():
        yield responses_ethernet_routed("test_delete_bulk_00310a")
        yield responses_ethernet_routed("test_delete_bulk_00310b")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, params={"state": "deleted"})
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model(), _xe_model()], existing_data={"interfaceName": "probe"})
    assert ("Ethernet1/31", "FDO11111AAA") in orchestrator._pending_normalizes
    assert ("GigabitEthernet2", "FDO22222BBB") in orchestrator._pending_xe_resets
    assert all("GigabitEthernet2" not in pair for pair in orchestrator._pending_normalizes)
    assert ("GigabitEthernet2", "FDO22222BBB") in orchestrator._pending_deploys


def test_ethernet_routed_orchestrator_00315() -> None:
    """
    # Summary

    Verify the XE reset payload is a defaults-only `iosXeRoutedHost` policy carrying the template default `mtu: 1500`. The
    2026-07-27 C8000V probe used an mtu-less body (ND 4.2.1 injects the schema defaults on the echo), but ND 4.3.1 rejects that
    PUT ("Validation failed for following fields: [mtu]", lab-verified 2026-09-14 on the CAMPUS1 Catalyst 9000v), so the body now
    carries the template default from `XeEthernetRoutedPolicyModel.payload_defaults` (issue #564); both releases land the
    interface on the same unconfigured-default signature so it leaves managed scope.

    ## Test

    - Payload carries interfaceName/interfaceType/switchId and mode "routed" / networkOSType "ios-xe"
    - Policy is exactly {policyType: iosXeRoutedHost, adminState: true, mtu: 1500}

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator._xe_reset_payload()
    """
    payload = EthernetRoutedInterfaceOrchestrator._xe_reset_payload("GigabitEthernet2", "FDO22222BBB", "routed")
    assert payload["interfaceName"] == "GigabitEthernet2"
    assert payload["interfaceType"] == "ethernet"
    assert payload["switchId"] == "FDO22222BBB"
    assert payload["configData"]["mode"] == "routed"
    assert payload["configData"]["networkOS"]["networkOSType"] == "ios-xe"
    # ND 4.3.1 rejects the reset PUT without `mtu` (issue #564; lab-verified 2026-09-14), so the body carries the template
    # default from `XeEthernetRoutedPolicyModel.payload_defaults`; 4.2.1 stores 1500 either way.
    assert payload["configData"]["networkOS"]["policy"] == {"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500}


def test_ethernet_routed_orchestrator_00320() -> None:
    """
    # Summary

    Verify `remove_pending` flushes the XE reset queue via per-interface PUT and empties it. After the switches and links
    GETs (`delete_bulk`), a single fixture response covers the one PUT; any additional request would exhaust the generator and fail.

    ## Test

    - state is `deleted`; delete_bulk queues one IOS-XE interface (the links GET lists no fabric link, so it is not fabric-owned)
    - `remove_pending` consumes exactly one PUT response and clears the XE reset queue

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.remove_pending()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00320a")
        yield responses_ethernet_routed("test_remove_pending_00320b")
        yield responses_ethernet_routed("test_remove_pending_00320c")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, params={"state": "deleted"})
    with does_not_raise():
        orchestrator.delete_bulk([_xe_model()], existing_data={"interfaceName": "probe"})
        orchestrator.remove_pending()
    assert orchestrator._pending_xe_resets == []


# =============================================================================
# Test: query_all — managed-set filter is the underlay-safety boundary
# =============================================================================


def test_ethernet_routed_orchestrator_00400() -> None:
    """
    # Summary

    Verify `query_all` keeps ONLY managed routed policy types and excludes system routed policy types. This is the
    underlay-safety boundary: `numbered` (fabric links), `multiSiteLinkMember`, `vrfLiteLinkMember`, and
    `csrMultisiteIfcMember` all carry `configData.mode: "routed"` on the wire, so filtering by mode alone would put
    fabric underlay intent in `before[]` and let `state: overridden` bulldoze it. Treat any loosening of this filter
    as review-blocking.

    ## Test

    - state is `merged`; config references both switches in the fabric
    - Switch 1 (NX-OS) returns: managed routedHost, trunkHost (other module), numbered, multiSiteLinkMember,
      vrfLiteLinkMember (all three system types with mode "routed")
    - Switch 2 (IOS-XE) returns: managed iosXeRoutedHost, csrMultisiteIfcMember (mode "routed"), and a loopback
    - Result contains exactly the two managed interfaces, each with `switchIp` injected

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_ethernet_routed("test_query_all_routed_00400a")
        yield responses_ethernet_routed("test_query_all_routed_00400b")
        yield responses_ethernet_routed("test_query_all_routed_00400c")
        yield responses_ethernet_routed("test_query_all_routed_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "merged", "config": [{"switch_ip": "192.168.1.1"}, {"switch_ip": "192.168.1.2"}]},
        )
        result = orchestrator.query_all()

    assert isinstance(result, list)
    kept = {(iface["interfaceName"], iface["configData"]["networkOS"]["policy"]["policyType"]) for iface in result}
    assert kept == {("Ethernet1/7", "routedHost"), ("GigabitEthernet3", "iosXeRoutedHost")}
    switch_ips = {iface["interfaceName"]: iface["switchIp"] for iface in result}
    assert switch_ips == {"Ethernet1/7": "192.168.1.1", "GigabitEthernet3": "192.168.1.2"}


def test_ethernet_routed_orchestrator_00405() -> None:
    """
    # Summary

    Verify `state: gathered` queries every switch without user configuration while preserving the routed module's
    managed-policy and unconfigured-default scope filters.

    ## Test

    - Gathered filtering remains disabled at both model and orchestrator levels
    - The gathered Lucene specification contains only the fixed ethernet base term
    - Gathered state has no `config` from which to derive a switch scope
    - Both fabric switches are queried
    - Configured `routedHost` and `iosXeRoutedHost` interfaces are retained with `switchIp` injected
    - System routed policy types, other interface types, and defaults-only routed interfaces remain excluded

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetBaseOrchestrator.query_all()
    - EthernetBaseOrchestrator._query_all_for_gathered()
    - NDBaseInterfaceOrchestrator._build_gathered_query_plan()
    - NDBaseInterfaceOrchestrator._query_interfaces_with_lucene()
    """
    assert EthernetRoutedInterfaceModel.supports_gathered_filtering is False
    assert EthernetRoutedInterfaceOrchestrator.supports_gathered_server_filtering is False
    assert EthernetRoutedInterfaceOrchestrator.gathered_lucene_spec.base_terms == (("interfaceType", "ethernet"),)
    assert dict(EthernetRoutedInterfaceOrchestrator.gathered_lucene_spec.field_map) == {}

    def responses():
        yield responses_ethernet_routed("test_query_all_routed_00400a")
        yield responses_ethernet_routed("test_query_all_routed_00400b")
        yield responses_ethernet_routed("test_query_all_routed_00400c")
        yield responses_ethernet_routed("test_query_all_routed_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "gathered"},
        )
        result = orchestrator.query_all()

    assert isinstance(result, list)

    kept = {
        (
            iface["interfaceName"],
            iface["configData"]["networkOS"]["policy"]["policyType"],
        )
        for iface in result
    }
    assert kept == {
        ("Ethernet1/7", "routedHost"),
        ("GigabitEthernet3", "iosXeRoutedHost"),
    }

    switch_ips = {iface["interfaceName"]: iface["switchIp"] for iface in result}
    assert switch_ips == {
        "Ethernet1/7": "192.168.1.1",
        "GigabitEthernet3": "192.168.1.2",
    }


def test_ethernet_routed_orchestrator_00406(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify routed gathered enters the shared paginated interface query, advances
    its offset, and returns managed routed interfaces from every page.

    ## Test

    - Configure one fabric switch for gathered state
    - The first page reports one remaining interface
    - The second page reports no remaining interfaces
    - Both pages use the fixed `interfaceType:ethernet` expression
    - `max` remains 500 and `offset` advances by the first page length
    - Both configured routed interfaces are returned

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetBaseOrchestrator.query_all()
    - EthernetBaseOrchestrator._query_all_for_gathered()
    - NDBaseInterfaceOrchestrator._query_interfaces_with_lucene()
    """

    def responses():
        yield {}

    orchestrator = _build_orchestrator(
        ResponseGenerator(responses()),
        params={"state": "gathered"},
    )
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={
            "192.168.1.1": "FDO11111AAA",
        },
    )

    pages = iter(
        [
            {
                "interfaces": [
                    {
                        "interfaceName": "Ethernet1/7",
                        "interfaceType": "ethernet",
                        "configData": {
                            "mode": "routed",
                            "networkOS": {
                                "networkOSType": "nx-os",
                                "policy": {
                                    "policyType": "routedHost",
                                    "ip": "10.99.99.1",
                                    "prefix": 30,
                                },
                            },
                        },
                    },
                ],
                "meta": {
                    "counts": {
                        "remaining": 1,
                    },
                },
            },
            {
                "interfaces": [
                    {
                        "interfaceName": "Ethernet1/8",
                        "interfaceType": "ethernet",
                        "configData": {
                            "mode": "routed",
                            "networkOS": {
                                "networkOSType": "nx-os",
                                "policy": {
                                    "policyType": "routedHost",
                                    "ip": "10.99.99.5",
                                    "prefix": 30,
                                },
                            },
                        },
                    },
                ],
                "meta": {
                    "counts": {
                        "remaining": 0,
                    },
                },
            },
        ]
    )
    requested_paths: list[str] = []

    monkeypatch.setattr(
        EthernetRoutedInterfaceOrchestrator,
        "validate_prerequisites",
        lambda self: None,
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return next(pages)

    monkeypatch.setattr(
        EthernetRoutedInterfaceOrchestrator,
        "_request",
        fake_request,
    )

    result = orchestrator.query_all()

    assert [iface["interfaceName"] for iface in result] == [
        "Ethernet1/7",
        "Ethernet1/8",
    ]
    assert {iface["switchIp"] for iface in result} == {
        "192.168.1.1",
    }
    assert requested_paths == [
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces?filter=interfaceType:ethernet&max=500&offset=0",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces?filter=interfaceType:ethernet&max=500&offset=1",
    ]


def test_ethernet_routed_orchestrator_00407(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify routed gathered applies the shared fabric-wide request limit before
    issuing interface inventory requests.

    ## Test

    - Model a fabric containing 301 switches
    - Gather-all requires at least one query per switch
    - The shared maximum is 300 logical switch queries
    - `query_all` fails before making an interface API request

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetBaseOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator._build_gathered_query_plan()
    - NDBaseInterfaceOrchestrator._enforce_gathered_query_limits()
    """

    def responses():
        yield {}

    orchestrator = _build_orchestrator(
        ResponseGenerator(responses()),
        params={"state": "gathered"},
    )

    switch_map = {f"10.0.{index // 250}.{index % 250 + 1}": f"SERIAL-{index}" for index in range(301)}
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="large_fabric",
        switch_map=switch_map,
    )

    requested_paths: list[str] = []

    monkeypatch.setattr(
        EthernetRoutedInterfaceOrchestrator,
        "validate_prerequisites",
        lambda self: None,
    )

    def unexpected_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return {}

    monkeypatch.setattr(
        EthernetRoutedInterfaceOrchestrator,
        "_request",
        unexpected_request,
    )

    with pytest.raises(
        RuntimeError,
        match="301 switch requests, exceeding the supported limit of 300",
    ):
        orchestrator.query_all()

    assert requested_paths == []


def test_ethernet_routed_orchestrator_00410() -> None:
    """
    # Summary

    Verify `state: overridden` scope excludes IOS-XE interfaces that are NOT named in the task config (XE merge-only):
    they must be invisible to `before[]`, not merely skipped at delete time, so the module's changed/diff reporting
    stays truthful — a delete-time-only skip would report the interface as removed while leaving it untouched.
    A configured NX-OS interface stays in scope regardless, and a NAMED IOS-XE interface stays in scope (here the
    config names GigabitEthernet3 in abbreviated lowercase to prove config names are canonicalized before matching).

    ## Test

    - state is `overridden`; config names Ethernet1/7 (NX) and gi3 (XE, abbreviated)
    - The unnamed configured XE interface set (none in this fixture beyond GigabitEthernet3) plus the named one
      resolve correctly: GigabitEthernet3 is retained because it is named
    - Re-run with config naming ONLY Ethernet1/7: GigabitEthernet3 is excluded from the result
    - The unnamed defaults-only NX-OS routed port Ethernet1/20 is in scope in both runs: the switch has no role, so its default is a
      trunk host and `overridden` returns the port to it (issue #725)

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    """

    def responses():
        yield responses_ethernet_routed("test_query_all_overridden_00410a")
        yield responses_ethernet_routed("test_query_all_overridden_00410b")
        yield responses_ethernet_routed("test_query_all_overridden_00410c")
        yield responses_ethernet_routed("test_query_all_overridden_00410d")

    gen_responses = ResponseGenerator(responses())
    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={
                "state": "overridden",
                "config": [
                    {"switch_ip": "192.168.1.1", "interface_name": "Ethernet1/7"},
                    {"switch_ip": "192.168.1.2", "interface_name": "gi3"},
                ],
            },
        )
        result = orchestrator.query_all()
    kept = {iface["interfaceName"] for iface in result}
    assert kept == {"Ethernet1/7", "Ethernet1/20", "GigabitEthernet3"}

    def responses_nx_only():
        yield responses_ethernet_routed("test_query_all_overridden_00410a")
        yield responses_ethernet_routed("test_query_all_overridden_00410b")
        yield responses_ethernet_routed("test_query_all_overridden_00410c")
        yield responses_ethernet_routed("test_query_all_overridden_00410d")

    gen_responses_nx_only = ResponseGenerator(responses_nx_only())
    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses_nx_only,
            params={"state": "overridden", "config": [{"switch_ip": "192.168.1.1", "interface_name": "Ethernet1/7"}]},
        )
        result = orchestrator.query_all()
    kept = {iface["interfaceName"] for iface in result}
    assert kept == {"Ethernet1/7", "Ethernet1/20"}


# =============================================================================
# Test: unconfigured-default signature is derived from the models' reverse_diff_defaults
# =============================================================================


@pytest.mark.parametrize(
    "policy_type,policy_cls,injected",
    [
        ("routedHost", NexusEthernetRoutedPolicyModel, {"ptp": False}),
        ("iosXeRoutedHost", XeEthernetRoutedPolicyModel, {"ptp": False}),
    ],
    ids=["routedHost", "iosXeRoutedHost"],
)
def test_ethernet_routed_orchestrator_00210(policy_type, policy_cls, injected) -> None:
    """
    # Summary

    The orchestrator's unconfigured-default signature for each managed policy type is the policy model's
    `reverse_diff_defaults` table plus the ND-injected read keys the model never declares (`ptp`),
    so the query-scope filter and the replaced/overridden reverse pass can never drift apart.

    ## Test

    - `_unconfigured_default_signature(policy_type)` equals `policy_cls.reverse_diff_defaults` merged with the injected keys
    - The model table is non-empty (a missing table would silently collapse the signature to `ptp` alone)

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator._unconfigured_default_signature()
    - InterfacePolicyStrictBase.reverse_diff_defaults
    """
    assert policy_cls.reverse_diff_defaults
    expected = {**policy_cls.reverse_diff_defaults, **injected}
    assert EthernetRoutedInterfaceOrchestrator._unconfigured_default_signature(policy_type) == expected


# =============================================================================
# Test: query_all — a named defaults-only interface is retained (PR #550 review)
# =============================================================================


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
def test_ethernet_routed_orchestrator_00420(state) -> None:
    """
    # Summary

    Verify `query_all` retains a defaults-only routed interface when the task names it, under every create/update state, while
    still dropping unnamed defaults-only interfaces. Without this, an explicit "make Ethernet1/20 routed with all defaults"
    task never converges: the second run filters the (now defaults-only) interface out of `before[]`, classifies it as a
    create, and reports `changed: true` forever. The config names the interface in lowercase to prove canonicalization.

    ## Test

    - Switch FDO11111AAA returns Ethernet1/7 (configured routedHost), Ethernet1/20 and Ethernet1/21 (both defaults-only)
    - Config names `ethernet1/20` only
    - Result keeps Ethernet1/7 (configured) and Ethernet1/20 (named default); Ethernet1/21 (unnamed default) is dropped under
      `merged` and `replaced`
    - Under `overridden` Ethernet1/21 is in scope: the switch has no role, so its default is a trunk host and the unnamed routed
      default is returned to it (issue #725)

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetRoutedInterfaceOrchestrator._named_interfaces()
    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default()
    """

    def responses():
        yield responses_ethernet_routed("test_query_all_named_default_00420a")
        yield responses_ethernet_routed("test_query_all_named_default_00420b")
        yield responses_ethernet_routed("test_query_all_named_default_00420c")

    gen_responses = ResponseGenerator(responses())
    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": state, "config": [{"switch_ip": "192.168.1.1", "interface_name": "ethernet1/20"}]},
        )
        result = orchestrator.query_all()
    kept = {iface["interfaceName"] for iface in result}
    swept = {"Ethernet1/21"} if state == "overridden" else set()
    assert kept == {"Ethernet1/7", "Ethernet1/20"} | swept


# =============================================================================
# Test: query_all — the exact ports an override selects for reset, for both ptp echoes (PR #724 review)
# =============================================================================


@pytest.mark.parametrize("ptp_echo", [False, "false"], ids=["ptp_boolean_nd421", "ptp_string_nd431"])
def test_ethernet_routed_orchestrator_00440(ptp_echo) -> None:
    """
    # Summary

    Verify which ports `state: overridden` selects for reset, not only how the `ptp` value is classified (issue #722). `query_all`
    is the selection boundary: the state machine resets every interface it returns that the task does not name. An unused port
    must stay out of that set whether ND echoes its injected `ptp` key as the boolean `False` (ND 4.2.1) or the string `"false"`
    (ND 4.3.1), while a configured port the task omits must stay in it. Asserting only `changed` would miss a run that resets
    both.

    ## Test

    - state is `overridden`; config names Ethernet1/1 only
    - Switch FDO11111AAA returns Ethernet1/1 (configured, named), Ethernet1/2 (defaults-only, `ptp` rewritten to `ptp_echo`)
      and Ethernet1/3 (configured with an IP address, not named)
    - `query_all` returns Ethernet1/1 and Ethernet1/3, so the reset targets are exactly Ethernet1/3

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetRoutedInterfaceOrchestrator._named_interfaces()
    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default()
    """
    interfaces = deepcopy(responses_ethernet_routed("test_query_all_override_reset_targets_00440c"))
    unused = next(iface for iface in interfaces["DATA"]["interfaces"] if iface["interfaceName"] == "Ethernet1/2")
    unused["configData"]["networkOS"]["policy"]["ptp"] = ptp_echo

    def responses():
        yield responses_ethernet_routed("test_query_all_override_reset_targets_00440a")
        yield responses_ethernet_routed("test_query_all_override_reset_targets_00440b")
        yield interfaces

    gen_responses = ResponseGenerator(responses())
    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={"state": "overridden", "config": [{"switch_ip": "192.168.1.1", "interface_name": "Ethernet1/1"}]},
        )
        result = orchestrator.query_all()
        named = orchestrator._named_interfaces()
    reset_targets = {iface["interfaceName"] for iface in result if (iface["switchIp"], iface["interfaceName"]) not in named}
    assert {iface["interfaceName"] for iface in result} == {"Ethernet1/1", "Ethernet1/3"}
    assert reset_targets == {"Ethernet1/3"}


# =============================================================================
# Test: port-channel member guard is state-aware under replaced/overridden (PR #550 review)
# =============================================================================


def _user_nx_model(policy_kwargs: dict, interface_name: str = "Ethernet1/7", switch_ip: str = "192.168.1.1") -> EthernetRoutedInterfaceModel:
    """Build a user-side NX-OS routed model whose policy carries exactly `policy_kwargs` (omitted fields stay None)."""
    return EthernetRoutedInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=EthernetRoutedConfigDataModel(
            network_os=NexusEthernetRoutedNetworkOSModel(
                network_os_type="nx-os",
                policy=NexusEthernetRoutedPolicyModel(policy_type="routedHost", **policy_kwargs),
            ),
        ),
    )


# This is deliberately not an authentic member record. It exercises the fail-closed
# path for contradictory evidence; authentic routed member policies are covered in
# test_ethernet_member_updates.py.
def _inconsistent_routed_host_wire(policy: dict, interface_name: str = "Ethernet1/7", port_channel_id: int = 10) -> dict:
    """Build stale evidence: routedHost policy plus an operational port-channel ID."""
    return {
        "interfaceName": interface_name,
        "interfaceType": "ethernet",
        "operData": {"portChannelId": port_channel_id},
        "configData": {"mode": "routed", "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "routedHost", **policy}}},
    }


def test_ethernet_routed_orchestrator_00600() -> None:
    """
    # Summary

    Verify `update` under `state: replaced` refuses a description-only replacement of a port-channel member that carries
    `ip`, `prefix`, and a non-default `mtu`: the omitted fields are removals the PUT would apply, and none of them is in the
    member allowlist. Before the state-aware guard, the `None` proposed values were skipped and the PUT cleared them.

    ## Test

    - state is `replaced`; existing wire state is a member of port-channel 10 with ip/prefix/mtu 9000/description
    - Proposed model carries only a new description
    - `update` raises `RuntimeError` naming the port-channel and the removed fields ip, mtu, prefix; no PUT, no deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_ethernet_routed("test_update_pc_member_replaced_00600a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "replaced"})
    existing = _inconsistent_routed_host_wire({"adminState": True, "description": "Old description", "ip": "10.10.10.1", "prefix": 30, "mtu": 9000})
    model = _user_nx_model({"description": "New description"})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'routedHost'.*inconsistent"):
        orchestrator.update(model, existing_data=existing)
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00610() -> None:
    """
    # Summary

    Verify `update` under `state: replaced` rejects contradictory membership evidence even when carried routed-host fields are
    unchanged and omitted values sit at defaults. A `routedHost` policy with a positive operational port-channel ID is not an
    authentic member and must fail closed before PUT.

    ## Test

    - Existing state carries `routedHost`, ip/prefix/default MTU, and operational port-channel 10
    - Proposed model carries the same ip/prefix and a new description
    - `update` rejects the evidence mismatch without PUT or deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_ethernet_routed("test_update_pc_member_replaced_00610a")
        yield responses_ethernet_routed("test_update_pc_member_replaced_00610b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "replaced"})
    existing = _inconsistent_routed_host_wire({"adminState": True, "description": "Old description", "ip": "10.10.10.1", "prefix": 30, "mtu": 9216})
    model = _user_nx_model({"description": "New description", "ip": "10.10.10.1", "prefix": 30})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'routedHost'.*inconsistent"):
        orchestrator.update(model, existing_data=existing)
    assert orchestrator.rest_send.verb != HttpVerbEnum.PUT.value
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00620() -> None:
    """
    # Summary

    Verify `state: merged` also rejects a `routedHost` record whose operData claims membership; merge semantics cannot make
    contradictory ownership evidence safe.

    ## Test

    - Existing state carries `routedHost`, ip/prefix/MTU, and operational port-channel 10
    - Proposed model carries only a new description
    - `update` rejects the evidence mismatch without PUT or deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_ethernet_routed("test_update_pc_member_merged_00620a")
        yield responses_ethernet_routed("test_update_pc_member_merged_00620b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _inconsistent_routed_host_wire({"adminState": True, "description": "Old description", "ip": "10.10.10.1", "prefix": 30, "mtu": 9000})
    model = _user_nx_model({"description": "New description"})

    with pytest.raises(RuntimeError, match=r"Update failed for.*operational port-channel membership 10.*configured policy is 'routedHost'.*inconsistent"):
        orchestrator.update(model, existing_data=existing)
    assert orchestrator._pending_deploys == []


# =============================================================================
# Test: preflight / preflight_delete validate in check mode too (PR #550 review)
# =============================================================================


def test_ethernet_routed_orchestrator_00700() -> None:
    """
    # Summary

    Verify `preflight` resolves every target switch even though this orchestrator opts out of the capability preflight, so a
    `--check` run fails on an unknown `switch_ip` exactly like a normal run would inside `create_bulk`.

    ## Test

    - Switch list contains only 192.168.1.1
    - `preflight` receives a model targeting 10.1.1.99
    - `RuntimeError` names the unresolvable IP; no capability GET is attempted (single fixture)

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._require_resolvable_switches()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_00700a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _user_nx_model({"ip": "10.10.10.1", "prefix": 30}, switch_ip="10.1.1.99")

    with pytest.raises(RuntimeError, match=r"Cannot resolve switch_ip to switchId in fabric 'fabric_1' for: 10\.1\.1\.99\."):
        orchestrator.preflight([model])


def test_ethernet_routed_orchestrator_00710() -> None:
    """
    # Summary

    Verify `preflight` runs the port-channel member guard, so a `--check` run rejects a prohibited change to a member instead
    of reporting a planned change that normal execution would refuse.

    ## Test

    - interfaceList reports Ethernet1/7 as a member of port-channel 10 with ip/prefix
    - Proposed model changes `ip` (not whitelisted) under `merged`; it is not a staged default-MTU correction
    - `preflight` raises `RuntimeError` naming the inconsistent port-channel membership

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_00710a")
        yield responses_ethernet_routed("test_preflight_00710b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _user_nx_model({"ip": "198.51.100.1"})

    with pytest.raises(RuntimeError, match=r"operational port-channel membership 10.*configured policy is 'routedHost'.*inconsistent"):
        orchestrator.preflight([model])


def test_ethernet_routed_orchestrator_00711() -> None:
    """
    # Summary

    Verify preflight permits an exact, undeployed replay of a contradictory
    routed-host bystander so fabric-wide overridden can preserve it without a
    PUT.

    ## Test

    - interfaceList reports routedHost intent plus stale portChannelId 10
    - Proposed overridden intent exactly matches the current routed policy
    - deploy is false, so preflight succeeds and no PUT is attempted

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - EthernetBaseOrchestrator._host_policy_replay_is_noop()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_00710a")
        yield responses_ethernet_routed("test_preflight_00710b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "overridden"})
    orchestrator.apply_config_actions({"config_actions": {"deploy": False}})
    model = _user_nx_model({"admin_state": True, "ip": "10.10.10.1", "prefix": 30})

    with does_not_raise():
        orchestrator.preflight([model])
    assert orchestrator.rest_send.verb != HttpVerbEnum.PUT.value


def test_ethernet_routed_orchestrator_00712() -> None:
    """
    # Summary

    Verify an exact replay of contradictory routed-host evidence still fails
    closed when deployment is requested, because a no-diff item can be sent to
    the switch during deploy reconciliation.

    ## Test

    - interfaceList reports routedHost intent plus stale portChannelId 10
    - Proposed overridden intent exactly matches the current routed policy
    - deploy is true, so preflight rejects the inconsistent evidence

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - EthernetBaseOrchestrator._check_port_channel_restrictions()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_00710a")
        yield responses_ethernet_routed("test_preflight_00710b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "overridden"})
    orchestrator.apply_config_actions({"config_actions": {"deploy": True}})
    model = _user_nx_model({"admin_state": True, "ip": "10.10.10.1", "prefix": 30})

    with pytest.raises(RuntimeError, match=r"operational port-channel membership 10.*configured policy is 'routedHost'.*inconsistent"):
        orchestrator.preflight([model])
    assert orchestrator.rest_send.verb != HttpVerbEnum.PUT.value


def test_ethernet_routed_orchestrator_00720() -> None:
    """
    # Summary

    Verify `preflight_delete` permits current routed-host intent with no parent
    claim despite a stale positive operational port-channel ID.

    ## Test

    - interfaceList reports `routedHost`, no parent claim, and stale `portChannelId: 10`
    - `preflight_delete` receives the existing model for Ethernet1/7
    - preflight succeeds, matching normal intent-first deletion

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight_delete()
    - EthernetBaseOrchestrator._check_port_channel_delete_restriction()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_delete_00720a")
        yield responses_ethernet_routed("test_preflight_delete_00720b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})

    with does_not_raise():
        orchestrator.preflight_delete([_nx_model("Ethernet1/7")])


def test_ethernet_routed_orchestrator_00730() -> None:
    """
    # Summary

    Verify `preflight_delete` fails on an unresolvable `switch_ip` before touching any interface state.

    ## Test

    - Switch list contains only 192.168.1.1
    - `preflight_delete` receives a model targeting 10.1.1.99
    - `RuntimeError` names the unresolvable IP (single fixture: no interfaceList GET is attempted)

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight_delete()
    - NDBaseInterfaceOrchestrator._require_resolvable_switches()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_delete_00730a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    model = _user_nx_model({}, switch_ip="10.1.1.99")

    with pytest.raises(RuntimeError, match=r"Cannot resolve switch_ip to switchId in fabric 'fabric_1' for: 10\.1\.1\.99\."):
        orchestrator.preflight_delete([model])


# =============================================================================
# Test: mixed 207 bulk response — accepted members are still deployed (PR #550 review)
# =============================================================================


def test_ethernet_routed_orchestrator_00800() -> None:
    """
    # Summary

    Verify a per-switch bulk create that fails with a mixed HTTP 207 still queues the exact-success member for deploy, and the
    failure-path finalizer then ships it. Without this, the accepted interface stays staged: a retry reads it as already
    matching, never re-queues it, and can succeed while the switch running state stays divergent.

    ## Test

    - One switch; Ethernet1/7 and Ethernet1/8 are non-member trunk ports on the wire
    - The bulk POST returns 207: Ethernet1/7 `success`, Ethernet1/8 `failed`
    - `create_bulk` raises `RuntimeError` naming the accepted subset; `_pending_deploys` holds only Ethernet1/7
    - `deploy_accepted_mutations` deploys exactly Ethernet1/7 and drains the queue

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._queue_accepted_bulk_items()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_create_bulk_207_00800a")
        yield responses_ethernet_routed("test_create_bulk_207_00800b")
        yield responses_ethernet_routed("test_create_bulk_207_00800c")
        yield responses_ethernet_routed("test_create_bulk_207_00800d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    orchestrator.deploy = True
    models = [
        _user_nx_model({"ip": "10.10.7.1", "prefix": 30}, interface_name="Ethernet1/7"),
        _user_nx_model({"ip": "10.10.8.1", "prefix": 30}, interface_name="Ethernet1/8"),
    ]

    with pytest.raises(RuntimeError, match=r"Bulk create failed: .*The controller accepted \['Ethernet1/7'\] from the same request"):
        orchestrator.create_bulk(models)
    assert orchestrator._pending_deploys == [("Ethernet1/7", "FDO11111AAA")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == [("Ethernet1/7", "FDO11111AAA")]
    assert orchestrator.rest_send.committed_payload == {"interfaces": [{"interfaceName": "Ethernet1/7", "switchId": "FDO11111AAA"}]}
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00810(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify a second same-name bulk create that fails before response cannot reuse the first switch's successful HTTP 207.

    ## Test

    - Ethernet1/7 is submitted in separate per-switch POST groups and the first returns an all-success HTTP 207
    - The second request raises from sender.commit() before recording a response
    - Only the first switch target is queued and deployed; the unsent second target is never inferred from stale response state

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._post_bulk_group()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00360a")
        yield responses_ethernet_routed("test_remove_pending_00360b")
        yield responses_ethernet_routed("test_remove_pending_00360d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    orchestrator.deploy = True
    assert orchestrator.fabric_context.get_switch_id("192.168.1.1") == "FDO11111AAA"
    sender = orchestrator.rest_send.sender
    original_commit = sender.commit
    commit_count = 0

    def fail_second_commit() -> None:
        nonlocal commit_count
        commit_count += 1
        if commit_count == 2:
            raise ValueError("second bulk create failed before response")
        original_commit()

    monkeypatch.setattr(sender, "commit", fail_second_commit)
    models = [
        _user_nx_model({"ip": "10.10.7.1", "prefix": 30}, switch_ip="192.168.1.1"),
        _user_nx_model({"ip": "10.10.8.1", "prefix": 30}, switch_ip="192.168.1.2"),
    ]
    with pytest.raises(RuntimeError, match=r"Bulk create failed: .*second bulk create failed before response") as exc_info:
        orchestrator.create_bulk(models, existing_data={"interfaceName": "probe"})

    assert "The controller accepted" not in str(exc_info.value)
    assert orchestrator._pending_deploys == [("Ethernet1/7", "FDO11111AAA")]
    monkeypatch.setattr(sender, "commit", original_commit)
    assert orchestrator.deploy_accepted_mutations() == [("Ethernet1/7", "FDO11111AAA")]
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00430() -> None:
    """
    # Summary

    Verify the `state: deleted` scope for named defaults-only interfaces follows the switch role (issue #723): a named defaults-only
    `routedHost` on a leaf stays in scope (its reset target is the trunk default, a real mode flip), while a named defaults-only
    `iosXeRoutedHost` on a core router is dropped because the reset lands exactly on that signature; keeping it would re-reset it
    and report a change on every `deleted` run (found by the SITE1/ISN lab run of the XE delete-idempotency scenario).

    ## Test

    - state is `deleted`; config names Ethernet1/20 (NX, defaults-only) and GigabitEthernet4 (XE, defaults-only)
    - Switch 1 (NX leaf) returns configured Ethernet1/7 and defaults-only Ethernet1/20; switch 2 (XE core router) returns configured
      GigabitEthernet3 and defaults-only GigabitEthernet4
    - Result keeps Ethernet1/7, Ethernet1/20 and GigabitEthernet3; GigabitEthernet4 is dropped

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.query_all()
    - EthernetBaseOrchestrator._interface_reset_mode()
    """

    def responses():
        yield responses_ethernet_routed("test_query_all_deleted_default_00430a")
        yield responses_ethernet_routed("test_query_all_deleted_default_00430b")
        yield responses_ethernet_routed("test_query_all_deleted_default_00430c")
        yield responses_ethernet_routed("test_query_all_deleted_default_00430d")

    gen_responses = ResponseGenerator(responses())
    with does_not_raise():
        orchestrator = _build_orchestrator(
            gen_responses,
            params={
                "state": "deleted",
                "config": [
                    {"switch_ip": "192.168.1.1", "interface_name": "Ethernet1/20"},
                    {"switch_ip": "192.168.1.2", "interface_name": "GigabitEthernet4"},
                ],
            },
        )
        result = orchestrator.query_all()
    kept = {iface["interfaceName"] for iface in result}
    assert kept == {"Ethernet1/7", "Ethernet1/20", "GigabitEthernet3"}


# =============================================================================
# Test: delete-path failure finalization deploys only controller-accepted resets (PR #550 review)
# =============================================================================


def test_ethernet_routed_orchestrator_00330() -> None:
    """
    # Summary

    Verify the failure-path finalizer deploys ONLY the IOS-XE resets the controller accepted. Three XE interfaces are queued for
    reset under `state: deleted`; the first PUT succeeds, the second fails, the third is never attempted. `remove_pending` raises
    with that partial-state detail, and `deploy_accepted_mutations` must deploy exactly the first interface — the failed and
    unattempted pairs stay in the XE reset queue (`_unsent_delete_pairs`) and are excluded, so an unrelated staged change on them
    is never shipped.

    ## Test

    - `delete_bulk` queues GigabitEthernet3/4/5 for XE reset and deploy (the links GET shows Gi4 only on a discovered-only
      adjacency, which is not ownership)
    - `remove_pending` raises `RuntimeError` naming Gi3 as reset, Gi4 as failed, Gi5 as not attempted; the queue holds Gi4 and Gi5
    - `deploy_accepted_mutations` deploys `[GigabitEthernet3]` only; Gi4/Gi5 remain in `_pending_deploys`

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.remove_pending()
    - EthernetRoutedInterfaceOrchestrator._unsent_delete_pairs()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00330a")
        yield responses_ethernet_routed("test_remove_pending_00330b")
        yield responses_ethernet_routed("test_remove_pending_00330c")
        yield responses_ethernet_routed("test_remove_pending_00330d")
        yield responses_ethernet_routed("test_remove_pending_00330e")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    models = [_xe_model("GigabitEthernet3"), _xe_model("GigabitEthernet4"), _xe_model("GigabitEthernet5")]
    with does_not_raise():
        orchestrator.delete_bulk(models, existing_data={"interfaceName": "probe"})

    match = (
        r"IOS-XE reset failed at GigabitEthernet4 on FDO22222BBB: .*"
        r"Successfully reset before failure: \['GigabitEthernet3'\]\. Not attempted: \['GigabitEthernet5'\]"
    )
    with pytest.raises(RuntimeError, match=match):
        orchestrator.remove_pending()
    assert orchestrator._pending_xe_resets == [("GigabitEthernet4", "FDO22222BBB"), ("GigabitEthernet5", "FDO22222BBB")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == [("GigabitEthernet3", "FDO22222BBB")]
    assert orchestrator.rest_send.committed_payload == {"interfaces": [{"interfaceName": "GigabitEthernet3", "switchId": "FDO22222BBB"}]}
    assert orchestrator._pending_deploys == [("GigabitEthernet4", "FDO22222BBB"), ("GigabitEthernet5", "FDO22222BBB")]


def test_ethernet_routed_orchestrator_00340() -> None:
    """
    # Summary

    Verify the failure-path finalizer deploys NOTHING when the NX-OS bulk normalize fails: the normalize is all-or-nothing, so
    every queued pair stays in the normalize queue and is excluded by `_unsent_delete_pairs`. No deploy request is issued (the
    response generator has no further fixture; any request would raise).

    ## Test

    - `delete_bulk` queues Ethernet1/31 and Ethernet1/32 for normalize and deploy
    - The normalize POST returns 500; `remove_pending` raises `Bulk normalize failed`
    - `deploy_accepted_mutations` returns `[]` and consumes no response

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._unsent_delete_pairs()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00340a")
        yield responses_ethernet_routed("nx_normalize_before_31_32")
        yield responses_ethernet_routed("test_remove_pending_00340b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model("Ethernet1/31"), _nx_model("Ethernet1/32")], existing_data={"interfaceName": "probe"})

    with pytest.raises(RuntimeError, match=r"Bulk normalize failed for \['Ethernet1/31', 'Ethernet1/32'\]"):
        orchestrator.remove_pending()
    assert orchestrator._pending_normalizes == [("Ethernet1/31", "FDO11111AAA"), ("Ethernet1/32", "FDO11111AAA")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == []
    assert orchestrator._pending_deploys == [("Ethernet1/31", "FDO11111AAA"), ("Ethernet1/32", "FDO11111AAA")]


def test_ethernet_routed_orchestrator_00350() -> None:
    """
    # Summary

    Verify a bulk normalize that fails with a MIXED HTTP 207 dequeues the exact-success member so the failure-path finalizer deploys
    it, while the rejected member stays queued as unsent. The normalize endpoint reports an independent status per interface, so the
    accepted member's reset IS on the controller; leaving it queued would strand it staged, and a retry would filter it out (its
    intent is already `trunkHost`) and never deploy it.

    ## Test

    - `delete_bulk` queues Ethernet1/31 and Ethernet1/32 for normalize and deploy
    - The normalize POST returns 207: Ethernet1/31 `success`, Ethernet1/32 `failed`
    - `remove_pending` raises naming Ethernet1/32 as failed and Ethernet1/31 as accepted; only Ethernet1/32 remains queued
    - `deploy_accepted_mutations` deploys exactly Ethernet1/31; Ethernet1/32 stays in the deploy queue

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._normalize_interfaces()
    - EthernetBaseOrchestrator._dequeue_accepted_normalizes()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00350a")
        yield responses_ethernet_routed("nx_normalize_before_31_32")
        yield responses_ethernet_routed("test_remove_pending_00350b")
        yield responses_ethernet_routed("nx_normalize_after_31_only")
        yield responses_ethernet_routed("test_remove_pending_00350c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model("Ethernet1/31"), _nx_model("Ethernet1/32")], existing_data={"interfaceName": "probe"})

    with pytest.raises(
        RuntimeError,
        match=r"Bulk normalize failed for \['Ethernet1/32'\]: .*The controller accepted \['Ethernet1/31'\] from the same request; their deploy stays queued\.$",
    ):
        orchestrator.remove_pending()
    assert orchestrator._pending_normalizes == [("Ethernet1/32", "FDO11111AAA")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == [("Ethernet1/31", "FDO11111AAA")]
    assert orchestrator.rest_send.committed_payload == {"interfaces": [{"interfaceName": "Ethernet1/31", "switchId": "FDO11111AAA"}]}
    assert orchestrator._pending_deploys == [("Ethernet1/32", "FDO11111AAA")]


def test_ethernet_routed_orchestrator_00360() -> None:
    """
    # Summary

    Verify the normalize queue is split into per-switch requests when the same interface name is queued on more than one switch:
    the 207 `results[]` identify interfaces by `name` only, so a single fabric-wide request could not correlate a mixed outcome back
    to `(interface_name, switch_id)`. Groups are sent fail-fast in queue order; a group the controller accepted is dequeued before a
    later group fails.

    ## Test

    - Ethernet1/31 is queued on FDO11111AAA and FDO22222BBB
    - First normalize POST (FDO11111AAA only) succeeds; second (FDO22222BBB only) returns 500
    - `remove_pending` raises naming the second switch's Ethernet1/31; only that pair remains queued
    - `deploy_accepted_mutations` deploys exactly the first switch's Ethernet1/31

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_groups()
    - EthernetBaseOrchestrator._normalize_interfaces()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00360a")
        yield responses_ethernet_routed("nx_normalize_before_31")
        yield responses_ethernet_routed("nx_normalize_before_peer_31")
        yield responses_ethernet_routed("test_remove_pending_00360b")
        yield responses_ethernet_routed("nx_normalize_after_31")
        yield responses_ethernet_routed("test_remove_pending_00360c")
        yield responses_ethernet_routed("test_remove_pending_00360d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    with does_not_raise():
        orchestrator.delete_bulk(
            [_nx_model("Ethernet1/31", switch_ip="192.168.1.1"), _nx_model("Ethernet1/31", switch_ip="192.168.1.2")],
            existing_data={"interfaceName": "probe"},
        )
    assert orchestrator._normalize_groups() == [[("Ethernet1/31", "FDO11111AAA")], [("Ethernet1/31", "FDO22222BBB")]]

    with pytest.raises(RuntimeError, match=r"Bulk normalize failed for \['Ethernet1/31'\]: .*None of these interfaces were reset\.$"):
        orchestrator.remove_pending()
    assert orchestrator.rest_send.committed_payload["switchInterfaces"] == [{"interfaceName": "Ethernet1/31", "switchId": "FDO22222BBB"}]
    assert orchestrator._pending_normalizes == [("Ethernet1/31", "FDO22222BBB")]

    with does_not_raise():
        deployed = orchestrator.deploy_accepted_mutations()
    assert deployed == [("Ethernet1/31", "FDO11111AAA")]
    assert orchestrator._pending_deploys == [("Ethernet1/31", "FDO22222BBB")]


def test_ethernet_routed_orchestrator_00370(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify a second same-name normalize that fails before receiving a response cannot reuse the first switch's successful HTTP 207.

    ## Test

    - Ethernet1/31 is queued on two switches and the first per-switch normalize returns an all-success HTTP 207
    - The second request raises from sender.commit() before recording a response
    - Only the first pair is accepted/deployable; the second pair remains pending and is never inferred from stale response state

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_interfaces()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00360a")
        yield responses_ethernet_routed("nx_normalize_before_31")
        yield responses_ethernet_routed("nx_normalize_before_peer_31")
        yield responses_ethernet_routed("test_remove_pending_00360b")
        yield responses_ethernet_routed("nx_normalize_after_31")
        yield responses_ethernet_routed("test_remove_pending_00360d")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    orchestrator.delete_bulk(
        [_nx_model("Ethernet1/31", switch_ip="192.168.1.1"), _nx_model("Ethernet1/31", switch_ip="192.168.1.2")],
        existing_data={"interfaceName": "probe"},
    )
    sender = orchestrator.rest_send.sender
    original_commit = sender.commit
    commit_count = 0

    def fail_second_commit() -> None:
        nonlocal commit_count
        if sender.verb == HttpVerbEnum.POST and sender.path.endswith("/interfaceActions/normalize"):
            commit_count += 1
            if commit_count == 2:
                raise ValueError("second normalize failed before response")
        original_commit()

    monkeypatch.setattr(sender, "commit", fail_second_commit)
    with pytest.raises(RuntimeError, match=r"Bulk normalize failed for \['Ethernet1/31'\].*None of these interfaces were reset"):
        orchestrator.remove_pending()

    assert orchestrator._accepted_multistatus_names(None) == set()
    assert orchestrator._pending_normalizes == [("Ethernet1/31", "FDO22222BBB")]
    monkeypatch.setattr(sender, "commit", original_commit)
    assert orchestrator.deploy_accepted_mutations() == [("Ethernet1/31", "FDO11111AAA")]
    assert orchestrator._pending_deploys == [("Ethernet1/31", "FDO22222BBB")]


# =============================================================================
# Test: fabric-ownership guard — an explicitly named fabric link is refused before any write (PR #550 review)
# =============================================================================


def _wire(policy: dict, interface_name: str, os_type: str = "nx-os", mode: str = "routed") -> dict:
    """Build the wire-state dict of a non-member interface carrying `policy` (policyType included by the caller)."""
    return {
        "interfaceName": interface_name,
        "interfaceType": "ethernet",
        "operData": {"portChannelId": -1},
        "configData": {"mode": mode, "networkOS": {"networkOSType": os_type, "policy": policy}},
    }


def _user_xe_model(policy_kwargs: dict, interface_name: str = "GigabitEthernet3", switch_ip: str = "192.168.1.2") -> EthernetRoutedInterfaceModel:
    """Build a user-side IOS-XE routed model whose policy carries exactly `policy_kwargs`."""
    return EthernetRoutedInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=EthernetRoutedConfigDataModel(
            network_os=XeEthernetRoutedNetworkOSModel(
                network_os_type="ios-xe",
                policy=XeEthernetRoutedPolicyModel(policy_type="iosXeRoutedHost", **policy_kwargs),
            ),
        ),
    )


def test_ethernet_routed_orchestrator_00900() -> None:
    """
    # Summary

    Verify `create_bulk` refuses an explicitly named NX-OS interface whose current wire policy is the `numbered` fabric-link type.
    The managed-set filter hides such an interface from `before[]`, so the state machine classifies a mistyped `interface_name` as a
    create; without this guard the bulk POST would replace the leaf->spine underlay intent with `routedHost`.

    ## Test

    - Existing wire state for Ethernet1/1 carries `policyType: numbered` (leaf->spine link)
    - `create_bulk` raises `RuntimeError` naming the system policy before any POST (single fixture: a POST would exhaust the generator)
    - Nothing is queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._check_fabric_ownership()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00900a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": "numbered", "adminState": True, "ip": "10.4.0.1", "prefix": 30, "mtu": 9216}, "Ethernet1/1")
    model = _user_nx_model({"ip": "192.0.2.1", "prefix": 30}, interface_name="Ethernet1/1")

    with pytest.raises(
        RuntimeError,
        match=r"Bulk create failed: Interface Ethernet1/1 on switch 192\.168\.1\.1 is owned by the fabric \(system policy 'numbered'\)\. "
        r"Refusing to overwrite it with policy 'routedHost'\.",
    ):
        orchestrator.create_bulk([model], existing_data=existing)
    assert orchestrator._pending_deploys == []


@pytest.mark.parametrize("system_policy", ["multiSiteLinkMember", "vrfLiteLinkMember", "vpcPeerKeepAlive", "mplsUplink", "unnumbered"])
def test_ethernet_routed_orchestrator_00910(system_policy) -> None:
    """
    # Summary

    Verify `update` refuses an explicitly named interface whose current wire policy is any other system routed type (multisite,
    VRF-Lite, vPC keep-alive, MPLS uplink, unnumbered underlay) — the guard is an allowlist of user-convertible host policies, not a
    denylist, so every fabric-provisioned type is refused.

    ## Test

    - Existing wire state carries the parametrized system policy type
    - `update` raises `RuntimeError` naming it before any PUT; nothing is queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator.update()
    - EthernetBaseOrchestrator._check_fabric_ownership()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00910a")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": system_policy, "adminState": True, "ip": "10.10.1.1", "prefix": 30}, "Ethernet1/3")
    model = _user_nx_model({"description": "typo"}, interface_name="Ethernet1/3")

    with pytest.raises(RuntimeError, match=rf"Update failed for .*owned by the fabric \(system policy '{system_policy}'\)"):
        orchestrator.update(model, existing_data=existing)
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00920() -> None:
    """
    # Summary

    Verify the guard preserves the normal host conversions: a free port carrying the fabric-default `trunkHost` converts to
    `routedHost` and the bulk POST proceeds. Also pins that an NX-OS-only run never fetches the fabric links — no links fixture
    precedes the POST, so a links GET would consume the POST response and the create would fail.

    ## Test

    - Existing wire state for Ethernet1/10 is a defaults-only `trunkHost`
    - `create_bulk` posts and queues the deploy; exactly two fixtures are consumed (switches, POST)

    ## Classes and Methods

    - EthernetBaseOrchestrator.create_bulk()
    - EthernetBaseOrchestrator._check_fabric_ownership()
    - EthernetBaseOrchestrator._check_fabric_ownership()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00920a")
        yield responses_ethernet_routed("test_ownership_00920b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": "trunkHost", "adminState": True, "allowedVlans": "none"}, "Ethernet1/10", mode="trunk")
    model = _user_nx_model({"ip": "192.0.2.1", "prefix": 30}, interface_name="Ethernet1/10")

    with does_not_raise():
        orchestrator.create_bulk([model], existing_data=existing)
    assert orchestrator._pending_deploys == [("Ethernet1/10", "FDO11111AAA")]
    assert orchestrator._fabric_link_endpoints_cache is None


def test_ethernet_routed_orchestrator_00930() -> None:
    """
    # Summary

    Verify `preflight` runs the fabric-ownership guard against the per-switch inventory, so a `--check` run naming a fabric link
    fails exactly like a normal run would inside `create_bulk` instead of reporting a planned change.

    ## Test

    - interfaceList reports Ethernet1/1 as a `numbered` leaf->spine link (lab-shaped record)
    - `preflight` raises `RuntimeError` naming the system policy

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight()
    - EthernetBaseOrchestrator._check_fabric_ownership()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00930a")
        yield responses_ethernet_routed("test_ownership_00930b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    model = _user_nx_model({"ip": "192.0.2.1", "prefix": 30}, interface_name="Ethernet1/1")

    with pytest.raises(RuntimeError, match=r"Interface Ethernet1/1 on switch 192\.168\.1\.1 is owned by the fabric \(system policy 'numbered'\)"):
        orchestrator.preflight([model])


def test_ethernet_routed_orchestrator_00940() -> None:
    """
    # Summary

    Verify an IOS-XE target that is an endpoint of a fabric link carrying an ND link policy is refused even though its own wire record
    is a plain defaults-only `iosXeRoutedHost` (the lab-observed C8000V shape: WAN1 GigabitEthernet3, endpoint of the ISN->SITE2
    `ebgpVrfLite` link). Policy type alone cannot express IOS-XE ownership, so the fabric links are consulted.

    ## Test

    - Existing wire state for GigabitEthernet3 is a defaults-only `iosXeRoutedHost` (passes the policy-type guard)
    - The links GET lists GigabitEthernet3 as the src endpoint of an `ebgpVrfLite` link
    - `create_bulk` raises `RuntimeError` naming the link before any POST; nothing is queued for deploy

    ## Classes and Methods

    - EthernetBaseOrchestrator._check_fabric_ownership()
    - EthernetBaseOrchestrator._fabric_link_endpoints()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00940a")
        yield responses_ethernet_routed("test_ownership_00940b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500, "speed": "auto"}, "GigabitEthernet3", os_type="ios-xe")
    model = _user_xe_model({"ip": "10.99.203.1", "prefix": 30})

    with pytest.raises(
        RuntimeError,
        match=r"Bulk create failed: Interface GigabitEthernet3 on switch 192\.168\.1\.2 is an endpoint of fabric link LINK-UUID-1 "
        r"\(ebgpVrfLite: WAN1 GigabitEthernet3 -> S2_BG1 Ethernet1/3\)\. Refusing to overwrite fabric-owned intent with policy 'iosXeRoutedHost'",
    ):
        orchestrator.create_bulk([model], existing_data=existing)
    assert orchestrator._pending_deploys == []
    assert set(orchestrator._fabric_link_endpoints()) == {("FDO22222BBB", "gigabitethernet3"), ("FDO33333CCC", "ethernet1/3")}


def test_ethernet_routed_orchestrator_00950() -> None:
    """
    # Summary

    Verify a discovered-only link (no `configData.policyType`) does not make an IOS-XE interface fabric-owned: ND has no intent on
    such an adjacency (lab-verified 2026-09-03: leaf->ToR uplinks, vPC peer links), so the write proceeds. Also pins that the links are
    fetched once per run: a second IOS-XE guard evaluation reuses the cache (no further links fixture is present).

    ## Test

    - The links GET lists GigabitEthernet4 only on a policy-less link (and GigabitEthernet3 on an `ebgpVrfLite` link)
    - `create_bulk` for GigabitEthernet4 posts and queues the deploy
    - A subsequent guard evaluation for another XE interface consumes no fixture

    ## Classes and Methods

    - EthernetBaseOrchestrator._check_fabric_ownership()
    - EthernetBaseOrchestrator._fabric_link_endpoints()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00950a")
        yield responses_ethernet_routed("test_ownership_00950b")
        yield responses_ethernet_routed("test_ownership_00950c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500, "speed": "auto"}, "GigabitEthernet4", os_type="ios-xe")
    model = _user_xe_model({"ip": "10.99.204.1", "prefix": 30}, interface_name="GigabitEthernet4")

    with does_not_raise():
        orchestrator.create_bulk([model], existing_data=existing)
    assert orchestrator._pending_deploys == [("GigabitEthernet4", "FDO22222BBB")]

    with does_not_raise():
        orchestrator._check_fabric_ownership(_user_xe_model({}, interface_name="GigabitEthernet5"), None)


def test_ethernet_routed_orchestrator_00960() -> None:
    """
    # Summary

    Verify the links listing is paginated via `meta.counts.remaining` / `offset`, so a fabric-owned endpoint on a later page is still
    found.

    ## Test

    - Page 1 (remaining: 1) carries only the policy-less GigabitEthernet4 adjacency; page 2 (offset=1) carries the `ebgpVrfLite` link
    - `create_bulk` for GigabitEthernet3 is refused; both pages were requested (the second with `offset=1`)

    ## Classes and Methods

    - EthernetBaseOrchestrator._fabric_link_endpoints()
    """

    def responses():
        yield responses_ethernet_routed("test_ownership_00960a")
        yield responses_ethernet_routed("test_ownership_00960b")
        yield responses_ethernet_routed("test_ownership_00960c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "merged"})
    existing = _wire({"policyType": "iosXeRoutedHost", "adminState": True, "mtu": 1500, "speed": "auto"}, "GigabitEthernet3", os_type="ios-xe")
    model = _user_xe_model({"ip": "10.99.203.1", "prefix": 30})

    with pytest.raises(RuntimeError, match=r"is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.create_bulk([model], existing_data=existing)
    assert orchestrator.rest_send.path == "/api/v1/manage/links?fabricName=fabric_1&offset=1"
    assert orchestrator._pending_deploys == []


# =============================================================================
# Test: fabric-ownership guard on the IOS-XE delete path (PR #550 review, akinross)
# =============================================================================


def test_ethernet_routed_orchestrator_00970() -> None:
    """
    # Summary

    Verify `preflight_delete` refuses an explicitly named IOS-XE interface that is an endpoint of a fabric link carrying an ND link
    policy, so a `--check` `state: deleted` run fails like a normal run would. NX-OS fabric links never reach the delete path (their
    system policy types are filtered out of `before[]` by `query_all`), but an IOS-XE link endpoint reads as a plain `iosXeRoutedHost`
    and passes that filter, so the XE reset PUT would otherwise strip the link's intent.

    ## Test

    - interfaceList reports GigabitEthernet3 as a defaults-only `iosXeRoutedHost` (not a port-channel member)
    - The links GET lists GigabitEthernet3 as the src endpoint of an `ebgpVrfLite` link
    - `preflight_delete` raises `RuntimeError` naming the link

    ## Classes and Methods

    - EthernetBaseOrchestrator.preflight_delete()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_ethernet_routed("test_preflight_delete_00970a")
        yield responses_ethernet_routed("test_preflight_delete_00970b")
        yield responses_ethernet_routed("test_preflight_delete_00970c")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})

    with pytest.raises(
        RuntimeError,
        match=r"Interface GigabitEthernet3 on switch 192\.168\.1\.2 is an endpoint of fabric link LINK-UUID-1 "
        r"\(ebgpVrfLite: WAN1 GigabitEthernet3 -> S2_BG1 Ethernet1/3\)\. Refusing to overwrite fabric-owned intent",
    ):
        orchestrator.preflight_delete([_xe_model("GigabitEthernet3")])


def test_ethernet_routed_orchestrator_00980() -> None:
    """
    # Summary

    Verify `delete_bulk` under `state: deleted` refuses an IOS-XE fabric-link endpoint before queueing anything: neither the XE reset
    nor its deploy is queued, so `remove_pending` / `deploy_pending` have nothing to ship for it.

    ## Test

    - The links GET lists GigabitEthernet3 as the src endpoint of an `ebgpVrfLite` link
    - `delete_bulk` raises `RuntimeError` naming the link
    - The XE reset queue and the deploy queue are both empty

    ## Classes and Methods

    - EthernetRoutedInterfaceOrchestrator.delete_bulk()
    - EthernetBaseOrchestrator._check_xe_fabric_link()
    """

    def responses():
        yield responses_ethernet_routed("test_delete_bulk_00980a")
        yield responses_ethernet_routed("test_delete_bulk_00980b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})

    with pytest.raises(RuntimeError, match=r"GigabitEthernet3 on switch 192\.168\.1\.2 is an endpoint of fabric link LINK-UUID-1"):
        orchestrator.delete_bulk([_xe_model("GigabitEthernet3")], existing_data={"interfaceName": "probe"})
    assert orchestrator._pending_xe_resets == []
    assert orchestrator._pending_deploys == []


def test_ethernet_routed_orchestrator_00990(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify the ND 4.3.1 fallback in `_post_normalize`: when the controller rejects the template body's `description: ""` with HTTP 400
    `minimum string length is 1`, the same group is resent once without `description`, the run remembers to omit it, and the
    delete-side bookkeeping is the normal success path (every pair dequeued, deploys still queued).

    ## Test

    - `delete_bulk` queues Ethernet1/31 and Ethernet1/32 for normalize and deploy
    - The first normalize POST returns 400 naming `/configData/networkOS/policy/description`; the resend returns 207 success for both
    - `remove_pending` does not raise; `_pending_normalizes` is empty; `_pending_deploys` still holds both pairs
    - The last normalize payload carries no `description`; `_normalize_omits_description` is set for the rest of the run
    - Five responses were consumed (switch list, initial inventory, rejection, resend, fresh reset inventory)

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._normalize_interfaces()
    - EthernetBaseOrchestrator._post_normalize()
    - EthernetBaseOrchestrator._rejected_empty_description()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_00990a")
        yield responses_ethernet_routed("nx_normalize_before_31_32")
        yield responses_ethernet_routed("test_remove_pending_00990b")
        yield responses_ethernet_routed("test_remove_pending_00990c")
        yield responses_ethernet_routed("nx_normalize_after_31_32")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    sender = orchestrator.rest_send.sender
    original_commit = sender.commit
    normalize_payloads = []

    def record_normalize_payload() -> None:
        if sender.verb == HttpVerbEnum.POST and sender.path.endswith("/interfaceActions/normalize"):
            normalize_payloads.append(deepcopy(sender.payload))
        original_commit()

    monkeypatch.setattr(sender, "commit", record_normalize_payload)
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model("Ethernet1/31"), _nx_model("Ethernet1/32")], existing_data={"interfaceName": "probe"})
    assert orchestrator._normalize_omits_description is False

    with does_not_raise():
        results = orchestrator.remove_pending()

    assert len(results) == 1
    assert not orchestrator._pending_normalizes
    assert orchestrator._pending_deploys == [("Ethernet1/31", "FDO11111AAA"), ("Ethernet1/32", "FDO11111AAA")]
    assert orchestrator._normalize_omits_description is True
    assert len(orchestrator.rest_send.responses) == 5
    assert len(normalize_payloads) == 2
    assert normalize_payloads[0]["configData"]["networkOS"]["policy"]["description"] == ""
    policy = normalize_payloads[-1]["configData"]["networkOS"]["policy"]
    assert "description" not in policy
    assert policy["policyType"] == "trunkHost"
    assert policy["extraConfig"] == ""
    assert normalize_payloads[-1]["switchInterfaces"] == [
        {"interfaceName": "Ethernet1/31", "switchId": "FDO11111AAA"},
        {"interfaceName": "Ethernet1/32", "switchId": "FDO11111AAA"},
    ]


def test_ethernet_routed_orchestrator_01000() -> None:
    """
    # Summary

    Verify `_post_normalize` does NOT resend on a 400 that is not the empty-description rejection: the request fails once, the
    error propagates with the existing all-or-nothing message, and every pair stays queued (the response generator has no further
    fixture, so a resend would raise a different error).

    ## Test

    - `delete_bulk` queues Ethernet1/31 for normalize and deploy
    - The normalize POST returns 400 naming `/configData/networkOS/policy/mtu`
    - `remove_pending` raises `Bulk normalize failed` with `None of these interfaces were reset`
    - `_pending_normalizes` still holds the pair; `_normalize_omits_description` stays `False`; three responses consumed (switch list, inventory, rejection)

    ## Classes and Methods

    - EthernetBaseOrchestrator.remove_pending()
    - EthernetBaseOrchestrator._post_normalize()
    - EthernetBaseOrchestrator._rejected_empty_description()
    """

    def responses():
        yield responses_ethernet_routed("test_remove_pending_01000a")
        yield responses_ethernet_routed("nx_normalize_before_31")
        yield responses_ethernet_routed("test_remove_pending_01000b")

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), params={"state": "deleted"})
    orchestrator.deploy = True
    with does_not_raise():
        orchestrator.delete_bulk([_nx_model("Ethernet1/31")], existing_data={"interfaceName": "probe"})

    with pytest.raises(RuntimeError, match=r"Bulk normalize failed for \['Ethernet1/31'\]: .*None of these interfaces were reset\.$"):
        orchestrator.remove_pending()

    assert orchestrator._pending_normalizes == [("Ethernet1/31", "FDO11111AAA")]
    assert orchestrator._normalize_omits_description is False
    assert len(orchestrator.rest_send.responses) == 3
    assert orchestrator.rest_send.committed_payload["configData"]["networkOS"]["policy"]["description"] == ""


# =============================================================================
# Test: normalize freshness bookkeeping never copies the response history (PR #563 review)
# =============================================================================


def _switch_inventory_response(switch_id: str) -> dict:
    """Build a GET-inventory-shaped response for `switch_id` so the RestSend history resembles a real per-switch query fan-out."""
    return {
        "RETURN_CODE": 200,
        "METHOD": "GET",
        "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/interfaces?switchId={switch_id}",
        "MESSAGE": "OK",
        "DATA": {"interfaces": [{"interfaceName": f"Ethernet1/{index}", "switchId": switch_id} for index in range(1, 65)]},
    }


def _scale_normalize_orchestrator(switch_count: int) -> EthernetRoutedInterfaceOrchestrator:
    """
    Build an orchestrator whose `_pending_normalizes` holds the SAME interface name on `switch_count` switches (so
    `_normalize_groups` falls back to one request per switch). Both the current snapshot and RestSend history contain each
    complete inventory, mirroring the state after `query_all` on a fabric where every leaf has that port.
    """
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), params={"state": "deleted"})
    # No switch inventory is served: an identity-only context reports no switch role, so every reset target is the trunk default.
    orchestrator.fabric_context._switch_map = {}
    for index in range(switch_count):
        switch_id = f"FDO{index:08d}"
        response = _switch_inventory_response(switch_id)
        orchestrator.rest_send.add_response(response)
        inventory = {row["interfaceName"].lower(): row for row in response["DATA"]["interfaces"]}
        snapshot = orchestrator.state_snapshot
        snapshot._interfaces_by_switch[switch_id] = deepcopy(inventory)
        snapshot._original_interfaces_by_switch[switch_id] = deepcopy(inventory)
        snapshot._revisions_by_switch[switch_id] = 1
        orchestrator._pending_normalizes.append(("Ethernet1/1", switch_id))
    return orchestrator


def _forbid_response_history_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any read of the deep-copying `RestSend.responses` property fail the test."""

    def _no_copy(self):  # pylint: disable=unused-argument
        raise AssertionError("normalize freshness bookkeeping must not read the deep-copying RestSend.responses property")

    monkeypatch.setattr(RestSend, "responses", property(_no_copy))


def test_ethernet_routed_orchestrator_01010(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Scale regression for the normalize freshness snapshot: with the same interface name queued on many switches the queue is sent
    one group per switch, and the per-group snapshot must be a cheap counter, not a deep copy of the whole response history (which
    grows with the switch count, making the run quadratic; PR #563 review benchmark: ~16 s of local copying at 200 switches).

    ## Test

    - Ethernet1/1 is queued on 50 switches; the RestSend history holds 50 inventory responses
    - `RestSend.responses` is patched to raise if read; `_request` is replaced by a stub that records one response per POST
    - `_normalize_interfaces` sends 50 groups, dequeues every pair, and never reads `responses`
    - `response_count` grew by exactly one per group

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_interfaces()
    - EthernetBaseOrchestrator._post_normalize()
    - RestSend.response_count
    """
    switch_count = 50
    orchestrator = _scale_normalize_orchestrator(switch_count)
    assert len(orchestrator._normalize_groups()) == switch_count
    posted: list[list[dict]] = []

    def _stub_request(self, path, verb, data=None, **kwargs):  # pylint: disable=unused-argument
        posted.append(data["switchInterfaces"])
        self.rest_send.add_response({"RETURN_CODE": 207, "METHOD": "POST", "REQUEST_PATH": path, "MESSAGE": "Multi-Status", "DATA": {}})
        return {}

    monkeypatch.setattr(EthernetRoutedInterfaceOrchestrator, "_request", _stub_request)
    _forbid_response_history_copy(monkeypatch)

    with does_not_raise():
        results = orchestrator._normalize_interfaces()

    assert len(results) == switch_count
    assert len(posted) == switch_count
    assert all(len(group) == 1 and group[0]["interfaceName"] == "Ethernet1/1" for group in posted)
    assert not orchestrator._pending_normalizes
    assert orchestrator.rest_send.response_count == 2 * switch_count


def test_ethernet_routed_orchestrator_01020(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify the failure side of the normalize freshness check is also copy-free and still correct: when a group's request raises
    WITHOUT the controller answering (the sender raised; issue #554 keeps the previous `response_current`), `_rejected_empty_description`
    must see that the count did not grow, not resend, and let the error propagate, all without reading the deep-copying `responses`.

    ## Test

    - Ethernet1/1 is queued on 20 switches; the RestSend history holds 20 inventory responses
    - `RestSend.responses` is patched to raise if read; `_request` succeeds for the first 3 groups and raises on the 4th without recording a response
    - `remove_pending` raises `Bulk normalize failed` with `None of these interfaces were reset`; no resend happened
    - The first 3 pairs are dequeued, the failing pair and the 16 not attempted stay queued; `response_count` grew by exactly 3

    ## Classes and Methods

    - EthernetBaseOrchestrator._normalize_interfaces()
    - EthernetBaseOrchestrator._post_normalize()
    - EthernetBaseOrchestrator._rejected_empty_description()
    - RestSend.response_count
    """
    switch_count = 20
    orchestrator = _scale_normalize_orchestrator(switch_count)
    calls: list[str] = []

    def _stub_request(self, path, verb, data=None, **kwargs):  # pylint: disable=unused-argument
        calls.append(data["switchInterfaces"][0]["switchId"])
        if len(calls) == 4:
            raise RuntimeError("sender raised before any response")
        self.rest_send.add_response({"RETURN_CODE": 207, "METHOD": "POST", "REQUEST_PATH": path, "MESSAGE": "Multi-Status", "DATA": {}})
        return {}

    monkeypatch.setattr(EthernetRoutedInterfaceOrchestrator, "_request", _stub_request)
    _forbid_response_history_copy(monkeypatch)

    with pytest.raises(RuntimeError, match=r"Bulk normalize failed for \['Ethernet1/1'\]: .*None of these interfaces were reset\. Not attempted: "):
        orchestrator._normalize_interfaces()

    assert calls == [f"FDO{index:08d}" for index in range(4)]
    assert orchestrator._normalize_omits_description is False
    assert orchestrator._pending_normalizes == [("Ethernet1/1", f"FDO{index:08d}") for index in range(3, switch_count)]
    assert orchestrator.rest_send.response_count == switch_count + 3
