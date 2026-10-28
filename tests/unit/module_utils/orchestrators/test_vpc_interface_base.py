# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `VpcInterfaceBaseOrchestrator`.

`VpcInterfaceBaseOrchestrator` is an abstract base shared by every vPC interface module (access, trunk-host, ...).
The concrete per-type orchestrators and models live on the branches stacked above this one, so these tests exercise
the base directly through `_StubVpcOrchestrator` / `_StubVpcInterfaceModel` -- minimal concrete subclasses that
bind `model_class` and `_managed_policy_types` without coupling to any per-feature module.

Coverage (per PR #334 review):
- `_resolve_peer_switch_id`: success, per-instance caching, missing-pair, and missing-`peerSwitchId`.
- `_inject_peer_switch_id`: injection into `configData.networkOS.policy`, and no-op when no policy is present.
- `create` / `update`: `switchId` + `peerSwitchId` injection, endpoint path/verb, deploy queuing, error wrapping.
- `delete`: per-interface DELETE path construction, deploy queuing (no bulk remove), error wrapping.
- `create_bulk`: per-switch grouping with a single peer lookup per primary switch (cache).
- `query_one`: per-interface GET path construction and error wrapping.
- `query_all`: fabric validation, `interfaceType`/`policyType` filtering, `switchIp` enrichment, per-peer dedup,
  and an explicit request-count lock (2 + one GET per switch) for the fabric-wide scan flagged in review.

Uses the file-based `Sender` from `tests/unit/module_utils/sender_file.py` injected into a real `RestSend`.
Responses are read from `tests/unit/module_utils/fixtures/fixture_data/test_vpc_interface_base.json`.
"""

# pylint: disable=disallowed-name
# pylint: disable=line-too-long
# pylint: disable=protected-access
# pylint: disable=redefined-outer-name
# pylint: disable=too-few-public-methods
# pylint: disable=too-many-lines
# pylint: disable=use-implicit-booleaness-not-comparison

from __future__ import annotations

import inspect
from typing import ClassVar, Literal, Type

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    Field,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import (
    EpManageInterfacesDelete,
    EpManageInterfacesGet,
    EpManageInterfacesListGet,
    EpManageInterfacesPost,
    EpManageInterfacesPut,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_access_interface import (
    AccessVpcHostInterfaceModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_trunk_host_interface import (
    TrunkVpcHostInterfaceModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import (
    NDNestedModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import (
    NDBaseInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_access_interface import (
    AccessVpcHostInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_interface_base import (
    VpcInterfaceBaseOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_trunk_host_interface import (
    TrunkVpcHostInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import (
    ResponseHandler,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import (
    does_not_raise,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import (
    load_fixture,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import (
    MockAnsibleModule,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import (
    ResponseGenerator,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender

# =============================================================================
# Stub model + orchestrator: minimal concrete subclasses of the abstract base
# =============================================================================


class _StubVpcPolicyModel(NDNestedModel):
    """Minimal vPC policy block mapping to `configData.networkOS.policy`."""

    policy_type: Literal["accessVpcHost"] = Field(default="accessVpcHost", alias="policyType", frozen=True)
    access_vlan: int | None = Field(default=None, alias="accessVlan")
    peer1_member_ports: list[str] = Field(default_factory=list, alias="peer1MemberPorts")
    peer1_port_channel_id: int | None = Field(default=None, alias="peer1PortChannelId")
    peer2_member_ports: list[str] = Field(default_factory=list, alias="peer2MemberPorts")
    peer2_port_channel_id: int | None = Field(default=None, alias="peer2PortChannelId")
    peer_switch_id: str | None = Field(default=None, alias="peerSwitchId")


class _StubVpcNetworkOSModel(NDNestedModel):
    """Minimal networkOS container mapping to `configData.networkOS`."""

    network_os_type: Literal["nx-os"] = Field(default="nx-os", alias="networkOSType", frozen=True)
    policy: _StubVpcPolicyModel | None = Field(default=None, alias="policy")


class _StubVpcConfigDataModel(NDNestedModel):
    """Minimal config-data container mapping to `configData`."""

    mode: Literal["access"] = Field(default="access", alias="mode", frozen=True)
    network_os: _StubVpcNetworkOSModel = Field(default_factory=_StubVpcNetworkOSModel, alias="networkOS")


class _StubVpcInterfaceModel(NDBaseModel):
    """Minimal vPC interface model: composite identifier, nested config mirroring the ND wire shape."""

    identifiers: ClassVar[list[str] | None] = ["switch_ip", "interface_name"]
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "composite"
    payload_exclude_fields: ClassVar[set[str]] = {"switch_ip"}

    switch_ip: str = Field(alias="switchIp")
    interface_name: str = Field(alias="interfaceName")
    interface_type: Literal["vpc"] = Field(default="vpc", alias="interfaceType", frozen=True)
    config_data: _StubVpcConfigDataModel | None = Field(default=None, alias="configData")


class _StubVpcOrchestrator(VpcInterfaceBaseOrchestrator):
    """Concrete subclass binding `model_class` and the managed policy type for the abstract base."""

    model_class: ClassVar[Type[NDBaseModel]] = _StubVpcInterfaceModel

    def _managed_policy_types(self) -> set[str]:
        return {"accessVpcHost"}


# =============================================================================
# Helpers
# =============================================================================


def responses_vpc_base(key: str):
    """Load fixture data for the test_vpc_interface_base.json file."""
    return load_fixture("test_vpc_interface_base")[key]


def _vpc_pair_response(switch_id: str, peer_switch_id: str) -> dict:
    """Build one authoritative vPC-pair response for reciprocal-safety tests."""

    return {
        "RETURN_CODE": 200,
        "METHOD": "GET",
        "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/switches/{switch_id}/vpcPair",
        "MESSAGE": "OK",
        "DATA": {"switchId": switch_id, "peerSwitchId": peer_switch_id},
    }


def _build_rest_send(
    gen_responses: ResponseGenerator,
    fabric_name: str = "fabric_1",
    state: str | None = None,
    config: list[dict] | None = None,
) -> RestSend:
    """Build a `RestSend` wired to the file-based `Sender` and the real `ResponseHandler`.

    `state` and `config` populate `rest_send.params` so `query_all`'s `_switches_to_query` scoping
    (fabric-wide for `overridden`, config-scoped otherwise) and its config-preference dedup can be exercised.
    """
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    params: dict = {"check_mode": False, "fabric_name": fabric_name}
    if state is not None:
        params["state"] = state
    if config is not None:
        params["config"] = config

    rest_send = RestSend(params)
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


def _build_orchestrator(
    gen_responses: ResponseGenerator,
    fabric_name: str = "fabric_1",
    state: str | None = None,
    config: list[dict] | None = None,
    results: Results | None = None,
) -> _StubVpcOrchestrator:
    """Construct a `_StubVpcOrchestrator` with the file-based `RestSend` injected.

    Pass `results` when a test needs to assert on the orchestrator's request sequence (`Results.path`); without it the base
    orchestrator registers nothing.
    """
    rest_send = _build_rest_send(gen_responses, fabric_name=fabric_name, state=state, config=config)
    return _StubVpcOrchestrator(rest_send=rest_send, results=results)


def _build_model(
    switch_ip: str = "192.168.1.1",
    interface_name: str = "vpc501",
    include_config: bool = True,
    peer1_member_ports: list[str] | None = None,
    peer2_member_ports: list[str] | None = None,
) -> _StubVpcInterfaceModel:
    """Build a minimal `_StubVpcInterfaceModel` instance for CRUD tests."""
    kwargs: dict = {"switch_ip": switch_ip, "interface_name": interface_name}
    if include_config:
        kwargs["config_data"] = _StubVpcConfigDataModel(
            network_os=_StubVpcNetworkOSModel(
                policy=_StubVpcPolicyModel(
                    access_vlan=100,
                    peer1_member_ports=peer1_member_ports or [],
                    peer1_port_channel_id=501,
                    peer2_member_ports=peer2_member_ports or [],
                    peer2_port_channel_id=501,
                )
            ),
        )
    return _StubVpcInterfaceModel(**kwargs)


_MEMBERSHIP_PRIMARY = "FDO11111AAA"
_MEMBERSHIP_PEER = "FDO22222BBB"


def _vpc_parent_record(
    switch_id: str,
    peer_switch_id: str,
    *,
    parent_name: str = "vpc501",
    mode: str = "access",
    policy_type: str = "accessVpcHost",
) -> dict:
    """Return a pair-wide one-sided vPC parent echo for membership preflight tests."""

    return {
        "switchId": switch_id,
        "interfaceName": parent_name,
        "interfaceType": "vpc",
        "configData": {
            "mode": mode,
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {
                    "policyType": policy_type,
                    "peerSwitchId": peer_switch_id,
                    "peer1PortChannelId": 501,
                    "peer1MemberPorts": ["Ethernet1/42"],
                    "peer2PortChannelId": 501,
                    "peer2MemberPorts": [],
                },
            },
        },
    }


def _vpc_member_record(*, mode: str = "access", policy_type: str = "accessVpcPoMember") -> dict:
    """Return the physical member that proves the parent slot belongs to peer 1."""

    return {
        "switchId": _MEMBERSHIP_PRIMARY,
        "interfaceName": "Ethernet1/42",
        "interfaceType": "ethernet",
        "configData": {
            "mode": mode,
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {
                    "policyType": policy_type,
                    "portChannelId": "501",
                    "primaryInterface": "vpc501",
                },
            },
        },
        "operData": {"portChannelId": 501},
    }


def _membership_inventories(
    *,
    mode: str = "access",
    parent_policy_type: str = "accessVpcHost",
    member_policy_type: str = "accessVpcPoMember",
) -> dict[str, dict[str, dict]]:
    """Return reciprocal parent copies with one physical member on the primary."""

    primary_parent = _vpc_parent_record(
        _MEMBERSHIP_PRIMARY,
        _MEMBERSHIP_PEER,
        mode=mode,
        policy_type=parent_policy_type,
    )
    peer_parent = _vpc_parent_record(
        _MEMBERSHIP_PEER,
        _MEMBERSHIP_PRIMARY,
        mode=mode,
        policy_type=parent_policy_type,
    )
    member = _vpc_member_record(mode=mode, policy_type=member_policy_type)
    return {
        _MEMBERSHIP_PRIMARY: {
            "vpc501": primary_parent,
            "ethernet1/42": member,
        },
        _MEMBERSHIP_PEER: {"vpc501": peer_parent},
    }


def _wire_membership_pair(
    monkeypatch,
    inventories: dict[str, dict[str, dict]],
    orchestrator_class: type[VpcInterfaceBaseOrchestrator] = _StubVpcOrchestrator,
) -> None:
    """Replace REST-backed identity/inventory lookups with one deterministic pair."""

    switch_ids = {
        "192.168.1.1": _MEMBERSHIP_PRIMARY,
        "192.168.1.2": _MEMBERSHIP_PEER,
    }
    peer_ids = {
        _MEMBERSHIP_PRIMARY: _MEMBERSHIP_PEER,
        _MEMBERSHIP_PEER: _MEMBERSHIP_PRIMARY,
    }
    monkeypatch.setattr(
        orchestrator_class,
        "_resolve_switch_id",
        lambda self, switch_ip: switch_ids[switch_ip],
    )
    monkeypatch.setattr(
        orchestrator_class,
        "_resolve_peer_switch_id",
        lambda self, switch_ip, primary_serial: peer_ids[primary_serial],
    )
    monkeypatch.setattr(
        orchestrator_class,
        "_switch_interfaces",
        lambda self, switch_id: inventories[switch_id],
    )


# =============================================================================
# Test: ClassVars / endpoint wiring
# =============================================================================


def test_vpc_interface_base_00010() -> None:
    """
    # Summary

    Verify the bulk-support flags: vPC supports bulk create but NOT bulk delete (the `interfaceActions/remove`
    endpoint returns `Invalid Interface` for vPC entries on ND 4.2.1, so delete goes per-interface).

    ## Test

    - `supports_bulk_create` is True
    - `supports_bulk_delete` is False

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator
    """
    assert VpcInterfaceBaseOrchestrator.supports_bulk_create is True
    assert VpcInterfaceBaseOrchestrator.supports_bulk_delete is False


def test_vpc_interface_base_00020() -> None:
    """
    # Summary

    Verify the per-verb endpoint classes are wired to the ND Manage Interfaces endpoints, including the
    per-interface DELETE endpoint added by this PR.

    The `*_endpoint` attributes are Pydantic instance fields (they hold the endpoint *type*), so they are read
    off an instance, not the class.

    ## Test

    - create/update/query_one/query_all endpoints point at the expected `EpManageInterfaces*` classes
    - `delete_endpoint` is the per-interface `EpManageInterfacesDelete`
    - `delete_bulk_endpoint` is None (bulk delete disabled)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    assert instance.create_endpoint is EpManageInterfacesPost
    assert instance.update_endpoint is EpManageInterfacesPut
    assert instance.delete_endpoint is EpManageInterfacesDelete
    assert instance.query_one_endpoint is EpManageInterfacesGet
    assert instance.query_all_endpoint is EpManageInterfacesListGet
    assert instance.delete_bulk_endpoint is None


# =============================================================================
# Test: _managed_policy_types
# =============================================================================


def test_vpc_interface_base_00100() -> None:
    """
    # Summary

    Verify the abstract base raises `NotImplementedError` for `_managed_policy_types` and the concrete stub overrides it.

    ## Test

    - Calling `VpcInterfaceBaseOrchestrator._managed_policy_types` (unbound) raises `NotImplementedError`
    - `_StubVpcOrchestrator._managed_policy_types()` returns `{"accessVpcHost"}`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    with pytest.raises(NotImplementedError, match=r"Subclasses must implement _managed_policy_types"):
        VpcInterfaceBaseOrchestrator._managed_policy_types(orchestrator)

    assert orchestrator._managed_policy_types() == {"accessVpcHost"}


# =============================================================================
# Test: _resolve_peer_switch_id
# =============================================================================


def test_vpc_preview_verification_expands_to_both_cached_peers() -> None:
    """One submitted vPC deploy must preview both switch copies when needed."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance._peer_serial_cache["FDO11111AAA"] = "FDO22222BBB"

    pairs = instance._preview_verification_pairs([("vpc501", "FDO11111AAA")])

    assert pairs == [
        ("vpc501", "FDO11111AAA"),
        ("vpc501", "FDO22222BBB"),
    ]


def test_vpc_pending_peer_preview_maps_to_submitted_parent() -> None:
    """A pending peer row still queues the one authoritative vPC deploy identity."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance._peer_serial_cache["FDO11111AAA"] = "FDO22222BBB"

    assert instance._pending_deploy_pairs([("vpc501", "FDO11111AAA")], {("vpc501", "FDO22222BBB")}) == [("vpc501", "FDO11111AAA")]
    assert instance._pending_deploy_pairs([("vpc501", "FDO11111AAA")], {("vpc999", "FDO22222BBB")}) == []


def test_vpc_exact_deploy_result_does_not_resolve_peer_or_preview() -> None:
    """Exact deploy evidence is matched to the one submitted vPC identity."""

    def responses():
        yield {
            "RETURN_CODE": 207,
            "METHOD": "POST",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy",
            "MESSAGE": "Multi-Status",
            "DATA": {
                "results": [
                    {
                        "interfaceName": "vpc501",
                        "switchId": "FDO11111AAA",
                        "status": "success",
                    }
                ]
            },
        }

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True
    instance._queue_deploy("vpc501", "FDO11111AAA")

    instance.deploy_pending()

    assert instance.rest_send.response_count == 1
    assert instance._peer_serial_cache == {}
    assert instance._pending_deploys == []


def test_vpc_derived_deploy_results_require_exact_pair_preview() -> None:
    """ND's derived port-channel rows defer vPC convergence proof to preview."""

    def responses():
        yield {
            "RETURN_CODE": 207,
            "METHOD": "POST",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy",
            "MESSAGE": "Multi-Status",
            "DATA": {
                "results": [
                    {
                        "interfaceName": "port-channel501",
                        "switchId": "FDO11111AAA",
                        "status": "success",
                    },
                    {
                        "interfaceName": "port-channel501",
                        "switchId": "FDO22222BBB",
                        "status": "success",
                    },
                ]
            },
        }
        yield {
            "RETURN_CODE": 207,
            "METHOD": "POST",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/preview",
            "MESSAGE": "Multi-Status",
            "DATA": {
                "configurationDiffs": [
                    {
                        "interfaceName": "vpc501",
                        "switchId": switch_id,
                        "status": "success",
                        "combinedConfigs": [
                            {
                                "configType": "pending",
                                "lines": 0,
                                "config": "interface vpc501\n",
                            },
                        ],
                    }
                    for switch_id in ("FDO11111AAA", "FDO22222BBB")
                ]
            },
        }

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True
    instance._peer_serial_cache.update(
        {
            "FDO11111AAA": "FDO22222BBB",
            "FDO22222BBB": "FDO11111AAA",
        }
    )
    instance._register_deploy_derived_identities(
        "vpc501",
        "FDO11111AAA",
        [
            ("port-channel501", "FDO11111AAA"),
            ("port-channel501", "FDO22222BBB"),
        ],
    )
    instance._queue_deploy("vpc501", "FDO11111AAA")

    instance.deploy_pending()

    assert instance.rest_send.response_count == 2
    assert instance.rest_send.path.endswith("/interfaceActions/preview")
    assert instance._pending_deploys == []


def test_vpc_interface_base_00200() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` reads the per-switch `vpcPair` endpoint and returns the peer serial.

    ## Test

    - vpcPair GET returns `peerSwitchId: FDO22222BBB`
    - `_resolve_peer_switch_id` returns `"FDO22222BBB"` and caches it under the primary serial

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    with does_not_raise():
        peer = instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")

    assert peer == "FDO22222BBB"
    # A one-sided endpoint record is cached only in the direction observed; it
    # must not fabricate reciprocal evidence for the peer.
    assert instance._peer_serial_cache == {"FDO11111AAA": "FDO22222BBB"}


def test_vpc_interface_base_00210() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` caches per primary serial: a second call for the same switch does NOT
    issue another `vpcPair` GET (only one response is provided).

    ## Test

    - First call consumes the single vpcPair response and returns the peer
    - Second call returns the cached peer without consuming another response (generator would be exhausted)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    with does_not_raise():
        first = instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")
        second = instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")

    assert first == "FDO22222BBB"
    assert second == "FDO22222BBB"


def test_vpc_interface_base_00220() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` raises `RuntimeError` when the switch is not in a vPC pair (vpcPair GET 404).

    ## Test

    - vpcPair GET returns 404 (empty body via `not_found_ok`)
    - `RuntimeError` mentions the switch IP, the serial, and points the user at `nd_manage_vpc_pair`
    - Nothing is cached

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    match = r"Switch 192\.168\.1\.1 \(serial FDO11111AAA\) is not in a vPC pair.*nd_manage_vpc_pair"
    with pytest.raises(RuntimeError, match=match):
        instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")

    assert instance._peer_serial_cache == {}


def test_vpc_interface_base_00230() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` raises `RuntimeError` when the vpcPair record omits `peerSwitchId`.

    ## Test

    - vpcPair GET returns 200 but the body has no `peerSwitchId`
    - `RuntimeError` matches `missing 'peerSwitchId'`
    - Nothing is cached

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    match = r"missing 'peerSwitchId'"
    with pytest.raises(RuntimeError, match=match):
        instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")

    assert instance._peer_serial_cache == {}


def test_vpc_reciprocal_pair_resolution_rejects_a_to_b_b_to_c() -> None:
    """Mutation-grade pair resolution requires B to identify A as its peer."""

    def responses():
        yield _vpc_pair_response("FDO11111AAA", "FDO22222BBB")
        yield _vpc_pair_response("FDO22222BBB", "FDO33333CCC")

    instance = _build_orchestrator(ResponseGenerator(responses()))

    with pytest.raises(RuntimeError, match=r"not reciprocal.*FDO33333CCC"):
        instance._resolve_reciprocal_peer_switch_id("192.168.1.1", "FDO11111AAA")


def test_vpc_pair_resolution_rejects_mismatched_returned_switch_id() -> None:
    """A switch-scoped vpcPair response cannot identify another switch."""

    response = _vpc_pair_response("FDO11111AAA", "FDO22222BBB")
    response["DATA"]["switchId"] = "FDO99999ZZZ"
    instance = _build_orchestrator(ResponseGenerator(iter((response,))))

    with pytest.raises(RuntimeError, match=r"declares switchId 'FDO99999ZZZ'"):
        instance._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")


def test_vpc_pair_resolution_reconciles_interface_echo_before_mutation() -> None:
    """Authoritative pair evidence may not contradict a cached interface echo."""

    def responses():
        yield _vpc_pair_response("FDO11111AAA", "FDO22222BBB")

    instance = _build_orchestrator(ResponseGenerator(responses()))
    conflicting_echo = _vpc_parent_record("FDO11111AAA", "FDO33333CCC")
    instance._pair_key(conflicting_echo, "192.168.1.1", "FDO11111AAA")

    with pytest.raises(RuntimeError, match=r"conflicts with interface inventory"):
        instance._resolve_reciprocal_peer_switch_id("192.168.1.1", "FDO11111AAA")
    assert instance.rest_send.response_count == 1


# =============================================================================
# Test: _inject_peer_switch_id
# =============================================================================


def test_vpc_interface_base_00300() -> None:
    """
    # Summary

    Verify `_inject_peer_switch_id` sets `peerSwitchId` inside `configData.networkOS.policy`.

    ## Test

    - Payload with a nested policy gets `peerSwitchId` injected
    - The same dict object is returned (in-place mutation)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._inject_peer_switch_id()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    payload = {"configData": {"networkOS": {"policy": {"policyType": "accessVpcHost"}}}}
    result = instance._inject_peer_switch_id(payload, "FDO22222BBB")

    assert result is payload
    assert payload["configData"]["networkOS"]["policy"]["peerSwitchId"] == "FDO22222BBB"


def test_vpc_interface_base_00310() -> None:
    """
    # Summary

    Verify `_inject_peer_switch_id` raises `RuntimeError` when there is no nested `policy` block to inject into. A
    vPC interface always needs a peer serial, so a policy-less payload is structurally invalid and must fail fast
    rather than be silently sent to ND as a one-sided vPC.

    ## Test

    - Payload with no `policy` key raises `RuntimeError` matching `missing the 'configData.networkOS.policy' block`
    - Payload with no `configData` key raises the same `RuntimeError`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._inject_peer_switch_id()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)

    match = r"missing the 'configData\.networkOS\.policy' block"

    no_policy: dict = {"configData": {"networkOS": {}}}
    with pytest.raises(RuntimeError, match=match):
        instance._inject_peer_switch_id(no_policy, "FDO22222BBB")

    no_config: dict = {"interfaceName": "vpc501"}
    with pytest.raises(RuntimeError, match=match):
        instance._inject_peer_switch_id(no_config, "FDO22222BBB")


# =============================================================================
# Test: create
# =============================================================================


def test_vpc_interface_base_00400() -> None:
    """
    # Summary

    Verify `create` resolves the switch and peer serials, injects `switchId` and `peerSwitchId`, wraps the payload
    in `{"interfaces": [...]}`, POSTs to the per-switch interfaces URL, and queues a deploy.

    ## Test

    - POST hits `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces`
    - Request body is `{"interfaces": [ {...} ]}` with one element
    - The element carries `interfaceType: vpc`, `switchId: FDO11111AAA`, no `switchIp`
    - `configData.networkOS.policy.peerSwitchId` is the resolved peer serial
    - `_pending_deploys` contains the single `(interface_name, switch_id)` pair

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.create()
    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    - VpcInterfaceBaseOrchestrator._inject_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model()

    with does_not_raise():
        instance.create(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert len(body["interfaces"]) == 1
    payload_item = body["interfaces"][0]
    assert payload_item["interfaceName"] == "vpc501"
    assert payload_item["interfaceType"] == "vpc"
    assert payload_item["switchId"] == "FDO11111AAA"
    assert "switchIp" not in payload_item
    assert payload_item["configData"]["networkOS"]["policy"]["peerSwitchId"] == "FDO22222BBB"
    assert instance._pending_deploys == [("vpc501", "FDO11111AAA")]


def test_vpc_interface_base_00410() -> None:
    """
    # Summary

    Verify `create` wraps a `_request` failure in `RuntimeError` and queues no deploy.

    ## Test

    - switches-list and vpcPair succeed; POST returns 500
    - `RuntimeError` matches `Create failed for`
    - `_pending_deploys` stays empty

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model()

    with pytest.raises(RuntimeError, match=r"Create failed for"):
        instance.create(model)

    assert instance._pending_deploys == []


def test_vpc_interface_base_00420() -> None:
    """
    # Summary

    Verify `create` surfaces the not-in-a-vPC-pair error (wrapped as `Create failed`) when the primary switch
    has no vpcPair record.

    ## Test

    - switches-list succeeds; vpcPair GET returns 404
    - `RuntimeError` matches `Create failed for .*is not in a vPC pair`
    - No deploy is queued

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.create()
    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model()

    with pytest.raises(RuntimeError, match=r"Create failed for .*is not in a vPC pair"):
        instance.create(model)

    assert instance._pending_deploys == []


# =============================================================================
# Test: update
# =============================================================================


def test_vpc_interface_base_00500() -> None:
    """
    # Summary

    Verify `update` issues a PUT to the per-interface URL, injects `switchId` + `peerSwitchId`, and queues a deploy.

    ## Test

    - PUT hits `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501`
    - Body carries `switchId`, no `switchIp`, and the injected `peerSwitchId`
    - `_pending_deploys` contains the `(vpc501, FDO11111AAA)` pair

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model()

    with does_not_raise():
        instance.update(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501"
    assert rest_send.verb == HttpVerbEnum.PUT.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert body["interfaceName"] == "vpc501"
    assert body["switchId"] == "FDO11111AAA"
    assert "switchIp" not in body
    assert body["configData"]["networkOS"]["policy"]["peerSwitchId"] == "FDO22222BBB"
    assert instance._pending_deploys == [("vpc501", "FDO11111AAA")]


def test_vpc_interface_base_00510() -> None:
    """
    # Summary

    Verify `update` wraps a `_request` failure in `RuntimeError` and queues no deploy.

    ## Test

    - switches-list and vpcPair succeed; PUT returns 500
    - `RuntimeError` matches `Update failed for`
    - `_pending_deploys` stays empty

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model()

    with pytest.raises(RuntimeError, match=r"Update failed for"):
        instance.update(model)

    assert instance._pending_deploys == []


def test_vpc_update_defers_removed_member_identity_to_parent_preview(monkeypatch) -> None:
    """An update must not guess a removed member's switch from peer-slot order."""

    def responses():
        yield {
            "RETURN_CODE": 200,
            "METHOD": "PUT",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501",
            "MESSAGE": "OK",
            "DATA": {},
        }

    instance = _build_orchestrator(ResponseGenerator(responses()))
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(
        instance,
        "_resolve_reciprocal_peer_switch_id",
        lambda switch_ip, switch_id: "FDO22222BBB",
    )
    instance.deploy = True
    previous = _build_model(peer2_member_ports=["Ethernet1/42"])
    desired = _build_model(peer2_member_ports=[])

    instance.update(desired, previous_model=previous)

    assert instance._pending_preview_derived_discovery == {("vpc501", "FDO11111AAA")}
    allowed = instance._allowed_derived_deploy_pairs([("vpc501", "FDO11111AAA")])
    assert allowed == set()
    assert instance._classify_deploy_results(
        {
            "results": [
                {
                    "interfaceName": "Ethernet1/42",
                    "switchId": "FDO22222BBB",
                    "status": "success",
                }
            ]
        },
        [("vpc501", "FDO11111AAA")],
    ) == (False, "results contains unexpected identity ('ethernet1/42', 'FDO22222BBB')")


def test_vpc_deploy_context_does_not_assign_operational_members_from_peer_slots(
    monkeypatch,
) -> None:
    """Pair-wide peer-slot ordering cannot assign cached children to a switch."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    monkeypatch.setattr(
        instance,
        "_resolve_reciprocal_peer_switch_id",
        lambda switch_ip, switch_id: "FDO22222BBB",
    )
    instance.deploy = True
    instance._switch_interfaces_cache = {
        "FDO11111AAA": {
            "ethernet1/41": {
                "interfaceName": "Ethernet1/41",
                "interfaceType": "ethernet",
                "switchId": "FDO11111AAA",
                "operData": {"portChannelId": 501},
            }
        },
        "FDO22222BBB": {
            "ethernet1/42": {
                "interfaceName": "Ethernet1/42",
                "interfaceType": "ethernet",
                "switchId": "FDO22222BBB",
                "operData": {"portChannelId": 501},
            }
        },
    }
    model = _build_model(peer1_member_ports=[], peer2_member_ports=[])

    instance._prepare_deploy_context(model, "FDO11111AAA")

    assert instance._pending_preview_derived_discovery == {("vpc501", "FDO11111AAA")}
    allowed = instance._allowed_derived_deploy_pairs([("vpc501", "FDO11111AAA")])
    assert allowed == set()


def test_vpc_pending_preview_registers_exact_children_on_both_peers() -> None:
    """Pair-expanded pending preview proves stale members per exact switch identity."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance._peer_serial_cache = {
        "FDO11111AAA": "FDO22222BBB",
        "FDO22222BBB": "FDO11111AAA",
    }
    instance._switch_interfaces_cache = {
        "FDO11111AAA": {
            "ethernet1/41": {
                "interfaceName": "Ethernet1/41",
                "interfaceType": "ethernet",
                "switchId": "FDO11111AAA",
            }
        },
        "FDO22222BBB": {
            "ethernet1/42": {
                "interfaceName": "Ethernet1/42",
                "interfaceType": "ethernet",
                "switchId": "FDO22222BBB",
            }
        },
    }
    instance._queue_preview_derived_discovery("vpc501", "FDO11111AAA")
    rows = []
    for switch_id, member_name in (
        ("FDO11111AAA", "Ethernet1/41"),
        ("FDO22222BBB", "Ethernet1/42"),
    ):
        rows.append(
            {
                "interfaceName": "vpc501",
                "switchId": switch_id,
                "status": "success",
                "combinedConfigs": [
                    {
                        "configType": "running",
                        "lines": 1,
                        "config": "interface port-channel501\n",
                    },
                    {
                        "configType": "pending",
                        "lines": 2,
                        "config": f"interface {member_name}\n  no channel-group 501\n",
                    },
                    {"configType": "expected", "lines": 0, "config": ""},
                ],
            }
        )

    processed = instance._register_pending_preview_derived_identities(
        {"configurationDiffs": rows},
        [("vpc501", "FDO11111AAA")],
    )

    assert processed == {("vpc501", "FDO11111AAA")}
    allowed = instance._allowed_derived_deploy_pairs([("vpc501", "FDO11111AAA")])
    assert ("ethernet1/41", "FDO11111AAA") in allowed
    assert ("ethernet1/42", "FDO22222BBB") in allowed


def test_vpc_pending_preview_allows_omitted_peer_children_only_with_post_preview() -> None:
    """ND 4.3.1 may omit peer child CLI before returning those children in the 207."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance._peer_serial_cache = {
        "FDO11111AAA": "FDO22222BBB",
        "FDO22222BBB": "FDO11111AAA",
    }
    instance._queue_preview_derived_discovery("vpc501", "FDO11111AAA")
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "vpc501",
                "switchId": "FDO11111AAA",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "lines": 1, "config": "interface port-channel501\n"},
                    {
                        "configType": "pending",
                        "lines": 3,
                        "config": "no interface port-channel501\ninterface Ethernet1/41\n  no channel-group 501\n",
                    },
                    {"configType": "expected", "lines": 0, "config": ""},
                ],
            },
            {
                "interfaceName": "vpc501",
                "switchId": "FDO22222BBB",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "lines": 1, "config": "Interface is not discovered"},
                    {"configType": "pending", "lines": 0, "config": ""},
                    {"configType": "expected", "lines": 0, "config": ""},
                ],
            },
        ]
    }

    processed = instance._register_pending_preview_derived_identities(
        preview,
        [("vpc501", "FDO11111AAA")],
    )

    assert processed == {("vpc501", "FDO11111AAA")}
    assert instance._preview_scoped_child_switches == {("vpc501", "FDO11111AAA"): {"FDO11111AAA", "FDO22222BBB"}}
    assert instance._preview_scoped_deploy_child_switches() == {("vpc501", "FDO11111AAA"): {"FDO11111AAA", "FDO22222BBB"}}
    allowed = instance._allowed_derived_deploy_pairs([("vpc501", "FDO11111AAA")])
    assert allowed == {("ethernet1/41", "FDO11111AAA")}

    live_207 = {
        "results": [
            {"interfaceName": "port-channel501", "switchId": "FDO22222BBB", "status": "success"},
            {"interfaceName": "Ethernet1/41", "switchId": "FDO22222BBB", "status": "success"},
            {"interfaceName": "port-channel501", "switchId": "FDO11111AAA", "status": "success"},
            {"interfaceName": "Ethernet1/41", "switchId": "FDO11111AAA", "status": "success"},
        ]
    }
    assert instance._classify_deploy_results(live_207, [("vpc501", "FDO11111AAA")]) == (False, None)

    outside_pair = {
        "results": [
            {"interfaceName": "Ethernet1/41", "switchId": "FDO33333CCC", "status": "success"},
        ]
    }
    assert instance._classify_deploy_results(outside_pair, [("vpc501", "FDO11111AAA")]) == (
        False,
        "results contains unexpected identity ('ethernet1/41', 'FDO33333CCC')",
    )

    non_child = {
        "results": [
            {"interfaceName": "loopback501", "switchId": "FDO22222BBB", "status": "success"},
        ]
    }
    assert instance._classify_deploy_results(non_child, [("vpc501", "FDO11111AAA")]) == (
        False,
        "results contains unexpected identity ('loopback501', 'FDO22222BBB')",
    )


# =============================================================================
# Test: delete (per-interface DELETE)
# =============================================================================


def test_vpc_interface_base_00600() -> None:
    """
    # Summary

    Verify `delete` issues a per-interface DELETE (not a bulk remove) and queues a deploy.

    ## Test

    - DELETE hits `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501`
    - The DELETE returns 204
    - `_pending_deploys` contains `(vpc501, FDO11111AAA)`; `_pending_removes` stays empty (bulk remove unused)
    - `delete` returns None

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.delete()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield _vpc_pair_response("FDO11111AAA", "FDO22222BBB")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model(include_config=False)

    with does_not_raise():
        result = instance.delete(model)

    assert result is None
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501"
    assert rest_send.verb == HttpVerbEnum.DELETE.value
    assert instance._pending_deploys == [("vpc501", "FDO11111AAA")]
    assert instance._pending_removes == []


def test_vpc_interface_base_00610() -> None:
    """
    # Summary

    Verify `delete` wraps a DELETE failure in `RuntimeError` and queues no deploy.

    ## Test

    - switches-list succeeds; per-interface DELETE returns 500
    - `RuntimeError` matches `Delete failed for`
    - Both queues stay empty

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.delete()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield _vpc_pair_response("FDO11111AAA", "FDO22222BBB")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model(include_config=False)

    with pytest.raises(RuntimeError, match=r"Delete failed for"):
        instance.delete(model)

    assert instance._pending_deploys == []
    assert instance._pending_removes == []


# =============================================================================
# Test: create_bulk (peer lookup cached per primary switch)
# =============================================================================


def test_vpc_interface_base_00700() -> None:
    """
    # Summary

    Verify `create_bulk` groups interfaces by primary switch and resolves the peer serial only ONCE per primary
    switch (cache), issuing a single POST carrying both interfaces.

    ## Test

    - Two vPC interfaces on the same primary switch (192.168.1.1)
    - Only one switches-list, one vpcPair GET, and one POST are consumed (cache prevents a second peer lookup)
    - Both interfaces carry the injected `peerSwitchId`
    - Both `(interface_name, switch_id)` pairs are queued for deploy

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.create_bulk()
    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    models = [
        _build_model(interface_name="vpc501"),
        _build_model(interface_name="vpc502"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    # One reciprocal lookup pair served both interfaces on the same primary.
    assert instance._peer_serial_cache == {
        "FDO11111AAA": "FDO22222BBB",
        "FDO22222BBB": "FDO11111AAA",
    }
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert len(body["interfaces"]) == 2
    for item in body["interfaces"]:
        assert item["switchId"] == "FDO11111AAA"
        assert item["configData"]["networkOS"]["policy"]["peerSwitchId"] == "FDO22222BBB"
    assert sorted(instance._pending_deploys) == sorted([("vpc501", "FDO11111AAA"), ("vpc502", "FDO11111AAA")])


def test_vpc_interface_base_00710() -> None:
    """
    # Summary

    Verify `create_bulk` wraps a per-switch `_request` failure in `RuntimeError` matching `Bulk create failed`.

    ## Test

    - switches-list and vpcPair succeed; the per-switch POST returns 500
    - `RuntimeError` matches `Bulk create failed`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    models = [_build_model(interface_name="vpc501")]

    with pytest.raises(RuntimeError, match=r"Bulk create failed"):
        instance.create_bulk(models)


@pytest.mark.parametrize("deploy", [False, True])
def test_vpc_interface_base_00720(deploy: bool) -> None:
    """A mixed vPC bulk-create response retains the accepted item for failure-path deployment."""

    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")

    instance = _StubVpcOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.deploy = deploy
    models = [
        _build_model(interface_name="vpc501"),
        _build_model(interface_name="vpc502"),
    ]

    with pytest.raises(RuntimeError, match=r"accepted \['vpc501'\].*deploy stays queued"):
        instance.create_bulk(models)

    assert instance._pending_deploys == [("vpc501", "FDO11111AAA")]


# =============================================================================
# Test: query_one
# =============================================================================


def test_vpc_interface_base_00800() -> None:
    """
    # Summary

    Verify `query_one` issues a GET against the per-interface URL and returns the DATA dict.

    ## Test

    - GET hits `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501`
    - Returned dict carries the vPC interface (`interfaceType: vpc`, `policyType: accessVpcHost`)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model(include_config=False)

    with does_not_raise():
        result = instance.query_one(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/vpc501"
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert result["interfaceName"] == "vpc501"
    assert result["interfaceType"] == "vpc"
    assert result["configData"]["networkOS"]["policy"]["policyType"] == "accessVpcHost"


def test_vpc_interface_base_00810() -> None:
    """
    # Summary

    Verify `query_one` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - switches-list succeeds; GET returns 500
    - `RuntimeError` matches `Query failed for`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubVpcOrchestrator(rest_send=rest_send)
    model = _build_model(include_config=False)

    with pytest.raises(RuntimeError, match=r"Query failed for"):
        instance.query_one(model)


# =============================================================================
# Test: query_all (fabric-wide scan, filtering, dedup, request count)
# =============================================================================


def test_vpc_interface_base_00900() -> None:
    """
    # Summary

    Verify `query_all` validates the fabric, scans every switch, filters to vPC interfaces with managed policy
    types, injects `switchIp`, de-duplicates the per-peer copies, and -- per PR #334 review -- issues exactly
    one request per switch plus the fabric summary and switches-list (no N+1 beyond the documented per-switch scan).

    ## Test

    - Switch A returns: managed `accessVpcHost` vpc501, other-policy `trunkVpcHost` vpc502, non-vPC ethernet
    - Switch B returns: the peer-side copy of vpc501
    - Result contains exactly vpc501 (vpc502 and the ethernet are filtered out; the peer copy is deduped)
    - The kept entry carries `switchIp` of the lower-`switchId` peer (192.168.1.1 / FDO11111AAA)
    - Request count is exactly 4: summary + switches-list + one interface GET per switch (locks the scan cost)

    `state=overridden` keeps `query_all` fabric-wide so both peers are scanned and the per-peer dedup is exercised.

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._managed_policy_types()
    """
    method_name = inspect.stack()[0][3]
    calls: list[str] = []

    def responses():
        for suffix in ("a", "b", "c", "d"):
            calls.append(suffix)
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        instance = _build_orchestrator(gen_responses, state="overridden")
        result = instance.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    iface = result[0]
    assert iface["interfaceName"] == "vpc501"
    assert iface["switchIp"] == "192.168.1.1"

    by_name = {entry["interfaceName"] for entry in result}
    assert "vpc502" not in by_name  # other-policy vPC filtered out
    assert "Ethernet1/5" not in by_name  # non-vPC filtered out

    # Request-count lock: 1 summary (validate) + 1 switches-list + 1 GET per switch (2 switches) = 4.
    # This pins the fabric-wide scan cost flagged in review so a regression to N+1 fails the test.
    assert len(calls) == 4


def test_vpc_interface_base_00910() -> None:
    """
    # Summary

    Verify `query_all` fails closed when a managed vPC interface has no `interfaceName` and therefore cannot participate in the
    complete shared inventory identity.

    ## Test

    - The single switch returns one managed `accessVpcHost` vPC interface with no `interfaceName`
    - `query_all` raises before publishing or deduplicating the incomplete inventory

    `state=overridden` keeps `query_all` fabric-wide so the switch is scanned.

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())

    instance = _build_orchestrator(gen_responses, state="overridden")
    with pytest.raises(
        RuntimeError,
        match=r"Query all failed.*interfaceName must be a non-empty string",
    ):
        instance.query_all()


def test_vpc_interface_base_00930() -> None:
    """
    # Summary

    Verify `query_all` raises `RuntimeError` (wrapping the validation failure) when the fabric does not exist.

    ## Test

    - Fabric summary returns 404
    - `query_all` raises `RuntimeError` matching `Query all failed.*missing_fabric`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses, fabric_name="missing_fabric")

    with pytest.raises(RuntimeError, match=r"Query all failed.*missing_fabric"):
        instance.query_all()


def test_vpc_interface_base_00940() -> None:
    """
    # Summary

    Verify a switch-scoped interface-list 404 fails closed rather than being
    treated as an empty complete inventory.

    ## Test

    - Fabric summary and switches-list succeed (one switch)
    - The switch's interfaces endpoint returns 404 (no body)
    - `query_all` raises without publishing a partial inventory

    `state=overridden` keeps `query_all` fabric-wide, so the 404 switch must block the run.

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())

    instance = _build_orchestrator(gen_responses, state="overridden")
    with pytest.raises(RuntimeError, match=r"Query all failed.*404"):
        instance.query_all()


def test_vpc_interface_base_00920() -> None:
    """
    # Summary

    Verify `query_all` scopes its per-switch interface-list fan-out to switches named in the user config when
    `state` is not `overridden`, rather than querying every switch in the fabric (CLAUDE.md performance rule).

    ## Test

    - Fabric has two switches (192.168.1.1, 192.168.1.2), but config names only 192.168.1.1
    - state is `merged` (non-overridden), so `_switches_to_query` returns only the config switch
    - Only the config switch's interfaces are fetched; the second switch is never queried (the response generator
      yields exactly three responses — summary, switch list, switch-1 interfaces — and would raise if a second
      per-switch GET were issued)
    - Result contains only the `accessVpcHost` vPC on the config switch, stamped with the config `switchIp`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._switches_to_query()
    - VpcInterfaceBaseOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield responses_vpc_base(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())

    config = [{"switch_ip": "192.168.1.1", "interface_name": "vpc501"}]

    with does_not_raise():
        instance = _build_orchestrator(gen_responses, state="merged", config=config)
        result = instance.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc501"
    assert result[0]["switchIp"] == "192.168.1.1"


def test_vpc_interface_base_00950() -> None:
    """
    # Summary

    Verify the per-peer dedup keeps the peer whose `switchIp` the user actually configured, so idempotency holds
    even when the user names the HIGHER-`switchId` peer. A vPC is returned on both peers; without this preference
    the dedup would canonicalize to the lower-`switchId` peer (192.168.1.1) and the existing-state identifier would
    never match a config naming 192.168.1.2, churning a spurious delete + recreate under `overridden`.

    ## Test

    - `state=overridden` so both peers are scanned (192.168.1.1 / FDO11111AAA and 192.168.1.2 / FDO22222BBB)
    - Config names vpc501 on the higher-`switchId` peer 192.168.1.2
    - The deduped entry carries `switchIp` 192.168.1.2 (the configured peer), not the lower-`switchId` default

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._prefers_candidate()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    config = [{"switch_ip": "192.168.1.2", "interface_name": "vpc501"}]

    with does_not_raise():
        instance = _build_orchestrator(gen_responses, state="overridden", config=config)
        result = instance.query_all()

    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc501"
    assert result[0]["switchIp"] == "192.168.1.2"


def test_vpc_interface_base_00960() -> None:
    """
    # Summary

    Verify `query_all` still tolerates a row with `configData: null`, but fails closed when a later switch returns a non-mapping
    interface collection body. Malformed collection envelopes cannot be treated as authoritative absence.

    ## Test

    - `state=overridden` so both switches are scanned
    - Switch A returns a vPC interface with `configData: null` (policy type resolves to None → filtered out)
    - Switch B returns a bare list as its DATA body
    - `query_all` raises a completeness error rather than returning partial/empty state

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator._policy_type_of()
    - NDBaseInterfaceOrchestrator._managed_records()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    instance = _build_orchestrator(gen_responses, state="overridden")
    with pytest.raises(RuntimeError, match=r"Query all failed.*invalid response type list"):
        instance.query_all()


def test_vpc_interface_base_00970() -> None:
    """
    # Summary

    Verify the configured-peer preference survives a mixed-case `interface_name` in the user config. The vPC models lowercase
    `interface_name` (`VPC501` -> `vpc501`) and ND echoes the canonical lowercase name, so the preference map must be keyed on the
    same canonical form; keyed on the raw input it never matches, the dedup silently falls back to the alphabetically-lower peer, and
    `state: overridden` plans a spurious create + delete for an interface that is already in the desired state (PR #411 review).

    ## Test

    - `state=overridden` so both peers are scanned (192.168.1.1 / FDO11111AAA and 192.168.1.2 / FDO22222BBB)
    - Config names `VPC501` (mixed case) on the higher-`switchId` peer 192.168.1.2; both echoes carry `vpc501`
    - The deduped entry carries `switchIp` 192.168.1.2 (the configured peer), not the lower-`switchId` default

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._configured_switch_ips_by_interface_name()
    - VpcInterfaceBaseOrchestrator._prefers_candidate()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    config = [{"switch_ip": "192.168.1.2", "interface_name": "VPC501"}]

    with does_not_raise():
        instance = _build_orchestrator(gen_responses, state="overridden", config=config)
        result = instance.query_all()

    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc501"
    assert result[0]["switchIp"] == "192.168.1.2"


# =============================================================================
# Test: query_all multi-pair dedup (#356)
# =============================================================================


def test_vpc_interface_base_01000() -> None:
    """
    # Summary

    Verify the dedup key is `(interfaceName, frozenset({switchId, peerSwitchId}))`, not `interfaceName` alone: two vPC pairs in one
    fabric can legally own the same vPC id (ND's `vpcId` pool is devicePair-scoped, lab-confirmed 2026-07-20 — issue #356). One pair's
    two peer copies must collapse to a single entry while the second pair's same-name interface stays distinct.

    ## Test

    - `state=overridden`, four switches forming two vPC pairs, every peer echoes a `vpc210`
    - Pair 1 copies carry pair-1 serials in `{switchId, peerSwitchId}`; pair 2 copies carry pair-2 serials
    - Result has exactly TWO entries named `vpc210` — one per pair
    - Each entry's `switchIp` is its pair's alphabetically-lower peer (192.168.1.1 and 192.168.1.3; nothing configured)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._pair_key()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d", "e", "f"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        instance = _build_orchestrator(gen_responses, state="overridden")
        result = instance.query_all()

    assert len(result) == 2
    assert {entry["interfaceName"] for entry in result} == {"vpc210"}
    assert {entry["switchIp"] for entry in result} == {"192.168.1.1", "192.168.1.3"}
    vlans = {((entry.get("configData") or {}).get("networkOS") or {}).get("policy", {}).get("accessVlan") for entry in result}
    assert vlans == {100, 200}


def test_vpc_interface_base_01010() -> None:
    """
    # Summary

    Verify a managed vPC record with no `peerSwitchId` has its pair identity resolved from the authoritative `vpcPair` endpoint
    (cached per primary switch) rather than keyed on `frozenset({switchId})` alone. A singleton key is unsafe: if the other peer's
    echo does carry `peerSwitchId`, the two copies get disjoint keys, both survive dedup, and `state: overridden` deletes the
    "unconfigured" copy — which removes the pair-wide interface from both peers (PR #411 review).

    ## Test

    - `state=overridden`, one switch, one managed vPC record without `peerSwitchId`
    - A `vpcPair` GET for that switch supplies the peer serial
    - `query_all` returns exactly that record, `switchIp` stamped
    - Request sequence (via `Results.path`) is: interfaces(A), vpcPair(A)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._pair_key()
    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        results = Results()
        instance = _build_orchestrator(gen_responses, state="overridden", results=results)
        result = instance.query_all()

    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc300"
    assert result[0]["switchIp"] == "192.168.1.1"
    # The file-based Sender replays responses positionally, so pin the request sequence: this proves the vpcPair lookup
    # actually happens (and where), rather than a later interfaces GET silently consuming the vpcPair fixture.
    assert [path.split("?", 1)[0] for path in results.path] == [
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/vpcPair",
    ]


def test_vpc_interface_base_01020() -> None:
    """
    # Summary

    Verify the two peer copies of one vPC interface collapse to a single entry when only ONE echo omits `peerSwitchId`. The
    OpenAPI schema does not mark `peerSwitchId` required, so this is a schema-valid response; with a singleton fallback key
    peer A would key on `{A}` and peer B on `{A, B}`, both would survive, and an `overridden` run naming only peer A would
    delete the interface through peer B (PR #411 review).

    ## Test

    - `state=overridden`, two peers; switch A's `vpc300` echo carries `peerSwitchId`, switch B's omits it
    - One `vpcPair` GET (for switch B) supplies B's peer; no lookup is needed for A
    - `query_all` returns exactly ONE `vpc300`, stamped with the lower-`switchId` peer 192.168.1.1
    - Request sequence (via `Results.path`) is: interfaces(A), interfaces(B), vpcPair(B) — no vpcPair(A)

    Switch B (queried second) is the one that omits the field so the file-based Sender's positional replay feeds both echoes to the
    pre-fix code as well — a singleton-key fallback then yields TWO entries, which is the real symptom this test pins.

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._pair_key()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d", "e"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        results = Results()
        instance = _build_orchestrator(gen_responses, state="overridden", results=results)
        result = instance.query_all()

    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc300"
    assert result[0]["switchIp"] == "192.168.1.1"
    assert instance._peer_serial_cache == {"FDO22222BBB": "FDO11111AAA"}

    # The file-based Sender replays responses positionally, so pin the request sequence: this proves the vpcPair lookup
    # actually happens (and where), rather than a later interfaces GET silently consuming the vpcPair fixture.
    assert [path.split("?", 1)[0] for path in results.path] == [
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO22222BBB/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO22222BBB/vpcPair",
    ]


def test_vpc_interface_base_01030() -> None:
    """
    # Summary

    Verify the two peer copies of one vPC interface collapse to a single entry when BOTH echoes omit `peerSwitchId`: the first
    switch's authoritative `vpcPair` response seeds the reciprocal cache, so both keys are the same unordered set (PR #411 review).

    ## Test

    - `state=overridden`, two peers; both `vpc300` echoes omit `peerSwitchId`
    - One `vpcPair` GET supplies both reciprocal peer serials
    - `query_all` returns exactly ONE `vpc300`, stamped with the lower-`switchId` peer 192.168.1.1
    - Request sequence (via `Results.path`) is: interfaces(A), vpcPair(A), interfaces(B)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._pair_key()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d", "e", "f"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        results = Results()
        instance = _build_orchestrator(gen_responses, state="overridden", results=results)
        result = instance.query_all()

    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc300"
    assert result[0]["switchIp"] == "192.168.1.1"

    # The file-based Sender replays responses positionally, so pin the request sequence: this proves the vpcPair lookup
    # actually happens (and where), rather than a later interfaces GET silently consuming the vpcPair fixture.
    assert [path.split("?", 1)[0] for path in results.path] == [
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/vpcPair",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO22222BBB/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO22222BBB/vpcPair",
    ]


def test_vpc_interface_base_01040() -> None:
    """
    # Summary

    Verify `query_all` fails closed when a vPC record omits `peerSwitchId` AND the switch's `vpcPair` lookup returns 404: the
    pair identity cannot be established, so the run aborts before any override deletion can be computed against a guessed
    per-switch key (PR #411 review).

    ## Test

    - `state=overridden`, one switch, one managed vPC record without `peerSwitchId`
    - The `vpcPair` GET returns 404
    - `query_all` raises `RuntimeError` matching `Query all failed.*not in a vPC pair`

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._pair_key()
    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses, state="overridden")

    with pytest.raises(RuntimeError, match=r"Query all failed.*192\.168\.1\.1.*not in a vPC pair"):
        instance.query_all()


def test_vpc_interface_base_01050() -> None:
    """A controller echo may not identify its own switch as the vPC peer."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    echo = _vpc_parent_record("FDO11111AAA", "FDO11111AAA")

    with pytest.raises(RuntimeError, match="identifies itself as its peer"):
        instance._pair_key(echo, "192.168.1.1", "FDO11111AAA")


def test_vpc_interface_base_01060() -> None:
    """Non-reciprocal A-to-B and B-to-C echoes fail before override deduplication."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    first = _vpc_parent_record("FDO11111AAA", "FDO22222BBB")
    second = _vpc_parent_record("FDO22222BBB", "FDO33333CCC")

    assert instance._pair_key(first, "192.168.1.1", "FDO11111AAA") == frozenset({"FDO11111AAA", "FDO22222BBB"})
    with pytest.raises(RuntimeError, match="non-reciprocal peer identity"):
        instance._pair_key(second, "192.168.1.2", "FDO22222BBB")


def test_vpc_interface_base_01070() -> None:
    """Raw interface peer evidence cannot contradict authoritative vpcPair evidence."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance._peer_serial_cache.update({"FDO11111AAA": "FDO33333CCC", "FDO33333CCC": "FDO11111AAA"})
    echo = _vpc_parent_record("FDO11111AAA", "FDO22222BBB")

    with pytest.raises(RuntimeError, match="conflicts with the authoritative vpcPair peer"):
        instance._pair_key(echo, "192.168.1.1", "FDO11111AAA")


def test_vpc_interface_base_01080() -> None:
    """Malformed non-string peer identities fail closed."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    echo = _vpc_parent_record("FDO11111AAA", "FDO22222BBB")
    echo["configData"]["networkOS"]["policy"]["peerSwitchId"] = 42

    with pytest.raises(RuntimeError, match="invalid peerSwitchId"):
        instance._pair_key(echo, "192.168.1.1", "FDO11111AAA")


# =============================================================================
# Test: preflight same-pair-duplicate guard (#356)
# =============================================================================


def test_vpc_interface_base_01100() -> None:
    """
    # Summary

    Verify `preflight` raises when one config lists the same `interface_name` under both peers of the SAME vPC pair. With composite
    identity (issue #356) such a config parses as two items that target one ND resource; the guard fails fast (before any mutation,
    check mode included via the state machine's existing preflight wiring) instead of double-writing.

    ## Test

    - Two proposed items: vpc100@192.168.1.1 and vpc100@192.168.1.2 — peers of one pair (vpcPair fixtures)
    - `preflight` raises `RuntimeError` naming vpc100 and both IPs

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        for suffix in ("a", "b", "c"):
            yield responses_vpc_base(f"{method_name}{suffix}")

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)
    items = [
        _build_model(switch_ip="192.168.1.1", interface_name="vpc100"),
        _build_model(switch_ip="192.168.1.2", interface_name="vpc100"),
    ]

    with pytest.raises(RuntimeError, match=r"vpc100.*192\.168\.1\.1, 192\.168\.1\.2.*same vPC pair"):
        instance.preflight(items)


def test_vpc_interface_base_01110() -> None:
    """
    # Summary

    Verify `preflight` accepts the same `interface_name` on two DIFFERENT vPC pairs — the multi-pair vPC-id reuse that issue #356
    exists to support (lab-confirmed legal on ND 4.2.1, devicePair-scoped vpcId pool).

    ## Test

    - Two proposed items: vpc100@192.168.1.1 (pair 1) and vpc100@192.168.1.3 (pair 2)
    - `preflight` does not raise

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_vpc_base(f"{method_name}a")
        yield responses_vpc_base(f"{method_name}b")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield responses_vpc_base(f"{method_name}c")
        yield _vpc_pair_response("FDO44444DDD", "FDO33333CCC")
        yield _vpc_pairs_list_response(
            [_discovered_pair("FDO11111AAA", "FDO22222BBB"), _discovered_pair("FDO33333CCC", "FDO44444DDD")],
        )

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)
    items = [
        _build_model(switch_ip="192.168.1.1", interface_name="vpc100"),
        _build_model(switch_ip="192.168.1.3", interface_name="vpc100"),
    ]

    with does_not_raise():
        instance.preflight(items)


def test_vpc_interface_base_01120() -> None:
    """
    # Summary

    Verify `preflight` validates reciprocal pair identity even when every proposed `interface_name` is unique. Mutation safety takes
    precedence over the former lazy duplicate-name optimization: the first item fetches both authoritative pair records and the
    second item on the same primary reuses that validated cache.

    ## Test

    - Two proposed items with distinct names on the same primary
    - One switches-list request, two reciprocal `vpcPair` requests, and one discovered `vpcPairs` read are sufficient for both items

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.preflight()
    """

    def responses():
        yield responses_vpc_base("test_vpc_interface_base_01120a")
        yield _vpc_pair_response("FDO11111AAA", "FDO22222BBB")
        yield _vpc_pair_response("FDO22222BBB", "FDO11111AAA")
        yield _vpc_pairs_list_response([_discovered_pair("FDO11111AAA", "FDO22222BBB")])

    gen_responses = ResponseGenerator(responses())
    instance = _build_orchestrator(gen_responses)
    items = [
        _build_model(switch_ip="192.168.1.1", interface_name="vpc100"),
        _build_model(switch_ip="192.168.1.1", interface_name="vpc101"),
    ]

    with does_not_raise():
        instance.preflight(items)


def test_vpc_interface_base_01130() -> None:
    """
    # Summary

    Verify vPC does not gain the shared queued-remove `delete_bulk`: with `supports_bulk_delete = False` the `requires_bulk_support`
    decorator on the inherited `delete_bulk` raises `AttributeError` before any request (vPC deletes immediately, one DELETE per interface).

    ## Test

    - `_StubVpcOrchestrator` is built with an empty response generator
    - `delete_bulk([])` raises `AttributeError` naming `delete_bulk` and `supports_bulk_delete`
    - No request is sent and nothing is queued for removal or deploy

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.delete_bulk()
    - requires_bulk_support()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    with pytest.raises(AttributeError, match=r"delete_bulk.*supports_bulk_delete"):
        orchestrator.delete_bulk([])

    assert orchestrator.rest_send.response_count == 0
    assert orchestrator._pending_removes == []
    assert orchestrator._pending_deploys == []


def test_vpc_member_preflight_rejects_member_owned_by_another_vpc(monkeypatch) -> None:
    """A conflicting vPC parent must fail before its create reaches ND."""

    _wire_membership_pair(monkeypatch, _membership_inventories())
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    proposed = _build_model(interface_name="vpc502", peer1_member_ports=["Ethernet1/42"])

    with pytest.raises(RuntimeError, match=r"vPC=vpc502.*member=Ethernet1/42.*current owner=vpc501"):
        instance.preflight([proposed])

    assert instance.rest_send.response_count == 0


def test_vpc_member_preflight_allows_idempotent_same_parent_reapply(
    monkeypatch,
) -> None:
    """The validated current owner may retain its own physical member."""

    _wire_membership_pair(monkeypatch, _membership_inventories())
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    proposed = _build_model(interface_name="vpc501", peer1_member_ports=["Ethernet1/42"])

    with does_not_raise():
        instance._validate_members_available([proposed])

    assert instance.rest_send.response_count == 0


def test_vpc_member_preflight_keeps_same_member_name_switch_scoped(monkeypatch) -> None:
    """A remote-slot name on peer 1 must not reserve that name on peer 2."""

    _wire_membership_pair(monkeypatch, _membership_inventories())
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    proposed = _build_model(interface_name="vpc502", peer2_member_ports=["Ethernet1/42"])

    with does_not_raise():
        instance._validate_members_available([proposed])

    assert instance.rest_send.response_count == 0


def test_vpc_member_preflight_rejects_same_task_double_claim(monkeypatch) -> None:
    """Two proposed vPCs cannot claim one switch-scoped member in one task."""

    _wire_membership_pair(
        monkeypatch,
        {
            _MEMBERSHIP_PRIMARY: {},
            _MEMBERSHIP_PEER: {},
        },
    )
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    proposed = [
        _build_model(interface_name="vpc502", peer1_member_ports=["Ethernet1/43"]),
        _build_model(interface_name="vpc503", peer1_member_ports=["Ethernet1/43"]),
    ]

    with pytest.raises(RuntimeError, match=r"vPC=vpc503.*member=Ethernet1/43.*proposed vPC=vpc502"):
        instance.preflight(proposed)

    assert instance.rest_send.response_count == 0


@pytest.mark.parametrize(
    "orchestrator_class,model_class,mode,parent_policy_type,member_policy_type",
    [
        (
            AccessVpcHostInterfaceOrchestrator,
            AccessVpcHostInterfaceModel,
            "access",
            "accessVpcHost",
            "accessVpcPoMember",
        ),
        (
            TrunkVpcHostInterfaceOrchestrator,
            TrunkVpcHostInterfaceModel,
            "trunk",
            "trunkVpcHost",
            "vpcMember",
        ),
    ],
    ids=("access-vpc", "trunk-vpc"),
)
def test_vpc_member_public_preflight_rejects_existing_owner_for_each_family(
    monkeypatch,
    orchestrator_class,
    model_class,
    mode,
    parent_policy_type,
    member_policy_type,
) -> None:
    """Both public vPC module families wire IFACE-006 before any mutation."""

    inventories = _membership_inventories(
        mode=mode,
        parent_policy_type=parent_policy_type,
        member_policy_type=member_policy_type,
    )
    _wire_membership_pair(monkeypatch, inventories, orchestrator_class)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = orchestrator_class(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    proposed = model_class(
        switch_ip="192.168.1.1",
        interface_name="vpc502",
        config_data={"network_os": {"policy": {"peer1_member_ports": ["Ethernet1/42"]}}},
    )

    with pytest.raises(RuntimeError, match=r"vPC=vpc502.*member=Ethernet1/42.*current owner=vpc501"):
        instance.preflight([proposed])

    assert instance.rest_send.response_count == 0


@pytest.mark.parametrize(
    "fault",
    [
        None,
        "implicit_default",
        "explicit1500",
        "explicit9000",
        "unproven_mtu",
        "unproven_filter",
        "unproven_mode",
        "foreign_member",
        "foreign_command",
        "old_family",
    ],
)
def test_dot1q_delete_preview_accepts_only_proven_member_setting_removals(fault):
    """A pending dot1q delete can be observed before the one final deployment."""
    from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_dot1q_tunnel_interface import VpcDot1qTunnelInterfaceOrchestrator

    orchestrator = VpcDot1qTunnelInterfaceOrchestrator.__new__(VpcDot1qTunnelInterfaceOrchestrator)
    if fault == "old_family":
        orchestrator = AccessVpcHostInterfaceOrchestrator.__new__(AccessVpcHostInterfaceOrchestrator)
    rows = []
    for serial in ("SERIAL1", "SERIAL2"):
        running = (
            "interface port-channel262\n switchport mode dot1q-tunnel\n vpc 262\n"
            "interface Ethernet1/46\n channel-group 262 mode active\n mtu 9216\n"
            " spanning-tree bpdufilter enable\n switchport access vlan 2502\n switchport mode dot1q-tunnel\n"
        )
        pending = (
            "no interface port-channel262\ninterface Ethernet1/46\n no channel-group 262 force mode active\n"
            " no mtu 9216\n no spanning-tree bpdufilter enable\n no switchport access vlan 2502\n no switchport mode dot1q-tunnel\n"
            "interface Ethernet1/46\n switchport\n switchport mode trunk\n switchport trunk allowed vlan none\n"
            " spanning-tree port type edge trunk\n no shutdown\nconfigure terminal\n"
        )
        if serial == "SERIAL2":
            if fault in {"implicit_default", "old_family"}:
                running = running.replace(" mtu 9216\n", "")
            elif fault in {"explicit1500", "explicit9000"}:
                running = running.replace("mtu 9216", "mtu " + fault.removeprefix("explicit"))
            elif fault == "unproven_mtu":
                pending = pending.replace("no mtu 9216", "no mtu 9000")
            elif fault == "unproven_filter":
                running = running.replace(" spanning-tree bpdufilter enable\n", "")
            elif fault == "unproven_mode":
                running = running.replace(" switchport mode dot1q-tunnel\n", "")
            elif fault == "foreign_member":
                pending = pending.replace("Ethernet1/46", "Ethernet1/47")
            elif fault == "foreign_command":
                pending = pending.replace(" no mtu 9216", " no ip address 192.0.2.1/24")
        rows.append(
            {
                "switchId": serial,
                "interfaceName": "vpc262",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": running, "lines": len(running.splitlines())},
                    {"configType": "pending", "config": pending, "lines": len(pending.splitlines())},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        )
    if fault not in {None, "implicit_default"}:
        with pytest.raises(RuntimeError, match="unproven command|non-member interface"):
            orchestrator._validate_absent_vpc_delete_preview({"configurationDiffs": rows}, "vpc262", "SERIAL1", "SERIAL2")
    else:
        footprints = orchestrator._validate_absent_vpc_delete_preview({"configurationDiffs": rows}, "vpc262", "SERIAL1", "SERIAL2")
        assert tuple(item.switch_id for item in footprints) == ("SERIAL1", "SERIAL2")
        assert all(item.running_member_ports == item.reset_member_ports == ("Ethernet1/46",) for item in footprints)


# =============================================================================
# Test: discovered-pair gate (issue #648)
# =============================================================================


def _vpc_pairs_list_response(records: list[dict], remaining: int = 0) -> dict:
    """Build one fabric-wide `vpcPairs` (discovered view) page for the pair-readiness gate tests."""

    return {
        "RETURN_CODE": 200,
        "METHOD": "GET",
        "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/vpcPairs",
        "MESSAGE": "OK",
        "DATA": {"meta": {"counts": {"remaining": remaining, "total": len(records) + remaining}}, "vpcPairs": records},
    }


def _discovered_pair(switch_id: str, peer_switch_id: str) -> dict:
    """Build one discovered vPC-pair record as ND returns it from the default `vpcPairs` view."""

    return {
        "domainId": 1,
        "switchId": switch_id,
        "switchName": f"leaf-{switch_id}",
        "switchVpcRole": "primary",
        "peerSwitchId": peer_switch_id,
        "peerSwitchName": f"leaf-{peer_switch_id}",
        "peerSwitchVpcRole": "secondary",
        "type": "discoveredPairs",
    }


def test_vpc_interface_base_00240(monkeypatch) -> None:
    """
    # Summary

    Verify `preflight_safety` rejects a vPC pair that exists in ND intent but is not discovered on the switches (issue #648).

    ## Test

    - The run deploys (`deploy` is True)
    - The pair resolves reciprocally from the intent records (stubbed)
    - The fabric-wide discovered `vpcPairs` view returns no records
    - `RuntimeError` names the pair, says it is not discovered, and points at `nd_manage_vpc_pair` with `config_actions.deploy`
    - Exactly one `vpcPairs` GET was issued

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = _build_orchestrator(ResponseGenerator(iter((_vpc_pairs_list_response([]),))))
    instance.deploy = True

    match = r"vPC pair .*FDO11111AAA.*FDO22222BBB.*not discovered on the switches.*nd_manage_vpc_pair.*config_actions\.deploy"
    with pytest.raises(RuntimeError, match=match):
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 1


def test_vpc_interface_base_00241(monkeypatch) -> None:
    """
    # Summary

    Verify `preflight_safety` accepts a vPC pair that is not discovered on the switches when the run only stages intent, so vPC
    interfaces can be prepared on a pair the switches cannot report yet (pre-provisioned switches).

    ## Test

    - `deploy` keeps its default of False
    - The response generator is empty, so any `vpcPairs` GET would fail the test
    - `preflight_safety` does not raise
    - No request was issued and no discovered set was cached

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    - VpcInterfaceBaseOrchestrator._require_discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = _build_orchestrator(ResponseGenerator(iter(())))

    with does_not_raise():
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 0
    assert instance._discovered_pair_keys is None


@pytest.mark.parametrize("deploy", [False, True])
def test_vpc_interface_base_00242(monkeypatch, deploy: bool) -> None:
    """
    # Summary

    Verify `enforce_pair_discovery` overrides the `deploy` default in both directions. An aggregate workflow plans with orchestrators
    that never receive `config_actions`, so its deploy decision arrives through this method.

    ## Test

    - `enforce_pair_discovery(True)` with `deploy` False refuses an undiscovered pair
    - `enforce_pair_discovery(False)` with `deploy` True accepts it without a `vpcPairs` GET

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.enforce_pair_discovery()
    - VpcInterfaceBaseOrchestrator.preflight_safety()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    instance = _build_orchestrator(ResponseGenerator(iter(() if deploy else (_vpc_pairs_list_response([]),))))
    instance.deploy = deploy
    instance.enforce_pair_discovery(not deploy)

    if deploy:
        with does_not_raise():
            instance.preflight_safety([_build_model()])
        assert instance.rest_send.response_count == 0
    else:
        with pytest.raises(RuntimeError, match=r"not discovered on the switches"):
            instance.preflight_safety([_build_model()])
        assert instance.rest_send.response_count == 1


@pytest.mark.parametrize("deploy", [False, True])
def test_vpc_interface_base_00243(monkeypatch, deploy: bool) -> None:
    """
    # Summary

    Verify `preflight_pair_discovery` runs only the pair-readiness gate, and only for a run that deploys. An aggregate workflow uses it
    for requested vPC intent an earlier run staged, which is deployed without being a mutation candidate.

    ## Test

    - The base `preflight_safety` fails the test if it is reached
    - With `deploy` True an undiscovered pair is refused after one `vpcPairs` GET
    - With `deploy` False nothing is resolved or read and nothing raises

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_pair_discovery()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: pytest.fail("safety preflight was not expected"))
    instance = _build_orchestrator(ResponseGenerator(iter((_vpc_pairs_list_response([]),) if deploy else ())))
    instance.deploy = deploy

    if deploy:
        with pytest.raises(RuntimeError, match=r"not discovered on the switches.*nd_manage_vpc_pair"):
            instance.preflight_pair_discovery([_build_model()])
        assert instance.rest_send.response_count == 1
    else:
        monkeypatch.setattr(type(instance), "_resolve_switch_id", lambda self, switch_ip: pytest.fail("pair resolution was not expected"))
        with does_not_raise():
            instance.preflight_pair_discovery([_build_model()])
        assert instance.rest_send.response_count == 0


def test_vpc_interface_base_00250(monkeypatch) -> None:
    """
    # Summary

    Verify `preflight_safety` accepts a pair whose discovered record lists the proposed switch as the peer side.

    ## Test

    - The discovered `vpcPairs` view returns the pair keyed from the other peer (`switchId` = peer, `peerSwitchId` = primary)
    - `preflight_safety` does not raise
    - Exactly one `vpcPairs` GET was issued

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    response = _vpc_pairs_list_response([_discovered_pair(_MEMBERSHIP_PEER, _MEMBERSHIP_PRIMARY)])
    instance = _build_orchestrator(ResponseGenerator(iter((response,))))
    instance.deploy = True

    with does_not_raise():
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 1


def test_vpc_interface_base_00260(monkeypatch) -> None:
    """
    # Summary

    Verify the discovered-pair gate reads the fabric-wide `vpcPairs` view once per orchestrator, however many items share the pair.

    ## Test

    - Two proposed vPCs on the same pair
    - Only one `vpcPairs` response is available; a second GET would exhaust the generator
    - `preflight_safety` does not raise and exactly one response was consumed

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)
    response = _vpc_pairs_list_response([_discovered_pair(_MEMBERSHIP_PRIMARY, _MEMBERSHIP_PEER)])
    instance = _build_orchestrator(ResponseGenerator(iter((response,))))
    instance.deploy = True

    with does_not_raise():
        instance.preflight_safety([_build_model(interface_name="vpc501"), _build_model(interface_name="vpc502")])

    assert instance.rest_send.response_count == 1


def test_vpc_interface_base_00270(monkeypatch) -> None:
    """
    # Summary

    Verify the discovered-pair gate follows `meta.counts.remaining` across pages before deciding a pair is missing.

    ## Test

    - Page 1 holds an unrelated discovered pair and reports one remaining record
    - Page 2 holds the proposed pair
    - `preflight_safety` does not raise and both pages were fetched

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)

    def responses():
        yield _vpc_pairs_list_response([_discovered_pair("FDO33333CCC", "FDO44444DDD")], remaining=1)
        yield _vpc_pairs_list_response([_discovered_pair(_MEMBERSHIP_PRIMARY, _MEMBERSHIP_PEER)])

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True

    with does_not_raise():
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 2


def _vpc_pairs_page(records: list[dict], meta: dict | None = None) -> dict:
    """Build one discovered `vpcPairs` page with exactly the given pagination metadata (`meta` omitted when None)."""

    data: dict = {"vpcPairs": records}
    if meta is not None:
        data["meta"] = meta
    return {
        "RETURN_CODE": 200,
        "METHOD": "GET",
        "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/vpcPairs",
        "MESSAGE": "OK",
        "DATA": data,
    }


def _unrelated_discovered_pairs(count: int) -> list[dict]:
    """Build `count` distinct discovered pairs, none of which is the pair the membership tests propose."""

    return [_discovered_pair(f"FILL{index:05d}A", f"FILL{index:05d}B") for index in range(count)]


def _next_link(offset: int) -> dict:
    """Build pagination metadata that carries only a next-page link, as the `vpcPairs` schema permits."""

    return {"links": {"next": f"/api/v1/manage/fabrics/fabric_1/vpcPairs?max=500&offset={offset}"}}


def test_vpc_interface_base_00271(monkeypatch) -> None:
    """
    # Summary

    Verify the discovered-pair gate follows `meta.links.next` when the response carries no counts (PR #678 review).

    ## Test

    - Page 1 holds 500 unrelated discovered pairs and only a next-page link (no `meta.counts`)
    - Page 2 holds the proposed pair and no metadata
    - `preflight_safety` does not raise and both pages were fetched

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)

    def responses():
        yield _vpc_pairs_page(_unrelated_discovered_pairs(500), _next_link(500))
        yield _vpc_pairs_page([_discovered_pair(_MEMBERSHIP_PRIMARY, _MEMBERSHIP_PEER)])

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True

    with does_not_raise():
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 2


def test_vpc_interface_base_00272(monkeypatch) -> None:
    """
    # Summary

    Verify the discovered-pair gate requests the next page after a full page that carries no pagination metadata (PR #678 review).

    ## Test

    - Page 1 holds 500 unrelated discovered pairs and no `meta`
    - Page 2 holds the proposed pair and no `meta`; it is shorter than the page size, so the read ends there
    - `preflight_safety` does not raise and exactly two pages were fetched

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)

    def responses():
        yield _vpc_pairs_page(_unrelated_discovered_pairs(500))
        yield _vpc_pairs_page([_discovered_pair(_MEMBERSHIP_PRIMARY, _MEMBERSHIP_PEER)])

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True

    with does_not_raise():
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 2


def test_vpc_interface_base_00273(monkeypatch) -> None:
    """
    # Summary

    Verify a short page with no pagination metadata ends the discovered-pair read, so an undiscovered pair is still refused after one GET.

    ## Test

    - The only page holds 3 unrelated discovered pairs and no `meta`
    - `preflight_safety` raises the pair-readiness error
    - Exactly one `vpcPairs` GET was issued

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.preflight_safety()
    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", lambda self, model_instances: None)

    def responses():
        yield _vpc_pairs_page(_unrelated_discovered_pairs(3))

    instance = _build_orchestrator(ResponseGenerator(responses()))
    instance.deploy = True

    with pytest.raises(RuntimeError, match=r"not discovered on the switches"):
        instance.preflight_safety([_build_model()])

    assert instance.rest_send.response_count == 1


def test_vpc_interface_base_00274(monkeypatch) -> None:
    """
    # Summary

    Verify a repeated page fails the discovered-pair read instead of looping or deciding from a partial set, and that nothing is cached.

    ## Test

    - Page 1 holds 500 unrelated discovered pairs and no `meta`
    - Page 2 repeats page 1
    - `_discovered_pairs` raises `RuntimeError` naming the repeated page and leaves the cache unset

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})

    def responses():
        yield _vpc_pairs_page(_unrelated_discovered_pairs(500))
        yield _vpc_pairs_page(_unrelated_discovered_pairs(500))

    instance = _build_orchestrator(ResponseGenerator(responses()))

    with pytest.raises(RuntimeError, match=r"repeated a page at offset 500"):
        instance._discovered_pairs()

    assert instance._discovered_pair_keys is None


@pytest.mark.parametrize(
    "meta, match",
    [
        ({"links": {"next": "/api/v1/manage/fabrics/fabric_1/vpcPairs?max=500&offset=0"}}, r"next link for fabric 'fabric_1' does not advance past offset 0"),
        ({"links": {"next": "/api/v1/manage/fabrics/fabric_1/vpcPairs?max=500"}}, r"next link for fabric 'fabric_1' lacks one offset"),
        ({"links": {"next": 7}}, r"next link for fabric 'fabric_1' must be a URL string"),
        (
            {"counts": {"remaining": 0, "total": 1}, "links": {"next": "/api/v1/manage/fabrics/fabric_1/vpcPairs?max=500&offset=1"}},
            r"next link for fabric 'fabric_1' contradicts terminal counts metadata",
        ),
    ],
)
def test_vpc_interface_base_00275(monkeypatch, meta, match) -> None:
    """
    # Summary

    Verify contradictory or non-progressing pagination metadata fails the discovered-pair read and caches nothing.

    ## Test

    - One page holds the proposed pair with metadata that cannot be followed (stale offset, missing offset, non-string link) or that
      contradicts itself (a next link beside terminal counts)
    - `_discovered_pairs` raises `RuntimeError` and leaves the cache unset, so the pair is not accepted from an unreliable read

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})

    def responses():
        yield _vpc_pairs_page([_discovered_pair(_MEMBERSHIP_PRIMARY, _MEMBERSHIP_PEER)], meta)

    instance = _build_orchestrator(ResponseGenerator(responses()))

    with pytest.raises(RuntimeError, match=match):
        instance._discovered_pairs()

    assert instance._discovered_pair_keys is None


def test_vpc_interface_base_00276(monkeypatch) -> None:
    """
    # Summary

    Verify an empty page that still reports more records fails the discovered-pair read.

    ## Test

    - The page holds no records while `meta.counts.remaining` is 2
    - `_discovered_pairs` raises `RuntimeError` and leaves the cache unset

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._discovered_pairs()
    """
    _wire_membership_pair(monkeypatch, {_MEMBERSHIP_PRIMARY: {}, _MEMBERSHIP_PEER: {}})

    def responses():
        yield _vpc_pairs_page([], {"counts": {"remaining": 2}})

    instance = _build_orchestrator(ResponseGenerator(responses()))

    with pytest.raises(RuntimeError, match=r"reports more records after empty offset 0"):
        instance._discovered_pairs()

    assert instance._discovered_pair_keys is None
