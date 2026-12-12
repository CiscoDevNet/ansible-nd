# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for vpc_access_interface orchestrator.

Verifies that `AccessVpcHostInterfaceOrchestrator` correctly:
- declares the right `model_class` and `_managed_policy_types`
- inherits bulk-support flags from `VpcInterfaceBaseOrchestrator`
- resolves the peer switch's serial via the vPC pair GET endpoint
- raises a clear `RuntimeError` when the primary switch is not in a vPC pair
- caches peer-serial lookups per orchestrator instance
- filters fabric-wide interface results to `interfaceType: "vpc"` plus the managed
  policy types (so non-vPC interfaces and other-flavor vPCs are excluded)
- propagates `RuntimeError` from the inherited `validate_prerequisites` path

Uses the file-based `Sender` from `tests/unit/module_utils/sender_file.py` as the
`sender` dependency injected into a real `RestSend`. Responses are read from
`tests/unit/module_utils/fixtures/fixture_data/test_vpc_access_interface_orchestrator.json`.
"""

# pylint: disable=line-too-long
# pylint: disable=protected-access
# pylint: disable=redefined-outer-name
# pylint: disable=too-many-lines
# pylint: disable=unused-argument

from __future__ import annotations

from typing import Any

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_access_interface import AccessVpcHostInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import ResponseType
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_access_interface import AccessVpcHostInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_vpc_access(key: str):
    """Load fixture data for the orchestrator's test_vpc_access_interface_orchestrator.json file."""
    return load_fixture("test_vpc_access_interface_orchestrator")[key]


def _vpc_pair_response(switch_id: str, peer_switch_id: str) -> dict:
    """Build one authoritative vPC-pair response."""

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
    config: list | None = None,
) -> RestSend:
    """
    Build a RestSend wired to the file-based Sender and the real ResponseHandler.

    `state` and `config` populate `rest_send.params` so `query_all`'s `_switches_to_query` scoping
    (fabric-wide for `overridden`, config-scoped otherwise) can be exercised.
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
    config: list | None = None,
) -> AccessVpcHostInterfaceOrchestrator:
    """Construct an orchestrator with the file-based RestSend injected."""
    rest_send = _build_rest_send(gen_responses, fabric_name=fabric_name, state=state, config=config)
    return AccessVpcHostInterfaceOrchestrator(rest_send=rest_send)


@pytest.mark.parametrize(
    "interface_type,mode,policy,expected",
    [
        ("vpc", "unknown", None, True),
        ("vpc", "unknown", {"policyType": "trunkVpcHost"}, False),
        ("vpc", "unknown", {"peerSwitchId": "SERIAL2"}, True),
        ("vpc", "unknown", {"peerSwitchId": "SERIAL2", "policyType": "accessVpcHost"}, False),
        ("vpc", "unknown", {"peerSwitchId": "SERIAL2", "templateName": "interface_delete"}, False),
        ("vpc", "access", None, False),
        ("portChannel", "unknown", None, False),
    ],
)
def test_absent_vpc_delete_accepts_only_policyless_discovery_echo(interface_type, mode, policy, expected) -> None:
    """A different vPC policy and a different structural type are never replay targets."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    record = {
        "interfaceName": "vPC101",
        "interfaceType": interface_type,
        "configData": {"mode": mode, "networkOS": {"policy": policy}},
    }
    assert orchestrator._can_replay_absent_delete(record) is expected


def test_absent_vpc_delete_preview_requires_exact_peer_removal() -> None:
    """A policy-less echo replays only a proven two-peer vPC deletion."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    first = "FDO11111AAA"
    second = "FDO11111AAB"

    def row(switch_id: str, po_id: int = 101) -> dict:
        return {
            "interfaceName": "vpc101",
            "switchId": switch_id,
            "status": "success",
            "combinedConfigs": [
                {
                    "configType": "running",
                    "config": f"interface port-channel{po_id}\n  vpc 101\ninterface Ethernet1/43\n  channel-group {po_id} mode active\n",
                    "lines": 4,
                },
                {
                    "configType": "pending",
                    "config": f"no interface port-channel{po_id}\ninterface ethernet1/43\n  no channel-group {po_id} force mode active\n",
                    "lines": 3,
                },
                {"configType": "expected", "config": "", "lines": 0},
            ],
        }

    preview = {"configurationDiffs": [row(first), row(second)]}
    orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)

    # Peer-local port-channel IDs need not equal the shared vPC ID.
    preview["configurationDiffs"][1] = row(second, 102)
    orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)

    preview["configurationDiffs"][1]["combinedConfigs"][1]["config"] = "no interface port-channel103\n"
    with pytest.raises(RuntimeError, match="does not prove removal"):
        orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)

    preview["configurationDiffs"][1] = row("FDO11111AAC")
    with pytest.raises(RuntimeError, match="identities differ"):
        orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)


@pytest.mark.parametrize(
    "extra_pending,expected_error",
    [
        ("interface ethernet1/99\n  shutdown\n", "non-member interface"),
        ("interface ethernet1/43\n  shutdown\n", "unproven command"),
        ("interface ethernet1/43\n  no channel-group 102 force mode active\n", "unproven command"),
        ("no interface loopback99\n", "unproven command"),
        ("configure terminal\ninterface ethernet1/43\n  ip address 192.0.2.1/24\n", "unproven command"),
    ],
)
def test_absent_vpc_delete_preview_rejects_unrelated_commands(extra_pending: str, expected_error: str) -> None:
    """A parent-scoped preview must not deploy unrelated or unsafe CLI."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    first = "FDO11111AAA"
    second = "FDO11111AAB"
    row = {
        "interfaceName": "vpc101",
        "status": "success",
        "combinedConfigs": [
            {
                "configType": "running",
                "config": "interface port-channel101\n  vpc 101\ninterface Ethernet1/43\n  channel-group 101 mode active\n",
                "lines": 4,
            },
            {
                "configType": "pending",
                "config": "no interface port-channel101\n" + extra_pending,
                "lines": 1 + len(extra_pending.splitlines()),
            },
        ],
    }
    preview = {"configurationDiffs": [{**row, "switchId": first}, {**row, "switchId": second}]}
    with pytest.raises(RuntimeError, match=expected_error):
        orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)


@pytest.mark.parametrize(
    "fault",
    (None, "access", "other_fabric_type", "monitor_only", "wrong_fabric", "foreign_vlan", "wrong_lacp_mode", "undetermined_member"),
)
def test_external_vpc_delete_preview_proves_routed_retirement(fault: str | None) -> None:
    """External routed cleanup is limited to proven members of a managed fabric."""
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    orchestrator.fabric_context._fabric_details = {
        "name": "other" if fault == "wrong_fabric" else "fabric_1",
        "category": "fabric",
        "management": {
            "type": "vxlanIbgp" if fault == "other_fabric_type" else "externalConnectivity",
            "monitoredMode": fault == "monitor_only",
        },
    }
    first, second = "FDO11111AAA", "FDO11111AAB"

    def peer_preview(serial: str) -> dict:
        running = "interface port-channel101\n  vpc 101\ninterface Ethernet1/43\n  channel-group 101 mode active\n"
        pending = "no interface port-channel101\ninterface ethernet1/43\n"
        mode = "passive" if serial == second and fault == "wrong_lacp_mode" else "active"
        pending += f"  no channel-group 101 force mode {mode}\n"
        if fault != "access":
            running += "  switchport mode trunk\n  switchport trunk allowed vlan 1\n"
            vlan = 2 if serial == second and fault == "foreign_vlan" else 1
            pending += f"  no switchport trunk allowed vlan {vlan}\n  no switchport mode trunk\n"
        retired = "ethernet1/44" if serial == second and fault == "undetermined_member" else "ethernet1/43"
        pending += f"configure terminal\ninterface {retired}\n  no switchport\n  mtu 9216\n  no shutdown\n"
        return {
            "interfaceName": "vpc101",
            "switchId": serial,
            "status": "success",
            "combinedConfigs": [
                {"configType": "running", "config": running, "lines": len(running.splitlines())},
                {"configType": "pending", "config": pending, "lines": len(pending.splitlines())},
            ],
        }

    preview = {"configurationDiffs": [peer_preview(first), peer_preview(second)]}
    if fault in (None, "access"):
        footprints = orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)
        assert [(row.switch_id, row.interface_name, row.reset_member_ports) for row in footprints] == [
            (first, "port-channel101", ("Ethernet1/43",)),
            (second, "port-channel101", ("Ethernet1/43",)),
        ]
    else:
        with pytest.raises(RuntimeError, match="unproven command|non-member interface"):
            orchestrator._validate_absent_vpc_delete_preview(preview, "vpc101", first, second)


# =============================================================================
# Test: ClassVar / model_class
# =============================================================================


def test_vpc_access_orchestrator_00010() -> None:
    """
    # Summary

    Verify `model_class` points to `AccessVpcHostInterfaceModel`.

    ## Test

    - model_class is AccessVpcHostInterfaceModel

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator.model_class
    """
    assert AccessVpcHostInterfaceOrchestrator.model_class is AccessVpcHostInterfaceModel


def test_vpc_access_orchestrator_00020() -> None:
    """
    # Summary

    Verify bulk-support flags inherited from `VpcInterfaceBaseOrchestrator`. Bulk-create is enabled (POST /interfaces accepts
    an array); bulk-delete is disabled because ND 4.2.1's `interfaceActions/remove` returns `Invalid Interface` for
    vPC entries — we use per-interface `DELETE` instead via the state machine's individual delete path.

    ## Test

    - supports_bulk_create is True
    - supports_bulk_delete is False

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator
    """
    assert AccessVpcHostInterfaceOrchestrator.supports_bulk_create is True
    assert AccessVpcHostInterfaceOrchestrator.supports_bulk_delete is False


# =============================================================================
# Test: _managed_policy_types
# =============================================================================


def test_vpc_access_orchestrator_00100() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns the single `"accessVpcHost"` API value.

    ## Test

    - Returned set contains exactly "accessVpcHost"

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    assert orchestrator._managed_policy_types() == {"accessVpcHost"}


def test_vpc_access_orchestrator_00110() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns a set.

    ## Test

    - Return type is set

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    result = orchestrator._managed_policy_types()
    assert isinstance(result, set)
    assert "accessVpcHost" in result


# =============================================================================
# Test: _resolve_peer_switch_id
# =============================================================================


def test_vpc_access_orchestrator_00500_peer_resolve_happy() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` returns the peer serial when the primary is in a vPC pair.

    ## Test

    - GET /vpcPair returns peerSwitchId
    - Helper returns that value
    - Result is cached on the orchestrator

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """

    def responses():
        yield responses_vpc_access("test_peer_resolve_happy_path_00500a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    with does_not_raise():
        peer = orchestrator._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")
    assert peer == "FDO22222BBB"
    assert orchestrator._peer_serial_cache == {"FDO11111AAA": "FDO22222BBB"}


def test_vpc_access_orchestrator_00505_peer_resolve_cached() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` returns the cached value without issuing a second GET.

    ## Test

    - First call fetches and caches
    - Second call returns the cached value (no additional response is yielded)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """

    def responses():
        yield responses_vpc_access("test_peer_resolve_happy_path_00500a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    first = orchestrator._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")
    second = orchestrator._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")
    assert first == second == "FDO22222BBB"


def test_vpc_access_orchestrator_00510_peer_resolve_not_paired() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` raises a clear RuntimeError when the primary switch is not in a vPC pair.

    ## Test

    - GET /vpcPair returns 404 (live-lab structured error body)
    - Helper raises RuntimeError mentioning the switch_ip and pointing the user at nd_manage_vpc_pair

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """

    def responses():
        yield responses_vpc_access("test_peer_resolve_not_paired_00510a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    with pytest.raises(RuntimeError, match=r"192\.168\.1\.1.*not in a vPC pair.*nd_manage_vpc_pair"):
        orchestrator._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")


def test_vpc_access_orchestrator_00520_peer_resolve_missing_field() -> None:
    """
    # Summary

    Verify `_resolve_peer_switch_id` raises RuntimeError when the vPC pair record is missing `peerSwitchId`.

    ## Test

    - GET /vpcPair returns 200 but body omits peerSwitchId
    - Helper raises RuntimeError mentioning the missing field

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._resolve_peer_switch_id()
    """

    def responses():
        yield responses_vpc_access("test_peer_resolve_missing_field_00520a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    with pytest.raises(RuntimeError, match=r"missing 'peerSwitchId'"):
        orchestrator._resolve_peer_switch_id("192.168.1.1", "FDO11111AAA")


# =============================================================================
# Test: query_all — happy path with filtering
# =============================================================================


def test_vpc_access_orchestrator_00600_delete_uses_per_interface_endpoint() -> None:
    """
    # Summary

    Verify `delete()` calls the per-interface `DELETE /interfaces/{name}` endpoint (not the bulk
    `interfaceActions/remove` which silently fails for vPC on ND 4.2.1) and queues a deploy for the same
    `(interface_name, switch_id)` pair.

    ## Test

    - Switch-map fixture resolves switch_ip -> switch_id
    - DELETE call returns 204 (no body)
    - delete() does not raise
    - Deploy queue contains exactly one entry: (vpc100, FDOAAAAAAAA)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.delete()
    """
    method_name = "test_delete_per_interface_00600"

    def responses():
        yield {
            "RETURN_CODE": 200,
            "METHOD": "GET",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/switches",
            "MESSAGE": "OK",
            "DATA": {"switches": [{"fabricManagementIp": "192.168.1.1", "switchId": "FDOAAAAAAAA"}]},
        }
        yield _vpc_pair_response("FDOAAAAAAAA", "FDOBBBBBBBB")
        yield _vpc_pair_response("FDOBBBBBBBB", "FDOAAAAAAAA")
        yield {
            "RETURN_CODE": 204,
            "METHOD": "DELETE",
            "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/interfaces/vpc100",
            "MESSAGE": "No Content",
            "DATA": {},
        }

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)

    from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_access_interface import (
        AccessVpcHostInterfaceModel,
    )

    model = AccessVpcHostInterfaceModel(switch_ip="192.168.1.1", interface_name="vpc100")
    with does_not_raise():
        orchestrator.delete(model)

    assert orchestrator._pending_deploys == [("vpc100", "FDOAAAAAAAA")]
    # Bulk-remove queue stays untouched because we use per-interface DELETE.
    assert orchestrator._pending_removes == []
    # Sanity reference
    assert method_name.endswith("00600")


def test_vpc_access_orchestrator_00400_query_all_happy() -> None:
    """
    # Summary

    Verify `query_all` validates the fabric, iterates all switches, filters to interfaceType=="vpc"
    and policyType=="accessVpcHost", and injects `switchIp` onto each kept interface.

    `state=overridden` keeps `query_all` fabric-wide so every switch is scanned (config-scoped states only
    visit switches named in the user config — see `_switches_to_query`).

    ## Test

    - Fabric summary (validate_prerequisites) returns 200
    - Switches list returns two switches
    - Switch 1 returns: configured accessVpcHost vpc, trunkVpcHost vpc, ethernet trunkHost
    - Switch 2 returns: one configured accessVpcHost vpc
    - Result contains exactly the two accessVpcHost vPC interfaces
    - Each has switchIp injected with the fabricManagementIp

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator._managed_policy_types()
    - VpcInterfaceBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_vpc_access("test_query_all_happy_path_00400a")
        yield responses_vpc_access("test_query_all_happy_path_00400b")
        yield responses_vpc_access("test_query_all_happy_path_00400c")
        yield responses_vpc_access("test_query_all_happy_path_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(gen_responses, state="overridden")
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 2

    by_name = {iface["interfaceName"]: iface for iface in result}
    assert set(by_name) == {"vpc100", "vpc200"}

    assert by_name["vpc100"]["switchIp"] == "192.168.1.1"
    assert by_name["vpc200"]["switchIp"] == "192.168.1.2"

    # Filtered out: trunkVpcHost (vpc101) and ethernet trunkHost (Ethernet1/1)
    assert "vpc101" not in by_name
    assert "Ethernet1/1" not in by_name


def test_vpc_access_orchestrator_00410_query_all_no_match() -> None:
    """
    # Summary

    Verify `query_all` returns an empty list when no switch reports any accessVpcHost vPC.

    `state=overridden` keeps `query_all` fabric-wide so the switch is scanned and the policy-type filter is exercised.

    ## Test

    - Switch returns only non-vPC and non-accessVpcHost vPC interfaces
    - Result is an empty list

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator._managed_policy_types()
    - VpcInterfaceBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_vpc_access("test_query_all_no_match_00410a")
        yield responses_vpc_access("test_query_all_no_match_00410b")
        yield responses_vpc_access("test_query_all_no_match_00410c")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(gen_responses, state="overridden")
        result = orchestrator.query_all()

    assert result == []


def test_vpc_access_orchestrator_00430_query_all_dedup() -> None:
    """
    # Summary

    Verify `query_all` dedupes vPC interfaces that appear on both peers. ND returns each vPC interface twice
    (once per peer GET) with identical configData; without dedupe, `_manage_override_deletions` would treat the
    peer-side copy as "not in proposed" and queue a spurious delete.

    `state=overridden` keeps `query_all` fabric-wide so both peers are scanned and the per-peer dedup is exercised.

    ## Test

    - Two switches in the fabric, both return the same `vpc100` configuration
    - Result contains exactly ONE entry for `vpc100`
    - Canonical representative is the entry with the alphabetically-lower `switchId`
      (FDOAAAAAAAA = 192.168.1.1 is kept; FDOBBBBBBBB = 192.168.1.2 is dropped)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all() dedupe logic
    """

    def responses():
        yield responses_vpc_access("test_query_all_dedup_00430a")
        yield responses_vpc_access("test_query_all_dedup_00430b")
        yield responses_vpc_access("test_query_all_dedup_00430c")
        yield responses_vpc_access("test_query_all_dedup_00430d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(gen_responses, state="overridden")
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc100"
    # Canonical representative is the lower-switchId one
    assert result[0]["switchIp"] == "192.168.1.1"
    assert result[0]["configData"]["networkOS"]["policy"]["peerSwitchId"] == "FDOBBBBBBBB"


def test_vpc_access_orchestrator_00420_query_all_fabric_not_found() -> None:
    """
    # Summary

    Verify `query_all` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - Fabric summary returns 404
    - query_all raises RuntimeError with "Query all failed"

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - FabricContext.validate_for_mutation()
    """

    def responses():
        yield responses_vpc_access("test_query_all_fabric_not_found_00420a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, fabric_name="missing_fabric")

    with pytest.raises(RuntimeError, match=r"Query all failed.*missing_fabric"):
        orchestrator.query_all()


# =============================================================================
# Test: overridden through NDStateMachine — dedup correctness under real diff/override logic (#411 review)
# =============================================================================


class _SpyAccessVpcHostInterfaceOrchestrator(AccessVpcHostInterfaceOrchestrator):
    """Real `query_all` / `preflight` (file-based REST), but every mutation entry point records itself on `self._calls` instead of
    sending, so a test can assert exactly which creates/updates/deletes `NDStateMachine.manage_state` planned."""

    def model_post_init(self, __context) -> None:
        """Initialize the recorded-call list after Pydantic construction."""
        super().model_post_init(__context)
        self._calls: list[tuple] = []  # pylint: disable=attribute-defined-outside-init

    def create(self, model_instance, **kwargs) -> ResponseType:
        """Record a single create instead of sending it."""
        self._calls.append(("create", model_instance.get_identifier_value()))
        return {}

    def create_bulk(self, model_instances, **kwargs) -> ResponseType:
        """Record a bulk create instead of sending it."""
        self._calls.append(("create_bulk", [item.get_identifier_value() for item in model_instances]))
        return {}

    def update(self, model_instance, **kwargs) -> ResponseType:
        """Record an update instead of sending it."""
        self._calls.append(("update", model_instance.get_identifier_value()))
        return {}

    def delete(self, model_instance, **kwargs) -> None:
        """Record a single delete instead of sending it."""
        self._calls.append(("delete", model_instance.get_identifier_value()))

    def delete_bulk(self, model_instances, **kwargs) -> None:
        """Record a bulk delete instead of sending it."""
        self._calls.append(("delete_bulk", [item.get_identifier_value() for item in model_instances]))


def _build_state_machine(
    gen_responses: ResponseGenerator, state: str, check_mode: bool, config: list[dict]
) -> tuple[NDStateMachine, _SpyAccessVpcHostInterfaceOrchestrator]:
    """Wire a `_SpyAccessVpcHostInterfaceOrchestrator` (file-based `RestSend` carrying `state`/`config`) into a real `NDStateMachine`."""
    spy = _SpyAccessVpcHostInterfaceOrchestrator(rest_send=_build_rest_send(gen_responses, state=state, config=config))
    module = MockAnsibleModule()
    module.check_mode = check_mode
    params: dict[str, Any] = {"state": state, "config": config, "output_level": "normal", "ignore_errors": False, "fabric_name": "fabric_1"}
    module.params = params
    return NDStateMachine(module=module, model_orchestrator=spy), spy


# Mirrors the vpc100 echo in the 00440/00445/00450/00455 fixtures so the proposed item is a subset of the existing one (no_diff).
_OVERRIDDEN_POLICY = {
    "access_vlan": 10,
    "peer1_port_channel_id": 100,
    "peer1_member_ports": ["Ethernet1/1"],
    "peer2_port_channel_id": 100,
    "peer2_member_ports": ["Ethernet1/1"],
}


def _assert_idempotent(state_machine: NDStateMachine, spy: _SpyAccessVpcHostInterfaceOrchestrator, expected_switch_ip: str, expected_paths: list[str]) -> None:
    """Shared assertions: one existing `vpc100` on `expected_switch_ip`, the exact orchestrator request sequence (`Results.path`; the
    file-based Sender replays positionally, so this proves each `vpcPair` lookup happened where expected), no planned mutation, and
    `changed` False."""
    before = list(state_machine.before)
    assert [(item.switch_ip, item.interface_name) for item in before] == [(expected_switch_ip, "vpc100")]
    assert [path.split("?", 1)[0] for path in state_machine.results.path] == expected_paths
    state_machine.manage_state()
    assert spy._calls == []
    assert state_machine.output.format()["changed"] is False


def test_vpc_access_orchestrator_00440_overridden_mixed_case_idempotent() -> None:
    """
    # Summary

    Verify `state: overridden` is idempotent when the user names the higher-serial peer with a mixed-case `interface_name`
    (`VPC100`). The model canonicalizes the proposed identifier to `(192.168.1.2, vpc100)`; the orchestrator's configured-peer
    preference must key on the same canonical name, otherwise the dedup keeps peer S1 and the state machine plans a spurious
    CREATE `(192.168.1.2, vpc100)` + override DELETE `(192.168.1.1, vpc100)` for an interface that is already correct (PR #411 review).

    ## Test

    - Both peers echo `vpc100`; config lists `VPC100` on 192.168.1.2 with a policy mirroring the echo
    - `before` holds exactly `(192.168.1.2, vpc100)`
    - `manage_state` plans no create/update/delete; `changed` is False

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._configured_switch_ips_by_interface_name()
    """

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_access(f"test_overridden_mixed_case_00440{suffix}")
        yield _vpc_pair_response("FDOBBBBBBBB", "FDOAAAAAAAA")
        yield _vpc_pair_response("FDOAAAAAAAA", "FDOBBBBBBBB")

    config = [{"switch_ip": "192.168.1.2", "interface_name": "VPC100", "config_data": {"network_os": {"policy": _OVERRIDDEN_POLICY}}}]

    with does_not_raise():
        state_machine, spy = _build_state_machine(ResponseGenerator(responses()), state="overridden", check_mode=False, config=config)
        _assert_idempotent(
            state_machine,
            spy,
            expected_switch_ip="192.168.1.2",
            expected_paths=[
                "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/interfaces",
            ],
        )


def test_vpc_access_orchestrator_00445_overridden_mixed_case_idempotent_check_mode() -> None:
    """
    # Summary

    Same scenario as 00440 under `--check`: the dry-run must preview no create/delete for a mixed-case name on the higher-serial
    peer. Check mode skips the mutation calls but still runs the diff/override planning, so a wrong dedup representative would
    surface as `changed: True` here (PR #411 review).

    ## Test

    - `check_mode=True`; both peers echo `vpc100`; config lists `VPC100` on 192.168.1.2
    - `before` holds exactly `(192.168.1.2, vpc100)`; no planned mutation; `changed` is False

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - VpcInterfaceBaseOrchestrator.query_all()
    """

    def responses():
        for suffix in ("a", "b", "c", "d"):
            yield responses_vpc_access(f"test_overridden_mixed_case_00445{suffix}")
        yield _vpc_pair_response("FDOBBBBBBBB", "FDOAAAAAAAA")
        yield _vpc_pair_response("FDOAAAAAAAA", "FDOBBBBBBBB")

    config = [{"switch_ip": "192.168.1.2", "interface_name": "VPC100", "config_data": {"network_os": {"policy": _OVERRIDDEN_POLICY}}}]

    with does_not_raise():
        state_machine, spy = _build_state_machine(ResponseGenerator(responses()), state="overridden", check_mode=True, config=config)
        _assert_idempotent(
            state_machine,
            spy,
            expected_switch_ip="192.168.1.2",
            expected_paths=[
                "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/interfaces",
            ],
        )


def test_vpc_access_orchestrator_00450_overridden_one_peer_missing_peer_switch_id() -> None:
    """
    # Summary

    Verify `state: overridden` does not queue a delete of the desired vPC when ONE peer echo omits `peerSwitchId`. The missing
    peer is resolved from the `vpcPair` endpoint so both copies share one dedup key; with a per-switch singleton fallback the S2
    copy would survive as `(192.168.1.2, vpc100)` and be deleted — removing the pair-wide interface the playbook meant to keep
    (PR #411 review).

    ## Test

    - S1 echoes `vpc100` with `peerSwitchId`, S2 without it; one `vpcPair` GET for S2 (queried second, so the positional replay
      also feeds both echoes to pre-fix code — which then plans DELETE `(192.168.1.2, vpc100)`, the destructive symptom pinned here)
    - Config lists `vpc100` on 192.168.1.1 with a policy mirroring the echo
    - `before` holds exactly `(192.168.1.1, vpc100)`; no planned mutation (in particular no delete); `changed` is False

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_override_deletions()
    - VpcInterfaceBaseOrchestrator._pair_key()
    """

    def responses():
        for suffix in ("a", "b", "c", "d", "e"):
            yield responses_vpc_access(f"test_overridden_one_peer_missing_00450{suffix}")
        yield _vpc_pair_response("FDOAAAAAAAA", "FDOBBBBBBBB")

    config = [{"switch_ip": "192.168.1.1", "interface_name": "vpc100", "config_data": {"network_os": {"policy": _OVERRIDDEN_POLICY}}}]

    with does_not_raise():
        state_machine, spy = _build_state_machine(ResponseGenerator(responses()), state="overridden", check_mode=False, config=config)
        _assert_idempotent(
            state_machine,
            spy,
            expected_switch_ip="192.168.1.1",
            expected_paths=[
                "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/vpcPair",
            ],
        )


def test_vpc_access_orchestrator_00455_overridden_both_peers_missing_peer_switch_id() -> None:
    """
    # Summary

    Verify `state: overridden` does not queue a delete of the desired vPC when BOTH peer echoes omit `peerSwitchId`: each switch's
    pair is resolved from its `vpcPair` record, the two copies collapse, and nothing is left over for override deletion
    (PR #411 review).

    ## Test

    - Both `vpc100` echoes omit `peerSwitchId`; the first authoritative `vpcPair` GET seeds both reciprocal cache entries
    - Config lists `vpc100` on 192.168.1.1 with a policy mirroring the echo
    - `before` holds exactly `(192.168.1.1, vpc100)`; no planned mutation; `changed` is False

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_override_deletions()
    - VpcInterfaceBaseOrchestrator._pair_key()
    """

    def responses():
        for suffix in ("a", "b", "c", "d", "e", "f"):
            yield responses_vpc_access(f"test_overridden_both_peers_missing_00455{suffix}")

    config = [{"switch_ip": "192.168.1.1", "interface_name": "vpc100", "config_data": {"network_os": {"policy": _OVERRIDDEN_POLICY}}}]

    with does_not_raise():
        state_machine, spy = _build_state_machine(ResponseGenerator(responses()), state="overridden", check_mode=False, config=config)
        _assert_idempotent(
            state_machine,
            spy,
            expected_switch_ip="192.168.1.1",
            expected_paths=[
                "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOAAAAAAAA/vpcPair",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/interfaces",
                "/api/v1/manage/fabrics/fabric_1/switches/FDOBBBBBBBB/vpcPair",
            ],
        )


# =============================================================================
# Test: Gathered state — orchestrator ClassVars and query routing
# =============================================================================


def test_vpc_access_orchestrator_00700_gathered_server_filtering_classvars() -> None:
    """
    # Summary

    Verify ``supports_gathered_server_filtering`` is ``True`` and ``gathered_lucene_spec``
    has the correct base terms and field map.

    ## Test

    - supports_gathered_server_filtering is True
    - gathered_lucene_spec.base_terms includes interfaceType:vpc and policyType:accessVpcHost
    - gathered_lucene_spec.field_map maps interface_name to interfaceName

    ## Classes and Methods

    - AccessVpcHostInterfaceOrchestrator.supports_gathered_server_filtering
    - AccessVpcHostInterfaceOrchestrator.gathered_lucene_spec
    """
    assert AccessVpcHostInterfaceOrchestrator.supports_gathered_server_filtering is True

    spec = AccessVpcHostInterfaceOrchestrator.gathered_lucene_spec
    assert spec is not None
    assert ("interfaceType", "vpc") in spec.base_terms
    assert ("policyType", "accessVpcHost") in spec.base_terms
    assert spec.field_map == {("interface_name",): "interfaceName"}


def test_vpc_access_orchestrator_00710_gathered_query_routes_and_injects_switch_ip(monkeypatch) -> None:
    """
    # Summary

    Verify ``query_all(gathered_filters=...)`` routes through ``_query_all_for_gathered``
    and returns server-filtered results with ``switchIp`` injected.

    ## Test

    - query_all with gathered_filters calls _query_all_for_gathered (not _query_all_for_management_states)
    - Returned interfaces have switchIp injected
    - Only accessVpcHost policy types are returned

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator.query_all()
    - VpcInterfaceBaseOrchestrator._query_all_for_gathered()
    """
    from types import SimpleNamespace

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, state="gathered")
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={"192.168.1.1": "FDOAAAAAAAA"},
    )

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)
    monkeypatch.setattr(
        AccessVpcHostInterfaceOrchestrator,
        "_request",
        lambda self, path, verb, **kwargs: {
            "interfaces": [
                {
                    "interfaceName": "vpc100",
                    "interfaceType": "vpc",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "accessVpcHost",
                                "peerSwitchId": "FDOZZZZZZZ",
                                "adminState": True,
                                "accessVlan": 10,
                            }
                        }
                    },
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        },
    )

    result = orchestrator.query_all(gathered_filters=[{"switch_ip": "192.168.1.1", "interface_name": "vpc100"}])
    assert len(result) == 1
    assert result[0]["switchIp"] == "192.168.1.1"
    assert result[0]["interfaceName"] == "vpc100"


def test_vpc_access_orchestrator_00720_gathered_excludes_trunk_vpc_policy(monkeypatch) -> None:
    """
    # Summary

    Verify gathered query excludes ``trunkVpcHost`` policy types even if the Lucene server
    returns them (post-filter by ``_managed_policy_types``).

    ## Test

    - Server returns both accessVpcHost and trunkVpcHost interfaces
    - Only accessVpcHost is kept in the result

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._query_all_for_gathered()
    - AccessVpcHostInterfaceOrchestrator._managed_policy_types()
    """
    from types import SimpleNamespace

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, state="gathered")
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={"192.168.1.1": "FDOAAAAAAAA"},
    )

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)
    monkeypatch.setattr(
        AccessVpcHostInterfaceOrchestrator,
        "_request",
        lambda self, path, verb, **kwargs: {
            "interfaces": [
                {
                    "interfaceName": "vpc100",
                    "interfaceType": "vpc",
                    "configData": {"networkOS": {"policy": {"policyType": "accessVpcHost", "peerSwitchId": "FDOZZZZZZZ"}}},
                },
                {
                    "interfaceName": "vpc200",
                    "interfaceType": "vpc",
                    "configData": {"networkOS": {"policy": {"policyType": "trunkVpcHost"}}},
                },
            ],
            "meta": {"counts": {"remaining": 0}},
        },
    )

    result = orchestrator.query_all(gathered_filters=[{"switch_ip": "192.168.1.1"}])
    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc100"


def test_vpc_access_orchestrator_00730_gathered_dedup_prefers_lower_switch_id(monkeypatch) -> None:
    """
    # Summary

    Verify gathered deduplication keeps the alphabetically-lower ``switchId`` when both peers
    return the same vPC interface (no user config to prefer in gathered state).

    ## Test

    - Two switches return the same vpc100
    - Only one entry is returned
    - The kept entry has the lower switchId (FDOAAAAAAAA < FDOZZZZZZZ)

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._query_all_for_gathered()
    """
    from types import SimpleNamespace

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, state="gathered")
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={
            "192.168.1.1": "FDOAAAAAAAA",
            "192.168.1.2": "FDOZZZZZZZ",
        },
    )

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    def fake_request(self, path, verb, **kwargs):
        return {
            "interfaces": [
                {
                    "interfaceName": "vpc100",
                    "interfaceType": "vpc",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "accessVpcHost",
                                "peerSwitchId": "FDOZZZZZZZ" if "FDOAAAAAAAA" in path else "FDOAAAAAAAA",
                            }
                        }
                    },
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "_request", fake_request)

    result = orchestrator.query_all(gathered_filters=[])
    assert len(result) == 1
    assert result[0]["interfaceName"] == "vpc100"
    assert result[0]["switchIp"] == "192.168.1.1"


def test_vpc_access_orchestrator_00735_gathered_filters_before_peer_dedup(monkeypatch) -> None:
    """
    # Summary

    Verify exact gathered matching occurs before vPC peer deduplication, so a
    multi-item filter can retain resources selected through different peers.

    ## Test

    - Both switches return a broad candidate set containing vpc9 and vpc10.
    - The first filter selects access VLAN 5 specifically through peer 192.168.1.2.
    - The second filter selects vpc9 specifically through peer 192.168.1.1.
    - vpc10 is retained through peer 192.168.1.2.
    - vpc9 is retained through peer 192.168.1.1.

    ## Classes and Methods

    - VpcInterfaceBaseOrchestrator._query_all_for_gathered()
    """
    from types import SimpleNamespace

    def responses():
        yield {}

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), state="gathered")
    orchestrator._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={
            "192.168.1.1": "FDOAAAAAAAA",
            "192.168.1.2": "FDOZZZZZZZ",
        },
    )

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    def fake_request(self, path, verb, **kwargs):
        switch_id = "FDOAAAAAAAA" if "FDOAAAAAAAA" in path else "FDOZZZZZZZ"
        peer_switch_id = "FDOZZZZZZZ" if switch_id == "FDOAAAAAAAA" else "FDOAAAAAAAA"

        return {
            "interfaces": [
                {
                    "interfaceName": "vpc9",
                    "interfaceType": "vpc",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "accessVpcHost",
                                "accessVlan": 10,
                                "peerSwitchId": peer_switch_id,
                            }
                        }
                    },
                },
                {
                    "interfaceName": "vpc10",
                    "interfaceType": "vpc",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "accessVpcHost",
                                "accessVlan": 5,
                                "peerSwitchId": peer_switch_id,
                            }
                        }
                    },
                },
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "_request", fake_request)

    filters = [
        {
            "switch_ip": "192.168.1.2",
            "config_data": {
                "network_os": {
                    "policy": {
                        "access_vlan": 5,
                    }
                }
            },
        },
        {
            "switch_ip": "192.168.1.1",
            "interface_name": "vpc9",
        },
    ]

    result = orchestrator.query_all(gathered_filters=filters)

    assert {(item["switchIp"], item["interfaceName"]) for item in result} == {
        ("192.168.1.1", "vpc9"),
        ("192.168.1.2", "vpc10"),
    }


def test_vpc_access_orchestrator_00740_gathered_preserves_same_name_on_different_pairs(monkeypatch) -> None:
    """Verify gathered deduplication preserves same-name vPCs belonging to different switch pairs."""
    from types import SimpleNamespace

    def responses():
        yield {}

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), state="gathered")
    switch_map = {
        "192.168.1.1": "SERIAL-A",
        "192.168.1.2": "SERIAL-B",
        "192.168.2.1": "SERIAL-C",
        "192.168.2.2": "SERIAL-D",
    }
    peers = {"SERIAL-A": "SERIAL-B", "SERIAL-B": "SERIAL-A", "SERIAL-C": "SERIAL-D", "SERIAL-D": "SERIAL-C"}
    orchestrator._fabric_context = SimpleNamespace(fabric_name="fabric_1", switch_map=switch_map)
    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    def fake_request(self, path, verb, **kwargs):
        switch_id = next(serial for serial in peers if serial in path)
        return {
            "interfaces": [
                {
                    "interfaceName": "vpc100",
                    "interfaceType": "vpc",
                    "configData": {"networkOS": {"policy": {"policyType": "accessVpcHost", "peerSwitchId": peers[switch_id]}}},
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "_request", fake_request)

    result = orchestrator.query_all(gathered_filters=[])
    assert len(result) == 2
    assert {item["switchIp"] for item in result} == {"192.168.1.1", "192.168.2.1"}


def test_vpc_access_orchestrator_00750_unknown_switch_fails_before_interface_query(monkeypatch) -> None:
    """Verify an unknown gathered switch filter is rejected before an interface-list request."""
    from types import SimpleNamespace

    def responses():
        yield {}

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), state="gathered")
    orchestrator._fabric_context = SimpleNamespace(fabric_name="fabric_1", switch_map={"192.168.1.1": "SERIAL-A"})
    monkeypatch.setattr(AccessVpcHostInterfaceOrchestrator, "validate_prerequisites", lambda self: None)
    request_calls = []
    monkeypatch.setattr(orchestrator, "_request", lambda *args, **kwargs: request_calls.append((args, kwargs)))

    with pytest.raises(RuntimeError, match="does not exist in fabric"):
        orchestrator.query_all(gathered_filters=[{"switch_ip": "192.0.2.99"}])
    assert request_calls == []


def test_vpc_access_orchestrator_00760_management_query_reuses_interface_cache(monkeypatch) -> None:
    """Verify management-state reads share the base per-switch interface cache."""

    def responses():
        yield {}

    orchestrator = _build_orchestrator(ResponseGenerator(responses()), state="merged")
    request_calls = []

    def fake_request(*args, **kwargs):
        request_calls.append(kwargs["path"])
        return {"interfaces": []}

    monkeypatch.setattr(orchestrator, "_request", fake_request)

    assert orchestrator._managed_vpc_interfaces("192.168.1.1", "SERIAL-A", {"accessVpcHost"}) == []
    assert orchestrator._managed_vpc_interfaces("192.168.1.1", "SERIAL-A", {"accessVpcHost"}) == []
    assert len(request_calls) == 1
