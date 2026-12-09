# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `LoopbackInterfaceOrchestrator`.

Verifies that the orchestrator drives `RestSend` correctly for loopback CRUD operations,
injects `switchId` into payloads, wraps create payloads in the `interfaces` array, defers
deploys for bulk execution, and filters `query_all` results to loopback interfaces whose
policy type belongs to the module-managed NX-OS or IOS-XE policy set.

Scope: methods defined in `loopback_interface.py` only. Inherited `deploy_pending` and
`remove_pending` belong in a separate `test_base_interface.py`.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines
# pylint: disable=assignment-from-no-return,use-implicit-booleaness-not-comparison

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import inspect
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import (
    CsrLoopbackPolicyModel,
    IpfmLoopbackPolicyModel,
    LoopbackConfigDataModel,
    LoopbackInterfaceModel,
    MplsLoopbackPolicyModel,
    NexusLoopbackNetworkOSModel,
    NexusLoopbackPolicyModel,
    XeLoopbackNetworkOSModel,
    XeLoopbackPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import BulkCreateGroupKey, BulkCreateItem, NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.loopback_interface import LoopbackInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_loopback_interface(key: str):
    """Load fixture data for test_loopback_interface tests."""
    return load_fixture("test_loopback_interface")[key]


def _build_rest_send(
    gen_responses: ResponseGenerator,
    state: str | None = None,
    config: list[dict] | None = None,
) -> RestSend:
    """Build a `RestSend` wired to a file-based `Sender` and `ResponseHandler`.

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

    params: dict = {"check_mode": False, "fabric_name": "fabric_1"}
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


def _build_loopback_model(
    switch_ip: str = "192.168.12.151",
    interface_name: str = "loopback10",
    include_config: bool = True,
) -> LoopbackInterfaceModel:
    """Build a minimal `LoopbackInterfaceModel` instance for tests."""
    kwargs: dict = {"switch_ip": switch_ip, "interface_name": interface_name}
    if include_config:
        kwargs["config_data"] = LoopbackConfigDataModel(
            network_os=NexusLoopbackNetworkOSModel(
                network_os_type="nx-os",
                policy=NexusLoopbackPolicyModel(policy_type="loopback", admin_state=True, ip="10.1.1.1/32"),
            ),
        )
    return LoopbackInterfaceModel(**kwargs)


def _build_mpls_loopback_model(switch_ip: str = "192.168.12.151", interface_name: str = "loopback30") -> LoopbackInterfaceModel:
    """Build a minimal `LoopbackInterfaceModel` instance with an `mplsLoopback` policy, for the two-request create and handoff preflight tests."""
    return LoopbackInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=LoopbackConfigDataModel(
            network_os=NexusLoopbackNetworkOSModel(
                network_os_type="nx-os",
                policy=MplsLoopbackPolicyModel(policy_type="mplsLoopback", admin_state=True, ip="10.3.3.1/32"),
            ),
        ),
    )


def _build_ipfm_loopback_model(switch_ip: str = "192.168.12.151", interface_name: str = "loopback201") -> LoopbackInterfaceModel:
    """Build a minimal `LoopbackInterfaceModel` instance with an `ipfmLoopback` policy, for policy-type-grouping tests."""
    return LoopbackInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=LoopbackConfigDataModel(
            network_os=NexusLoopbackNetworkOSModel(
                network_os_type="nx-os",
                policy=IpfmLoopbackPolicyModel(policy_type="ipfmLoopback", admin_state=True, ip="10.2.2.1/32"),
            ),
        ),
    )


# =============================================================================
# Test: initialization
# =============================================================================


def test_loopback_interface_00010() -> None:
    """
    # Summary

    Verify `LoopbackInterfaceOrchestrator` instantiates without HTTP and exposes the expected ClassVars and empty queues.

    ## Test

    - `model_class` is `LoopbackInterfaceModel`
    - `supports_bulk_create` and `supports_bulk_delete` are True
    - `_pending_deploys` and `_pending_removes` start empty
    - `deploy` defaults to False

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.__init__()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    assert instance.model_class is LoopbackInterfaceModel
    assert instance.supports_bulk_create is True
    assert instance.supports_bulk_delete is True
    assert instance._pending_deploys == []
    assert instance._pending_removes == []
    assert instance.deploy is False


def test_loopback_interface_00020() -> None:
    """
    # Summary

    Verify `fabric_name` is read from `rest_send.params`.

    ## Test

    - Orchestrator is constructed with a `RestSend` whose params include `fabric_name: fabric_1`
    - `instance.fabric_name` returns `"fabric_1"`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.fabric_name (inherited, but exercised through this subclass)
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    assert instance.fabric_name == "fabric_1"


# =============================================================================
# Test: create
# =============================================================================


def test_loopback_interface_00100() -> None:
    """
    # Summary

    Verify `create` resolves the switch IP, wraps the payload in `{"interfaces": [...]}`, injects `switchId`, and queues a deploy.

    ## Test

    - First call to `_resolve_switch_id` triggers switches-list fetch
    - POST is issued against `/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces`
    - Request body is `{"interfaces": [{...payload..., "switchId": "FDO12345ABC"}]}`
    - `_pending_deploys` contains a single `(interface_name, switch_id)` pair

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    with does_not_raise():
        instance.create(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert "interfaces" in body
    assert len(body["interfaces"]) == 1
    payload_item = body["interfaces"][0]
    assert payload_item["interfaceName"] == "loopback10"
    assert payload_item["interfaceType"] == "loopback"
    assert payload_item["switchId"] == "FDO12345ABC"
    assert "switchIp" not in payload_item
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_loopback_interface_00110() -> None:
    """
    # Summary

    Verify `create` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - switches-list returns 200
    - POST returns 500
    - `RuntimeError` is raised; message matches `Create failed for .*loopback10`
    - No deploy is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    match = r"Create failed for .*loopback10"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)

    assert instance._pending_deploys == []


def test_loopback_interface_00120() -> None:
    """
    # Summary

    Verify `create` wraps an unknown-switch-IP `RuntimeError` raised by `_resolve_switch_id`.

    Capability preflight now runs centrally in `NDStateMachine` (not inside `create`), so an unresolvable
    `switch_ip` reaching `create` directly surfaces the raw `_resolve_switch_id` failure, wrapped by `create`.

    ## Test

    - switches-list returns a different IP than the model's `switch_ip`
    - `_resolve_switch_id` raises; `create` re-raises as `RuntimeError` matching `Create failed for .*loopback10`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model(switch_ip="192.168.12.151")

    match = r"Create failed for .*loopback10.*No switch found with fabricManagementIp '192\.168\.12\.151'"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)

    assert instance._pending_deploys == []


def test_loopback_interface_00130() -> None:
    """
    # Summary

    Verify `create` raises `RuntimeError` when the create response's `DATA.results[]` contains a failed item, even
    though the HTTP-level request itself succeeded (207 multi-status). Lab-verified 2026-07-18: ND can return a
    per-item failure while the top-level status looks benign. The per-item scan lives centrally in
    `NdV1Strategy.is_success` (PR #398), which `_request` consults, so the failure surfaces through `_request`.

    ## Test

    - switches-list succeeds
    - POST returns 207 with a single `results[]` item whose `status` is `"failed"`
    - `RuntimeError` matches `Create failed`
    - No deploy is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    - NdV1Strategy.is_success()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    match = r"Create failed"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)

    assert instance._pending_deploys == []


# =============================================================================
# Test: update
# =============================================================================


def test_loopback_interface_00200() -> None:
    """
    # Summary

    Verify `update` issues a PUT against the per-interface URL, injects `switchId` into the payload, and queues a deploy.

    ## Test

    - switches-list is fetched on first switch_id resolution
    - PUT is issued against `/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces/loopback10`
    - `switchId` is present in the payload
    - `_pending_deploys` contains the `(loopback10, FDO12345ABC)` pair

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    with does_not_raise():
        instance.update(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces/loopback10"
    assert rest_send.verb == HttpVerbEnum.PUT.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert body["interfaceName"] == "loopback10"
    assert body["switchId"] == "FDO12345ABC"
    assert "switchIp" not in body
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_loopback_interface_00210() -> None:
    """
    # Summary

    Verify `update` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - PUT returns 500
    - `RuntimeError` matches `Update failed for .*loopback10`
    - No deploy is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    match = r"Update failed for .*loopback10"
    with pytest.raises(RuntimeError, match=match):
        instance.update(model)

    assert instance._pending_deploys == []


# =============================================================================
# Test: delete
# =============================================================================


def test_loopback_interface_00300() -> None:
    """
    # Summary

    Verify `delete` queues a remove + deploy without making any API call beyond the switches-list fetch.

    ## Test

    - Only the switches-list response is consumed (one HTTP call to resolve switch_id)
    - `_pending_removes` contains `(loopback10, FDO12345ABC)`
    - `_pending_deploys` contains `(loopback10, FDO12345ABC)`
    - `delete` returns None

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.delete()
    - NDBaseInterfaceOrchestrator._queue_remove()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model(include_config=False)

    with does_not_raise():
        result = instance.delete(model)

    assert result is None
    assert instance._pending_removes == [("loopback10", "FDO12345ABC")]
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_loopback_interface_00310() -> None:
    """
    # Summary

    Verify `delete` propagates the raw `RuntimeError` from `_resolve_switch_id` when the IP is unknown.

    Unlike `create`/`update`, `delete` does not wrap exceptions, so the underlying `No switch found with fabricManagementIp ...`
    message surfaces directly.

    ## Test

    - switches-list returns a different IP
    - `RuntimeError` matches `No switch found with fabricManagementIp '192\\.168\\.12\\.151'`
    - No queues are populated

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.delete()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model(switch_ip="192.168.12.151", include_config=False)

    match = r"No switch found with fabricManagementIp '192\.168\.12\.151'"
    with pytest.raises(RuntimeError, match=match):
        instance.delete(model)
    assert instance._pending_removes == []
    assert instance._pending_deploys == []


def _seed_loopback_inventory(instance: LoopbackInterfaceOrchestrator, records: list[dict]) -> None:
    """Seed the complete switch inventory used by the delete preflight."""
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {record["interfaceName"].lower(): record for record in records}


def _xe_loopback_record(name: str, status: str, *, network_os_type: str = "ios-xe", mode: str = "managed") -> dict:
    """Build the NDFC inventory shape for one loopback, including an operational-only orphan."""
    network_os = {"networkOSType": network_os_type}
    if mode == "managed":
        network_os["policy"] = {"policyType": "iosXeLoopback" if network_os_type == "ios-xe" else "loopback"}
    return {
        "interfaceName": name,
        "interfaceType": "loopback",
        "configData": {"mode": mode, "networkOS": network_os},
        "operData": {"operationalStatus": status},
    }


@pytest.mark.parametrize("state", ["deleted", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_loopback_interface_00320_xe_deployed_undiscovered_delete_is_blocked(state: str, check_mode: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """A deployed IOS-XE loopback must be discovered before either delete path can remove it."""

    def responses():
        yield responses_loopback_interface("test_loopback_interface_00300a")

    config = [{"switch_ip": "192.168.12.151", "interface_name": "Loopback222"}]
    rest_send = _build_rest_send(ResponseGenerator(responses()), state=state, config=config)
    rest_send.check_mode = check_mode
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    _seed_loopback_inventory(instance, [_xe_loopback_record("Loopback222", "unknown")])
    model = _build_loopback_model(interface_name="Loopback222", include_config=False)
    history_checks = []

    def deployed(name: str, switch_id: str) -> bool:
        history_checks.append((name, switch_id))
        return True

    monkeypatch.setattr(instance, "_xe_interface_deployed", deployed)
    if state == "overridden":
        monkeypatch.setattr(LoopbackInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    with pytest.raises(RuntimeError, match=r"(?i)Cannot remove IOS-XE interface.*loopback222.*operationalStatus=unknown"):
        if state == "deleted":
            instance.preflight_delete([model])
        else:
            instance._check_overridden_removals_discovered([])

    assert [(name.casefold(), switch_id) for name, switch_id in history_checks] == [("loopback222", "FDO12345ABC")]
    assert rest_send.response_count == 1
    assert instance._pending_removes == []
    assert instance._pending_deploys == []


@pytest.mark.parametrize("state", ["deleted", "overridden"])
def test_loopback_interface_00325_xe_staged_undiscovered_delete_is_allowed(state: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Undiscovered IOS-XE intent with no device-side deployment can still be removed."""

    def responses():
        yield responses_loopback_interface("test_loopback_interface_00300a")

    config = [{"switch_ip": "192.168.12.151", "interface_name": "Loopback222"}]
    rest_send = _build_rest_send(ResponseGenerator(responses()), state=state, config=config)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    _seed_loopback_inventory(instance, [_xe_loopback_record("Loopback222", "unknown")])
    model = _build_loopback_model(interface_name="Loopback222", include_config=False)
    history_checks = []

    def not_deployed(name: str, switch_id: str) -> bool:
        history_checks.append((name, switch_id))
        return False

    monkeypatch.setattr(instance, "_xe_interface_deployed", not_deployed)
    if state == "overridden":
        monkeypatch.setattr(LoopbackInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    if state == "deleted":
        instance.preflight_delete([model])
    else:
        instance._check_overridden_removals_discovered([])
    instance.delete_bulk([model])

    assert [(name.casefold(), switch_id) for name, switch_id in history_checks] == [("loopback222", "FDO12345ABC")]
    assert rest_send.response_count == 1
    assert instance._pending_removes == [("Loopback222", "FDO12345ABC")]
    assert instance._pending_deploys == [("Loopback222", "FDO12345ABC")]


def test_loopback_interface_00330_staged_and_discovered_deletes_remain_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the undiscovered IOS-XE row needs deployment history; NX-OS remains unaffected."""

    def responses():
        yield responses_loopback_interface("test_loopback_interface_00300a")

    names = ["Loopback220", "Loopback221", "Loopback223"]
    config = [{"switch_ip": "192.168.12.151", "interface_name": name} for name in names]
    rest_send = _build_rest_send(ResponseGenerator(responses()), state="deleted", config=config)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    _seed_loopback_inventory(
        instance,
        [
            _xe_loopback_record("Loopback220", "unknown"),
            _xe_loopback_record("Loopback221", "up"),
            _xe_loopback_record("Loopback223", "unknown", network_os_type="nx-os"),
        ],
    )
    models = [_build_loopback_model(interface_name=name, include_config=False) for name in names]
    history_checks = []

    def not_deployed(name: str, switch_id: str) -> bool:
        history_checks.append((name, switch_id))
        return False

    monkeypatch.setattr(instance, "_xe_interface_deployed", not_deployed)

    instance.preflight_delete(models)
    instance.delete_bulk(models)

    assert [(name.casefold(), switch_id) for name, switch_id in history_checks] == [("loopback220", "FDO12345ABC")]
    assert rest_send.response_count == 1
    expected = [("Loopback220", "FDO12345ABC"), ("Loopback221", "FDO12345ABC"), ("loopback223", "FDO12345ABC")]
    assert instance._pending_removes == expected
    assert instance._pending_deploys == expected


def test_loopback_interface_00340_operational_only_orphan_cannot_claim_delete_success() -> None:
    """An explicit delete of a rediscovered IOS-XE orphan fails before any remove or deploy is queued."""

    def responses():
        yield responses_loopback_interface("test_loopback_interface_00300a")

    rest_send = _build_rest_send(ResponseGenerator(responses()), state="deleted")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    _seed_loopback_inventory(instance, [_xe_loopback_record("Loopback222", "up", mode="unknown")])
    model = _build_loopback_model(interface_name="Loopback222", include_config=False)

    with pytest.raises(RuntimeError, match=r"Cannot delete IOS-XE loopback loopback222.*operational-only row"):
        instance.preflight_delete([model])

    assert rest_send.response_count == 1
    assert instance._pending_removes == []
    assert instance._pending_deploys == []


@pytest.mark.parametrize("check_mode", [False, True])
def test_loopback_interface_00350_pending_preview_does_not_block_canonical_xe_delete(check_mode: bool) -> None:
    """NDFC may preview an already-deployed lowercase loopback as pending; canonical delete remains valid."""

    def responses():
        yield responses_loopback_interface("test_loopback_interface_00300a")

    rest_send = _build_rest_send(ResponseGenerator(responses()), state="deleted")
    rest_send.check_mode = check_mode
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    _seed_loopback_inventory(instance, [_xe_loopback_record("Loopback222", "up")])
    model = _build_loopback_model(interface_name="Loopback222", include_config=False)

    instance.preflight_delete([model])
    instance.delete_bulk([model])

    assert rest_send.response_count == 1
    assert rest_send.check_mode is check_mode
    assert instance._pending_removes == [("Loopback222", "FDO12345ABC")]
    assert instance._pending_deploys == [("Loopback222", "FDO12345ABC")]


# =============================================================================
# Test: create_bulk
# =============================================================================


def test_loopback_interface_00400() -> None:
    """
    # Summary

    Verify `create_bulk` groups interfaces by switch and issues one POST per switch with the per-switch subset wrapped in `{"interfaces": [...]}`.

    ## Test

    - Three interfaces split across two switches: loopback10/loopback11 on switch A, loopback20 on switch B
    - Two POSTs are issued (one per switch)
    - All three pairs are queued in `_pending_deploys`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback10"),
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback11"),
        _build_loopback_model(switch_ip="192.168.12.152", interface_name="loopback20"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    # Both POSTs ran (response generator would StopIteration otherwise).
    # Last call's state is captured on rest_send.
    assert rest_send.path in (
        "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABD/interfaces",
    )
    assert rest_send.verb == HttpVerbEnum.POST.value
    assert sorted(instance._pending_deploys) == sorted(
        [
            ("loopback10", "FDO12345ABC"),
            ("loopback11", "FDO12345ABC"),
            ("loopback20", "FDO12345ABD"),
        ]
    )


def test_loopback_interface_00410() -> None:
    """
    # Summary

    Verify `create_bulk` wraps a per-switch `_request` failure in `RuntimeError` matching `Bulk create failed`.

    ## Test

    - switches-list succeeds
    - First per-switch POST succeeds, second returns 500
    - `RuntimeError` matches `Bulk create failed`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback10"),
        _build_loopback_model(switch_ip="192.168.12.152", interface_name="loopback20"),
    ]

    match = r"Bulk create failed"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)


def test_loopback_interface_00420() -> None:
    """
    # Summary

    Verify `create_bulk` works with a single interface on a single switch (degenerate case).

    ## Test

    - One interface on switch A
    - One POST is issued
    - `_pending_deploys` contains a single pair

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_loopback_model(interface_name="loopback10")]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces"
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_loopback_interface_00430() -> None:
    """
    # Summary

    Verify `create_bulk` groups interfaces by `(switch_id, policy_type)`, not by switch alone. ND rejects an
    `interfaces[]` array that mixes `policyType` values in a single bulk create (207 with a single failed item;
    nothing created), even though both interfaces here target the same switch (bug-tracker vault:
    `bulk-interface-create-rejects-mixed-policy-types`).

    ## Test

    - Two interfaces on the SAME switch with DIFFERENT policy types: loopback10 (`policyType: loopback`) and
      loopback30 (`policyType: ipfmLoopback`)
    - TWO POSTs are issued (one per policy-type group), each with a single-item `interfaces` array - proven by
      `rest_send.responses` containing exactly 3 entries (switches-list + 2 POSTs; a combined single POST would
      leave one fixture unconsumed and `rest_send.responses` would have only 2 entries) and by the last committed
      payload containing exactly one interface
    - Both interfaces' deploys are queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback10"),
        _build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback30"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    assert len(rest_send.responses) == 3
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert len(body["interfaces"]) == 1
    assert sorted(instance._pending_deploys) == sorted(
        [
            ("loopback10", "FDO12345ABC"),
            ("loopback30", "FDO12345ABC"),
        ]
    )


def test_loopback_interface_00440() -> None:
    """
    # Summary

    Verify `create_bulk` raises `RuntimeError` and queues no deploys when the create response's `DATA.results[]`
    contains a failed item, using the real lab-verified (2026-07-18) rejection wire shape: HTTP 207 with a single
    `results[]` item whose `status` is `"failed"` and whose `message` names the mixed-policy-type rejection. Nothing
    is created on the controller side in this scenario, so no deploy may be queued (bug-tracker vault:
    `bulk-interface-create-rejects-mixed-policy-types`, `multi-status-207-status-field-inconsistent`). The per-item
    failure is detected centrally by `NdV1Strategy.is_success` (PR #398) and surfaces through `_request`.

    ## Test

    - switches-list succeeds
    - The single POST returns 207 with `DATA.results == [{"name": "loopback206", "status": "failed", "message":
      "Mixed policy types [iosXeLoopback, csrLoopback] are not allowed in bulk interface creation..."}]`
    - `RuntimeError` matches `Bulk create failed.*Mixed policy types`
    - No deploy is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - NdV1Strategy.is_success()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback206")]

    match = r"Bulk create failed.*Mixed policy types"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert instance._pending_deploys == []


def test_loopback_interface_00450() -> None:
    """
    # Summary

    Two-run convergence for a first-group-success / later-group-failure bulk create (PR #403 review). Run 1: the first
    `(switch, policy_type)` group's POST succeeds and its deploy is queued, the second group's POST fails, and `create_bulk`
    raises — then `deploy_accepted_mutations` (the module's failure-path finalizer) deploys the accepted first group so it is
    not stranded staged-but-undeployed. Run 2 (the retry): the first group's interface is already converged, so only the second
    group is created and deployed via the normal `deploy_pending` path. Across the two runs, both interfaces end up deployed.

    ## Test

    - Run 1: loopback10 (`policyType: loopback`) POST succeeds, loopback30 (`policyType: ipfmLoopback`) POST returns 500
    - `create_bulk` raises `RuntimeError` matching `Bulk create failed`; `_pending_deploys` holds only loopback10
    - `deploy_accepted_mutations` POSTs `interfaceActions/deploy` with only loopback10 and clears it from the queue
    - Run 2 (fresh orchestrator, retry): `create_bulk` for loopback30 alone succeeds; `deploy_pending` deploys loopback30

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    - NDBaseInterfaceOrchestrator.deploy_pending()
    """
    method_name = inspect.stack()[0][3]

    def responses_run1():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")
        yield responses_loopback_interface(f"{method_name}d")

    rest_send = _build_rest_send(ResponseGenerator(responses_run1()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback10"),
        _build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback30"),
    ]

    match = r"Bulk create failed"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]

    with does_not_raise():
        deployed = instance.deploy_accepted_mutations()

    assert deployed == [("loopback10", "FDO12345ABC")]
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send.committed_payload == {"interfaces": [{"interfaceName": "loopback10", "switchId": "FDO12345ABC"}]}
    assert instance._pending_deploys == []

    def responses_run2():
        yield responses_loopback_interface(f"{method_name}e")
        yield responses_loopback_interface(f"{method_name}f")
        yield responses_loopback_interface(f"{method_name}g")

    rest_send_retry = _build_rest_send(ResponseGenerator(responses_run2()))
    instance_retry = LoopbackInterfaceOrchestrator(rest_send=rest_send_retry)
    instance_retry.deploy = True

    with does_not_raise():
        instance_retry.create_bulk([_build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback30")])
        instance_retry.deploy_pending()

    assert rest_send_retry.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send_retry.committed_payload == {"interfaces": [{"interfaceName": "loopback30", "switchId": "FDO12345ABC"}]}
    assert instance_retry._pending_deploys == []


def test_loopback_interface_00460() -> None:
    """
    # Summary

    Verify the failure-path finalizer with a mixed-result 207 as the failing group: the first group's POST succeeds, the second
    group's POST returns HTTP 207 whose `DATA.results[]` mixes a success item and a failed item, and `create_bulk` raises.
    `deploy_accepted_mutations` then deploys the accepted first group AND the item the failing 207 reported as an exact `success`.

    Within-group recovery was originally not attempted here (PR #403 review). It now follows the rule the ethernet orchestrators
    adopted in the PR #550 review and that `_post_bulk_create_group` shares: an exact `success` item IS on the controller, so stranding
    it staged would hide it from a retry (PR #570 review). Every other status stays unqueued (bug-tracker vault:
    `multi-status-207-status-field-inconsistent`).

    ## Test

    - loopback10 (`policyType: loopback`) POST succeeds
    - The ipfmLoopback group (loopback30, loopback31) POST returns 207: loopback30 `success`, loopback31 failed
    - `create_bulk` raises `RuntimeError` matching `Bulk create failed` and names loopback30 as accepted
    - `_pending_deploys` holds loopback10 and loopback30; loopback31 is never queued
    - `deploy_accepted_mutations` deploys exactly those two

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    - NdV1Strategy.is_success()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")
        yield responses_loopback_interface(f"{method_name}d")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback10"),
        _build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback30"),
        _build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback31"),
    ]

    match = r"Bulk create failed.*accepted \['loopback30'\] from the same request"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    accepted = [("loopback10", "FDO12345ABC"), ("loopback30", "FDO12345ABC")]
    assert instance._pending_deploys == accepted

    with does_not_raise():
        deployed = instance.deploy_accepted_mutations()

    assert deployed == accepted
    assert rest_send.committed_payload == {"interfaces": [{"interfaceName": name, "switchId": switch_id} for name, switch_id in accepted]}
    assert instance._pending_deploys == []


# =============================================================================
# Test: delete_bulk
# =============================================================================


def test_loopback_interface_00500() -> None:
    """
    # Summary

    Verify `delete_bulk` queues remove + deploy entries for each instance without issuing any API call beyond the switches-list fetch.

    ## Test

    - Two interfaces on two switches
    - Only switches-list response is consumed
    - `_pending_removes` and `_pending_deploys` each contain both pairs
    - `delete_bulk` returns None

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.delete_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(
            switch_ip="192.168.12.151",
            interface_name="loopback10",
            include_config=False,
        ),
        _build_loopback_model(
            switch_ip="192.168.12.152",
            interface_name="loopback20",
            include_config=False,
        ),
    ]

    with does_not_raise():
        result = instance.delete_bulk(models)

    assert result is None
    expected = [("loopback10", "FDO12345ABC"), ("loopback20", "FDO12345ABD")]
    assert sorted(instance._pending_removes) == sorted(expected)
    assert sorted(instance._pending_deploys) == sorted(expected)


# =============================================================================
# Test: query_one
# =============================================================================


def test_loopback_interface_00600() -> None:
    """
    # Summary

    Verify `query_one` issues a GET against the per-interface URL and returns the DATA dict.

    ## Test

    - switches-list fetched on first switch_id resolution
    - GET hits `/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces/loopback10`
    - Returned DATA matches the fixture

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model(include_config=False)

    with does_not_raise():
        result = instance.query_one(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces/loopback10"
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert result["interfaceName"] == "loopback10"
    assert result["interfaceType"] == "loopback"
    assert result["configData"]["networkOS"]["policy"]["policyType"] == "loopback"


def test_loopback_interface_00610() -> None:
    """
    # Summary

    Verify `query_one` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - switches-list succeeds, GET returns 500
    - `RuntimeError` matches `Query failed for .*loopback10`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model(include_config=False)

    match = r"Query failed for .*loopback10"
    with pytest.raises(RuntimeError, match=match):
        instance.query_one(model)


# =============================================================================
# Test: query_all
# =============================================================================


def test_loopback_interface_00700() -> None:
    """
    # Summary

    Verify `query_all` validates prerequisites, iterates all switches in the fabric (`state: overridden` is fabric-wide
    per `_switches_to_query`), filters interfaces to module-managed loopback policy types, and enriches each result with
    `switchIp`.

    ## Test

    - state is `overridden`, so `_switches_to_query` returns the full switch map
    - Fabric summary fetched once (validate_prerequisites)
    - Switches-list fetched once (switch_map)
    - Per-switch interfaces fetched (two switches in fixture)
    - Result contains only the user-managed loopback from each switch (system underlayLoopback and ethernet entries are filtered out)
    - Each result item has `switchIp` set to the source switch's IP

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator._switches_to_query()
    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")
        yield responses_loopback_interface(f"{method_name}d")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, state="overridden")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert isinstance(result, list)
    assert len(result) == 2
    by_name = {item["interfaceName"]: item for item in result}
    assert by_name["loopback10"]["switchIp"] == "192.168.12.151"
    assert by_name["loopback20"]["switchIp"] == "192.168.12.152"
    # Filter verification: no underlayLoopback, no ethernet
    assert all(item["interfaceType"] == "loopback" for item in result)
    assert all(item["configData"]["networkOS"]["policy"]["policyType"] == "loopback" for item in result)


def test_loopback_interface_00710() -> None:
    """
    # Summary

    Verify `query_all` excludes interfaces whose `interfaceType` is not `loopback`.

    ## Test

    - state is `overridden`, so the switch's interfaces are fetched (fabric-wide scope)
    - Switch's interfaces list contains only ethernet entries
    - `query_all` returns an empty list

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, state="overridden")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == []


def test_loopback_interface_00720() -> None:
    """
    # Summary

    Verify `query_all` excludes loopback interfaces whose `policyType` is outside the module-managed NX-OS and IOS-XE
    policy sets, such as the system-provisioned `underlayLoopback` policy.

    ## Test

    - state is `overridden`, so the switch's interfaces are fetched (fabric-wide scope)
    - Switch's interfaces list contains only `policyType: underlayLoopback` entries (Loopback0/Loopback1 system loopbacks)
    - `query_all` returns an empty list

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, state="overridden")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == []


def test_loopback_interface_00730() -> None:
    """
    # Summary

    Verify `query_all` surfaces a `RuntimeError` (wrapped as `Query all failed: ...`) when the fabric is in deployment freeze mode.

    ## Test

    - Fabric summary returns `fabricStatus: frozen`
    - `query_all` raises `RuntimeError` with `Query all failed.*deployment freeze`
    - No per-switch fetches occur (the response generator is only seeded with the summary response)

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    match = r"Query all failed.*deployment freeze"
    with pytest.raises(RuntimeError, match=match):
        instance.query_all()


def test_loopback_interface_00740() -> None:
    """
    # Summary

    Verify `query_all` returns an empty list when the fabric has no switches.

    ## Test

    - Fabric summary returns valid (local, default)
    - Switches list returns no switches
    - `query_all` returns []
    - No per-switch interface fetches occur

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == []


def test_loopback_interface_00750() -> None:
    """
    # Summary

    Verify `query_all` scopes its per-switch interface-list fan-out to switches named in the user config when
    `state` is not `overridden`, rather than querying every switch in the fabric.

    ## Test

    - Fabric has two switches (192.168.12.151, 192.168.12.152), but config names only 192.168.12.151
    - state is `merged` (non-overridden), so `_switches_to_query` returns only the config switch
    - Only the config switch's interfaces are fetched; the second switch is never queried (the response
      generator yields exactly three responses — summary, switch list, switch-1 interfaces — and would raise
      if a second per-switch GET were issued)
    - Result contains only the user-managed loopback on the config switch

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._switches_to_query()
    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())

    config = [{"switch_ip": "192.168.12.151", "interface_name": "loopback10"}]

    with does_not_raise():
        rest_send = _build_rest_send(gen_responses, state="merged", config=config)
        instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
        result = instance.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["interfaceName"] == "loopback10"
    assert result[0]["switchIp"] == "192.168.12.151"


def test_loopback_interface_00760() -> None:
    """
    # Summary

    Verify `query_all` returns interfaces of all three managed policy types (`loopback`, `ipfmLoopback`, `mplsLoopback`)
    and excludes `userDefined` and system-provisioned (`underlayLoopback`) interfaces.

    ## Test

    - state is `overridden`, so the switch's interfaces are fetched (fabric-wide scope)
    - Switch's interfaces list contains `loopback`, `ipfmLoopback`, and `mplsLoopback` entries, plus excluded
      `userDefined` and `underlayLoopback` entries
    - `query_all` returns exactly the three managed-type entries

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, state="overridden")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    returned = {item["configData"]["networkOS"]["policy"]["policyType"] for item in result}
    assert returned == {"loopback", "ipfmLoopback", "mplsLoopback"}


def test_loopback_interface_00770() -> None:
    """
    # Summary

    Verify `query_all` unions NX-OS and IOS-XE managed loopback policy types (`LoopbackPolicyTypeEnum` |
    `XeLoopbackPolicyTypeEnum`), keeping XE `iosXeLoopback` and XE `csrLoopback` alongside NX `loopback`, and
    excludes `userDefined`.

    ## Test

    - state is `overridden`, so the switch's interfaces are fetched (fabric-wide scope)
    - Switch's interfaces list contains one NX `loopback`, one XE `iosXeLoopback`, one XE `csrLoopback`
      (wire-verified name, lab probe 2026-07-18), and one `userDefined` entry
    - `query_all` returns exactly the three managed-type entries and excludes `userDefined`
    - Each returned item is enriched with `switchIp` set to the source switch's IP

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, state="overridden")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert len(result) == 3
    returned_policy_types = {item["configData"]["networkOS"]["policy"]["policyType"] for item in result}
    assert returned_policy_types == {"loopback", "iosXeLoopback", "csrLoopback"}
    assert all(item["switchIp"] == "192.168.12.150" for item in result)


def test_loopback_interface_00780(monkeypatch) -> None:
    """
    # Summary

    Verify management-state queries reuse the shared per-switch interface
    inventory cache instead of requesting the same switch inventory again.

    ## Test

    - The orchestrator targets one switch in overridden state
    - `query_all()` is called twice on the same orchestrator instance
    - The interface-list endpoint is requested only once
    - Both calls return the same managed loopback
    - Enriching the returned result does not modify the cached interface

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    - LoopbackInterfaceOrchestrator._query_all_for_management_states()
    - NDBaseInterfaceOrchestrator._switch_interfaces()
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(
        ResponseGenerator(responses()),
        state="overridden",
    )
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={"192.0.2.10": "SERIAL-A"},
    )

    candidate = {
        "interfaceName": "loopback10",
        "interfaceType": "loopback",
        "configData": {
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {
                    "policyType": "loopback",
                },
            },
        },
    }

    request_paths = []

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "validate_prerequisites",
        lambda self: None,
    )

    def fake_request(self, path, verb, **kwargs):
        request_paths.append(path)
        return {
            "interfaces": [candidate],
        }

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_request",
        fake_request,
    )

    first_result = instance.query_all()
    second_result = instance.query_all()

    assert first_result == second_result
    assert len(first_result) == 1
    assert first_result[0]["interfaceName"] == "loopback10"

    # The controller interface-list endpoint was requested only once.
    assert len(request_paths) == 1

    # Result enrichment must not mutate the shared cached response.
    cached = instance._switch_interfaces_cache["SERIAL-A"]["loopback10"]
    assert "switchIp" not in cached


# =============================================================================
# Test: deploy queue de-duplication
# =============================================================================


def test_loopback_interface_00800() -> None:
    """
    # Summary

    Verify that calling `create` twice for the same `(interface_name, switch_id)` does not queue a duplicate deploy entry.

    ## Test

    - Two consecutive `create` calls with identical model
    - Both POSTs succeed (separately verified by response generator consuming both responses)
    - `_pending_deploys` contains exactly one entry

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")
        yield responses_loopback_interface(f"{method_name}b")
        yield responses_loopback_interface(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    model = _build_loopback_model()

    with does_not_raise():
        instance.create(model)
        instance.create(model)

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


# =============================================================================
# Test: bulk_create_groups (hoisted to NDBaseInterfaceOrchestrator, issue #409)
# =============================================================================


def test_loopback_interface_01500() -> None:
    """
    # Summary

    Verify `bulk_create_groups` (hoisted to `NDBaseInterfaceOrchestrator`, issue #409) groups by `(switch_id, policy_type)` using the
    shared `BulkCreateGroupKey` / `BulkCreateItem` types and keeps first-seen group order.

    ## Test

    - Two `loopback` models and one `ipfmLoopback` model on the same switch
    - `bulk_create_groups` returns two groups keyed by `BulkCreateGroupKey`
    - Items carry the interface name and a payload with `switchId` injected

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.bulk_create_groups()
    - NDBaseInterfaceOrchestrator._desired_policy_type()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback200"),
        _build_ipfm_loopback_model(switch_ip="192.168.12.151", interface_name="loopback201"),
        _build_loopback_model(switch_ip="192.168.12.151", interface_name="loopback202"),
    ]

    groups = instance.bulk_create_groups(models)

    keys = list(groups)
    assert keys == [
        BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback"),
        BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="ipfmLoopback"),
    ]
    assert [item.interface_name for item in groups[keys[0]]] == ["loopback200", "loopback202"]
    assert groups[keys[1]][0].payload["switchId"] == "FDO12345ABC"
    assert isinstance(groups[keys[1]][0], BulkCreateItem)


# =============================================================================
# Test: csrLoopback release preflight (issue #632)
# =============================================================================


def _build_xe_loopback_model(policy_type: str, switch_ip: str = "192.168.12.151", interface_name: str = "loopback206") -> LoopbackInterfaceModel:
    """Build a minimal IOS-XE `LoopbackInterfaceModel` carrying either a `csrLoopback` or an `iosXeLoopback` policy."""
    if policy_type == "csrLoopback":
        policy = CsrLoopbackPolicyModel(policy_type="csrLoopback", admin_state=True, ip="10.100.206.1")
    else:
        policy = XeLoopbackPolicyModel(policy_type="iosXeLoopback", admin_state=True, ip="10.100.205.1")
    return LoopbackInterfaceModel(
        switch_ip=switch_ip,
        interface_name=interface_name,
        config_data=LoopbackConfigDataModel(network_os=XeLoopbackNetworkOSModel(network_os_type="ios-xe", policy=policy)),
    )


def _existing_xe_loopback(policy_type: str, interface_name: str = "loopback206") -> dict:
    """Wire-shaped IOS-XE loopback record as the per-switch interface list returns it."""
    return {
        "interfaceName": interface_name,
        "interfaceType": "loopback",
        "configData": {"mode": "managed", "networkOS": {"networkOSType": "ios-xe", "policy": {"policyType": policy_type, "adminState": True}}},
    }


def test_loopback_interface_01600() -> None:
    """
    # Summary

    On ND 4.3.1 a proposed `csrLoopback` that does not exist yet is refused before any write: the controller rejects the policy
    on create and update (issue #632), so the preflight fails with a message naming the interface, the switch and the release.

    ## Test

    - `controller_version` is `4.3.1.175`
    - The switch's interface list is empty (seeded cache), so `loopback206` would be created
    - `_check_csr_loopback_writable` raises RuntimeError naming `csrLoopback`, `loopback206 (192.168.12.151)` and `4.3.1.175`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {}

    with pytest.raises(RuntimeError, match=r"csrLoopback.*loopback206 \(192\.168\.12\.151\)") as excinfo:
        instance._check_csr_loopback_writable([_build_xe_loopback_model("csrLoopback")])
    assert "4.3.1.175" in str(excinfo.value)
    assert "#632" in str(excinfo.value)


@pytest.mark.parametrize("version", ["4.2.1.10", "4.2.3.7", None])
def test_loopback_interface_01610(version) -> None:
    """
    # Summary

    Below ND 4.3.1, and when the controller version is unknown, the csrLoopback preflight is a no-op: 4.2.1 accepts the policy
    (lab-verified) and an unknown release must not block a write on speculation.

    ## Test

    - `controller_version` is a 4.2.x build or None
    - A proposed `csrLoopback` passes without any request (no switch resolution, no interface fetch)

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    rest_send = _build_rest_send(ResponseGenerator(iter([])))
    rest_send.controller_version = version
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_csr_loopback_writable([_build_xe_loopback_model("csrLoopback")])
    assert instance._switch_interfaces_cache == {}


def test_loopback_interface_01630() -> None:
    """
    # Summary

    On ND 4.3.1 a `csrLoopback` that already exists with that policy type is not refused: re-stating it (an idempotent re-run)
    issues no write, so the preflight must stay silent.

    ## Test

    - `controller_version` is `4.3.1.175`
    - The switch's interface list (seeded cache) already holds `loopback206` as `csrLoopback`
    - `_check_csr_loopback_writable` does not raise

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {"loopback206": _existing_xe_loopback("csrLoopback")}

    with does_not_raise():
        instance._check_csr_loopback_writable([_build_xe_loopback_model("csrLoopback")])


def test_loopback_interface_01640() -> None:
    """
    # Summary

    On ND 4.3.1 a proposed IOS-XE loopback of any other policy type is not affected by the csrLoopback preflight.

    ## Test

    - `controller_version` is `4.3.1.175`
    - A proposed `iosXeLoopback` passes without switch resolution or interface fetch

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    rest_send = _build_rest_send(ResponseGenerator(iter([])))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_csr_loopback_writable([_build_xe_loopback_model("iosXeLoopback", interface_name="loopback205")])
    assert instance._switch_interfaces_cache == {}


def test_loopback_interface_01650() -> None:
    """
    # Summary

    On ND 4.3.1 a policy-type transition to `csrLoopback` (the interface exists as `iosXeLoopback`) is refused: the transition is a
    PUT, and the controller rejects `csrLoopback` on PUT as well as on create.

    ## Test

    - `controller_version` is `4.3.1.175`
    - The switch's interface list (seeded cache) holds `loopback206` as `iosXeLoopback`
    - A proposed `csrLoopback` `loopback206` raises RuntimeError

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {"loopback206": _existing_xe_loopback("iosXeLoopback")}

    with pytest.raises(RuntimeError, match="csrLoopback"):
        instance._check_csr_loopback_writable([_build_xe_loopback_model("csrLoopback")])


def test_loopback_interface_01660(monkeypatch) -> None:
    """
    # Summary

    The inherited `preflight` reaches the csrLoopback release check through `preflight_safety`, so `NDStateMachine.manage_state`
    and the workflow executor (which call `preflight`) report the refusal, in check mode too.

    ## Test

    - `validate_switches_capable` and `_check_overridden_removals_discovered` are replaced by no-ops so their fixtures are not needed
    - The switches list (1 IOS-XE switch) resolves the switch and satisfies the platform check
    - `controller_version` is `4.3.1.175`; the switch's interface list is empty (seeded cache)
    - `preflight` with a proposed `csrLoopback` raises the csrLoopback RuntimeError

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - LoopbackInterfaceOrchestrator.preflight_safety()
    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "validate_switches_capable", lambda self, model_instances: None)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "_check_overridden_removals_discovered", lambda self, model_instances: None)
    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {}

    with pytest.raises(RuntimeError, match="csrLoopback"):
        instance.preflight([_build_xe_loopback_model("csrLoopback")])


def test_loopback_interface_01670(monkeypatch) -> None:
    """
    # Summary

    `preflight_safety` runs the shared safety checks and then the csrLoopback release check. The aggregate workflow planner calls
    `preflight_safety` (never `preflight`) in check mode, so the guard has to live on this path for a `nd_interfaces_workflow` dry
    run to report the refusal (PR #634 review).

    ## Test

    - The base `NDBaseInterfaceOrchestrator.preflight_safety` is replaced by a recorder so its own fixtures are not needed
    - `controller_version` is `4.3.1.175`; the switch's interface list is empty (seeded cache)
    - `preflight_safety` with a proposed `csrLoopback` calls the base safety check once, then raises the csrLoopback RuntimeError

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.preflight_safety()
    - LoopbackInterfaceOrchestrator._check_csr_loopback_writable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_loopback_interface(f"{method_name}a")

    calls: list[int] = []

    def fake_base_preflight_safety(self, model_instances):  # pylint: disable=unused-argument
        calls.append(len(model_instances))

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "preflight_safety", fake_base_preflight_safety)
    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.controller_version = "4.3.1.175"
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {}

    with pytest.raises(RuntimeError, match="csrLoopback"):
        instance.preflight_safety([_build_xe_loopback_model("csrLoopback")])
    assert calls == [1]


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        (
            [],
            {
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback"},
                ),
                "192.0.2.11": (
                    "SERIAL-B",
                    {"interfaceType:loopback"},
                ),
            },
        ),
        (
            [{"switch_ip": "192.0.2.10"}],
            {
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback"},
                )
            },
        ),
        (
            [{"interface_name": "loopback101"}],
            {
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback AND interfaceName:loopback101"},
                ),
                "192.0.2.11": (
                    "SERIAL-B",
                    {"interfaceType:loopback AND interfaceName:loopback101"},
                ),
            },
        ),
        (
            [{"switch_ip": "192.0.2.10", "interface_name": "loopback101"}],
            {
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback AND interfaceName:loopback101"},
                )
            },
        ),
        (
            [{"switch_ip": "192.0.2.10"}, {"interface_name": "loopback101"}],
            {
                # The broad switch filter supersedes the narrower name query.
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback"},
                ),
                "192.0.2.11": (
                    "SERIAL-B",
                    {"interfaceType:loopback AND interfaceName:loopback101"},
                ),
            },
        ),
        (
            [{"config_data": {"network_os": {"policy": {"ip": "10.100.201.1"}}}}],
            {
                "192.0.2.10": (
                    "SERIAL-A",
                    {"interfaceType:loopback"},
                ),
                "192.0.2.11": (
                    "SERIAL-B",
                    {"interfaceType:loopback"},
                ),
            },
        ),
    ],
)
def test_loopback_interface_00810(filters, expected) -> None:
    """Verify gathered query planning routes switches and builds safe Lucene expressions."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(  # pylint: disable=protected-access
        fabric_name="test_fabric",
        switch_map={
            "192.0.2.10": "SERIAL-A",
            "192.0.2.11": "SERIAL-B",
        },
    )

    assert instance._build_gathered_query_plan(filters) == expected


def test_loopback_interface_00815() -> None:
    """Verify unknown switch_ip in a gathered filter raises ValueError."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(  # pylint: disable=protected-access
        fabric_name="test_fabric",
        switch_map={
            "192.0.2.10": "SERIAL-A",
            "192.0.2.11": "SERIAL-B",
        },
    )

    with pytest.raises(ValueError, match="does not exist in fabric"):
        instance._build_gathered_query_plan([{"switch_ip": "192.0.2.99", "interface_name": "loopback101"}])


def test_loopback_interface_00817() -> None:
    """Verify total request budget collapses fabric-wide expressions on large fabrics."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    large_switch_map = {f"192.0.2.{i}": f"SERIAL-{i}" for i in range(150)}
    instance._fabric_context = SimpleNamespace(
        fabric_name="large_fabric",
        switch_map=large_switch_map,
    )

    filters = [
        {"interface_name": "loopback100"},
        {"interface_name": "loopback101"},
        {"interface_name": "loopback102"},
    ]
    plan = instance._build_gathered_query_plan(filters)

    base = "interfaceType:loopback"
    for switch_ip in large_switch_map:
        assert plan[switch_ip][1] == {base}


def test_loopback_interface_00818() -> None:
    """Reject a gathered plan whose irreducible switch count exceeds the total request limit."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    switch_map = {f"10.0.{index // 250}.{index % 250 + 1}": f"SERIAL-{index}" for index in range(301)}

    instance._fabric_context = SimpleNamespace(
        fabric_name="large_fabric",
        switch_map=switch_map,
    )

    filters = [
        {
            "switch_ip": switch_ip,
            "interface_name": "loopback100",
        }
        for switch_ip in switch_map
    ]

    with pytest.raises(
        ValueError,
        match="301 switch requests, exceeding the supported limit of 300",
    ):
        instance._build_gathered_query_plan(filters)


def test_loopback_interface_00820(monkeypatch) -> None:
    """Verify an exact gathered filter uses the list endpoint with encoded Lucene parameters."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(fabric_name="test_fabric", switch_map={"192.0.2.10": "SERIAL-A"})
    requested_paths = []

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "validate_prerequisites", lambda self: None)

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return {
            "interfaces": [
                {
                    "interfaceName": "loopback101",
                    "interfaceType": "loopback",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "loopback",
                            }
                        }
                    },
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "_request", fake_request)

    assert instance.query_all(gathered_filters=[{"switch_ip": "192.0.2.10", "interface_name": "loopback101"}]) == [
        {
            "switchIp": "192.0.2.10",
            "interfaceName": "loopback101",
            "interfaceType": "loopback",
            "configData": {
                "networkOS": {
                    "policy": {
                        "policyType": "loopback",
                    }
                }
            },
        }
    ]
    path, query = requested_paths[0].split("?", 1)
    assert path == "/api/v1/manage/fabrics/fabric_1/switches/SERIAL-A/interfaces"
    assert set(query.split("&")) == {
        "configOnly=false",
        "filter=interfaceType:loopback%20AND%20interfaceName:loopback101",
        "max=500",
        "offset=0",
    }


def test_loopback_interface_00830(monkeypatch) -> None:
    """Verify Lucene candidates outside this module's policy scope are still excluded locally."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(fabric_name="test_fabric", switch_map={"192.0.2.10": "SERIAL-A"})

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "validate_prerequisites", lambda self: None)
    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_request",
        lambda self, path, verb, **kwargs: {
            "interfaces": [
                {
                    "interfaceName": "loopback0",
                    "interfaceType": "loopback",
                    "configData": {"networkOS": {"policy": {"policyType": "underlayLoopback"}}},
                }
            ],
            "meta": {"counts": {"remaining": 0}},
        },
    )

    assert instance.query_all(gathered_filters=[{"interface_name": "loopback0"}]) == []


@pytest.mark.parametrize(
    "candidate",
    [
        None,
        [],
        {},
        {"interfaceType": "loopback", "configData": None},
        {"interfaceType": "loopback", "configData": {"networkOS": None}},
        {
            "interfaceType": "loopback",
            "configData": {"networkOS": {"policy": None}},
        },
    ],
)
def test_loopback_interface_00832(candidate) -> None:
    """Malformed or incomplete controller records are not managed loopbacks."""
    assert LoopbackInterfaceOrchestrator._is_managed_loopback(candidate) is False


def test_loopback_interface_00835(monkeypatch) -> None:
    """
    # Summary

    Verify the gathered query retains every managed NX-OS and IOS-XE loopback policy type while local ownership
    filtering excludes unsupported policy types and non-loopback interfaces.

    ## Test

    - The server-side Lucene expression contains `interfaceType:loopback` without a `policyType` restriction
    - All three managed NX-OS policy types are retained
    - All six managed IOS-XE policy types are retained
    - `underlayLoopback`, `userDefined`, and an ethernet candidate are excluded locally

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    - LoopbackInterfaceOrchestrator._is_managed_loopback()
    - LoopbackInterfaceOrchestrator._collect_managed_loopbacks()
    """
    managed_policy_types = [
        ("loopback10", "nx-os", "loopback"),
        ("loopback11", "nx-os", "ipfmLoopback"),
        ("loopback12", "nx-os", "mplsLoopback"),
        ("loopback20", "ios-xe", "iosXeLoopback"),
        ("loopback21", "ios-xe", "iosXeLoopbackShutNoshut"),
        ("loopback22", "ios-xe", "iosXeUnderlayLoopback"),
        ("loopback23", "ios-xe", "iosXeInternalLoopback"),
        ("loopback24", "ios-xe", "csrLoopback"),
        ("loopback25", "ios-xe", "csr1kvLoopback"),
    ]

    candidates = [
        {
            "interfaceName": interface_name,
            "interfaceType": "loopback",
            "configData": {
                "networkOS": {
                    "networkOSType": network_os_type,
                    "policy": {
                        "policyType": policy_type,
                    },
                },
            },
        }
        for interface_name, network_os_type, policy_type in managed_policy_types
    ]

    candidates.extend(
        [
            {
                "interfaceName": "loopback0",
                "interfaceType": "loopback",
                "configData": {
                    "networkOS": {
                        "networkOSType": "nx-os",
                        "policy": {
                            "policyType": "underlayLoopback",
                        },
                    },
                },
            },
            {
                "interfaceName": "loopback99",
                "interfaceType": "loopback",
                "configData": {
                    "networkOS": {
                        "networkOSType": "nx-os",
                        "policy": {
                            "policyType": "userDefined",
                        },
                    },
                },
            },
            {
                "interfaceName": "ethernet1/1",
                "interfaceType": "ethernet",
                "configData": {
                    "networkOS": {
                        "networkOSType": "nx-os",
                        "policy": {
                            "policyType": "loopback",
                        },
                    },
                },
            },
        ]
    )

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._fabric_context = SimpleNamespace(
        fabric_name="test_fabric",
        switch_map={"192.0.2.10": "SERIAL-A"},
    )
    requested_paths = []

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "validate_prerequisites",
        lambda self: None,
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return {
            "interfaces": candidates,
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_request",
        fake_request,
    )

    result = instance.query_all(gathered_filters=[])

    returned_policy_types = {item["configData"]["networkOS"]["policy"]["policyType"] for item in result}

    assert returned_policy_types == {
        "loopback",
        "ipfmLoopback",
        "mplsLoopback",
        "iosXeLoopback",
        "iosXeLoopbackShutNoshut",
        "iosXeUnderlayLoopback",
        "iosXeInternalLoopback",
        "csrLoopback",
        "csr1kvLoopback",
    }
    assert len(result) == 9
    assert len(requested_paths) == 1
    assert "filter=interfaceType:loopback" in requested_paths[0]
    assert "policyType" not in requested_paths[0]


def test_loopback_interface_00840(monkeypatch) -> None:
    """Verify responses from separate OR expressions are unioned and deduplicated."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    duplicate = {
        "interfaceName": "loopback101",
        "interfaceType": "loopback",
        "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
    }
    requested_paths = []

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "validate_prerequisites", lambda self: None)
    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_build_gathered_query_plan",
        lambda self, filters: {
            "192.0.2.10": ("SERIAL-A", {"expression-one", "expression-two"}),
        },
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return {"interfaces": [duplicate], "meta": {"counts": {"remaining": 0}}}

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "_request", fake_request)

    result = instance.query_all(gathered_filters=[{"interface_name": "loopback101"}])

    assert len(requested_paths) == 2
    assert result == [{"switchIp": "192.0.2.10", **duplicate}]


def test_loopback_interface_00850(monkeypatch) -> None:
    """Verify Lucene list pagination advances offsets and collects all pages."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    requested_paths = []
    pages = iter(
        [
            {
                "interfaces": [
                    {
                        "interfaceName": "loopback101",
                        "interfaceType": "loopback",
                        "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
                    }
                ],
                "meta": {"counts": {"remaining": "1"}},
            },
            {
                "interfaces": [
                    {
                        "interfaceName": "loopback102",
                        "interfaceType": "loopback",
                        "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
                    }
                ],
                "meta": {"counts": {"remaining": 0}},
            },
        ]
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return next(pages)

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "_request", fake_request)

    result = instance._query_interfaces_with_lucene("SERIAL-A", "interfaceType:loopback")

    assert [item["interfaceName"] for item in result] == ["loopback101", "loopback102"]
    assert "offset=0" in requested_paths[0]
    assert "offset=1" in requested_paths[1]


@pytest.mark.parametrize(
    "first_page_meta",
    [
        {},
        {"counts": {}},
        {"counts": {"remaining": "invalid"}},
    ],
)
def test_loopback_interface_00860(monkeypatch, first_page_meta) -> None:
    """Verify missing or invalid remaining metadata falls back to page size."""

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    requested_paths = []
    full_page = [{"interfaceName": f"loopback{index}"} for index in range(500)]
    pages = iter(
        [
            {
                "interfaces": full_page,
                "meta": first_page_meta,
            },
            {
                "interfaces": [],
                "meta": {"counts": {"remaining": 0}},
            },
        ]
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return next(pages)

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_request",
        fake_request,
    )

    result = instance._query_interfaces_with_lucene(
        "SERIAL-A",
        "interfaceType:loopback",
    )

    assert len(result) == 500
    assert len(requested_paths) == 2
    assert "offset=0" in requested_paths[0]
    assert "offset=500" in requested_paths[1]


def test_loopback_interface_00870(monkeypatch) -> None:
    """
    # Summary

    Verify a gathered query is allowed to read loopback interfaces while the
    fabric is in deployment freeze mode, while mutation states remain blocked.

    ## Test

    - Configure the orchestrator with `state: gathered`
    - Model the fabric context so read validation succeeds during deployment
      freeze and mutation validation rejects the operation
    - Verify the gathered workflow performs the interface GET
    - Change the state to `merged`
    - Verify mutation prerequisite validation rejects deployment freeze

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    - NDBaseOrchestrator.is_read_only_operation
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(
        ResponseGenerator(responses()),
        state="gathered",
    )
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    read_checks = []
    requested_paths = []

    def validate_for_read():
        read_checks.append(True)

    def validate_for_mutation():
        raise RuntimeError("Fabric 'fabric_1' is in deployment freeze mode.")

    instance._fabric_context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map={"192.0.2.10": "SERIAL-A"},
        validate_for_read=validate_for_read,
        validate_for_mutation=validate_for_mutation,
    )

    def fake_request(self, path, verb, **kwargs):
        requested_paths.append(path)
        return {
            "interfaces": [],
            "meta": {"counts": {"remaining": 0}},
        }

    monkeypatch.setattr(
        LoopbackInterfaceOrchestrator,
        "_request",
        fake_request,
    )

    assert instance.query_all(gathered_filters=[]) == []
    assert read_checks == [True]
    assert len(requested_paths) == 1

    rest_send.params["state"] = "merged"

    with pytest.raises(RuntimeError, match="deployment freeze"):
        instance.validate_prerequisites()


# =============================================================================
# Test: mplsLoopback two-request create (issue #595)
# =============================================================================

REMOVE_PATH = "/api/v1/manage/fabrics/fabric_1/interfaceActions/remove"
SWITCH_A = "FDO12345ABC"
SWITCH_B = "FDO12345ABD"


def _remove_body(switch_id: str, *names: str) -> dict:
    """Build the `interfaceActions/remove` body the rollback sends for `names` on `switch_id`."""
    return {"interfaces": [{"interfaceName": name, "switchId": switch_id} for name in names]}


def _mpls_rest_send(method_name: str, suffixes: str, **kwargs) -> RestSend:
    """Build a `RestSend` that replays the fixtures `<method_name><suffix>` for each character of `suffixes`, in order."""

    def responses():
        for suffix in suffixes:
            yield responses_loopback_interface(f"{method_name}{suffix}")

    return _build_rest_send(ResponseGenerator(responses()), **kwargs)


def test_loopback_interface_01000() -> None:
    """
    # Summary

    Verify `create_bulk` creates `mplsLoopback` interfaces in two requests: one placeholder POST for the switch, then one PUT per
    interface, queueing each deploy only after its PUT succeeds.

    ## Test

    - Two `mplsLoopback` models on one switch
    - Requests: switches list, one POST (both placeholders), PUT loopback30, PUT loopback31
    - The last request is the PUT for loopback31 and carries `policyType: mplsLoopback`
    - Both deploys are queued in request order; no remove is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks_on_switch()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.response_count == 4
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces/loopback31"
    assert rest_send.verb == HttpVerbEnum.PUT.value
    assert rest_send.committed_payload["configData"]["networkOS"]["policy"]["policyType"] == "mplsLoopback"
    assert rest_send.committed_payload["switchId"] == SWITCH_A
    assert instance._pending_deploys == [("loopback30", SWITCH_A), ("loopback31", SWITCH_A)]
    assert instance._pending_removes == []


def test_loopback_interface_01010() -> None:
    """
    # Summary

    Verify the placeholder is inert: a plain `loopback` policy with `adminState: false` in the `management` VRF and nothing else, so a
    placeholder that were ever deployed would carry no address and no routing configuration.

    ## Test

    - Build the placeholder for an `mplsLoopback` model that has an `ip`
    - The payload holds only the identity, `policyType: loopback`, `adminState: false` and `vrfInterface: management`; the user's `ip` is
      not copied

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._mpls_placeholder_item()
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    item = instance._mpls_placeholder_item(_build_mpls_loopback_model(interface_name="loopback30"), SWITCH_A)

    assert item.interface_name == "loopback30"
    assert item.payload == {
        "interfaceName": "loopback30",
        "interfaceType": "loopback",
        "switchId": SWITCH_A,
        "configData": {
            "mode": "managed",
            "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "loopback", "adminState": False, "vrfInterface": "management"}},
        },
    }
    assert rest_send.response_count == 0


def test_loopback_interface_01020() -> None:
    """
    # Summary

    Verify a PUT failure part-way through: the interface already converted keeps its queued deploy, every unconverted placeholder is
    removed in one request, and with `deploy` false the failure-path finalizer sends nothing.

    ## Test

    - Three `mplsLoopback` models; placeholder POST accepts all; PUT loopback30 succeeds; PUT loopback31 returns 500
    - One `interfaceActions/remove` is sent for loopback31 and loopback32
    - `RuntimeError` names the removed placeholders and the converted interface
    - `_pending_deploys` holds only loopback30; `_pending_removes` is empty
    - `deploy_accepted_mutations` returns `[]` and sends no request (`deploy` is false)

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - LoopbackInterfaceOrchestrator._roll_back_mpls_placeholders()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcde")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_mpls_loopback_model(interface_name=name) for name in ("loopback30", "loopback31", "loopback32")]

    match = r"Bulk create failed: mplsLoopback create failed on switchId FDO12345ABC: .*"
    match += r"Removed the placeholder loopback\(s\) \['loopback31', 'loopback32'\] created for this request\. "
    match += r"\['loopback30'\] were created as mplsLoopback before the failure; their deploy stays queued\."
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert rest_send.path == REMOVE_PATH
    assert rest_send.committed_payload == _remove_body(SWITCH_A, "loopback31", "loopback32")
    assert instance._pending_deploys == [("loopback30", SWITCH_A)]
    assert instance._pending_removes == []
    assert rest_send.response_count == 5

    assert instance.deploy_accepted_mutations() == []
    assert rest_send.response_count == 5


def test_loopback_interface_01030() -> None:
    """
    # Summary

    Verify a failed rollback is reported, not hidden: the error names the placeholder left behind and tells the user how to remove it.

    ## Test

    - One `mplsLoopback` model; placeholder POST accepted; PUT returns 500; the remove returns 500
    - `RuntimeError` says the placeholder could not be removed and remains staged
    - Nothing is queued for deploy or remove

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._remove_placeholders()
    - LoopbackInterfaceOrchestrator._roll_back_mpls_placeholders()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    match = r"Could not remove the placeholder loopback\(s\) \['loopback30'\] \(.*\); they remain staged "
    match += r"\(as plain loopbacks, or as mplsLoopback where the failed PUT was applied\)\. Remove them with state: deleted\."
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.committed_payload == _remove_body(SWITCH_A, "loopback30")
    assert instance._pending_deploys == []
    assert instance._pending_removes == []


def test_loopback_interface_01040() -> None:
    """
    # Summary

    Verify a mixed 207 on the rollback is read per item: the error separates the placeholder the controller removed from the one it
    did not.

    ## Test

    - Two `mplsLoopback` models; placeholder POST accepts both; PUT loopback30 returns 500
    - The remove returns 207: loopback30 `success`, loopback31 `failed`
    - `RuntimeError` reports loopback30 as removed and loopback31 as left behind

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._remove_placeholders()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_pairs()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    match = r"Removed the placeholder loopback\(s\) \['loopback30'\] created for this request\. "
    match += r"Could not remove the placeholder loopback\(s\) \['loopback31'\]"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert instance._pending_deploys == []


def test_loopback_interface_01050() -> None:
    """
    # Summary

    Verify `_remove_placeholders` does not reconcile against a stale response: when the sender raises before any response is recorded,
    `response_current` still holds the previous remove's all-success 207, and that must not be read as this request's result
    (issue #554 freshness requirement).

    ## Test

    - First call removes loopback30; the remove returns an all-success 207; nothing is left behind
    - The sender is set to raise `ValueError` from `commit`
    - Second call for the same name reports loopback30 as left behind and returns the error; still exactly one response was recorded

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._remove_placeholders()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "a")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        left_behind, error = instance._remove_placeholders(SWITCH_A, ["loopback30"])
    assert left_behind == []
    assert error is None
    assert rest_send.return_code == 207

    rest_send.sender.raise_method = "commit"
    rest_send.sender.raise_exception = ValueError("simulated transport failure")

    left_behind, error = instance._remove_placeholders(SWITCH_A, ["loopback30"])

    assert left_behind == ["loopback30"]
    assert isinstance(error, Exception)
    assert rest_send.response_count == 1


def test_loopback_interface_01060() -> None:
    """
    # Summary

    Verify a mixed 207 on the placeholder POST: no PUT is sent, the accepted placeholder is removed, and nothing is queued.

    ## Test

    - Two `mplsLoopback` models; placeholder POST returns 207: loopback30 `success`, loopback31 `failed`
    - Requests: switches list, POST, remove (no PUT)
    - The remove names only loopback30
    - Nothing is queued for deploy

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks_on_switch()
    - NDBaseInterfaceOrchestrator._send_bulk_create_group()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    match = r"mplsLoopback create failed on switchId FDO12345ABC: .*Removed the placeholder loopback\(s\) \['loopback30'\]"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert rest_send.response_count == 3
    assert rest_send.committed_payload == _remove_body(SWITCH_A, "loopback30")
    assert instance._pending_deploys == []


def test_loopback_interface_01070() -> None:
    """
    # Summary

    Verify nothing is removed when the placeholder POST created nothing: the rollback may only remove interfaces this request created,
    never an interface that already existed under the same name.

    ## Test

    - Two `mplsLoopback` models; placeholder POST returns 207 with both items `failed`
    - Requests: switches list and the POST only; no remove is sent
    - `RuntimeError` is raised and claims no removed placeholder
    - Nothing is queued

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks_on_switch()
    - LoopbackInterfaceOrchestrator._remove_placeholders()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "ab")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    with pytest.raises(RuntimeError, match=r"mplsLoopback create failed on switchId FDO12345ABC") as exc_info:
        instance.create_bulk(models)

    assert "Removed the placeholder" not in str(exc_info.value)
    assert "Could not remove" not in str(exc_info.value)
    assert rest_send.response_count == 2
    assert instance._pending_deploys == []
    assert instance._pending_removes == []


def test_loopback_interface_01080() -> None:
    """
    # Summary

    Verify the flat-500 partial commit (ND 4.2.1) is rolled back too: a placeholder the failed POST still created is found by the
    inventory re-read and removed.

    ## Test

    - The switch inventory is cached first (loopback10 only)
    - Two `mplsLoopback` models; placeholder POST returns a flat 500
    - The inventory re-read shows loopback30 now exists and loopback31 does not
    - One remove is sent for loopback30 only
    - The switch inventory cache and the state snapshot are both dropped by the rollback

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks_on_switch()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcde")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._switch_interfaces(SWITCH_A)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    match = r"Removed the placeholder loopback\(s\) \['loopback30'\] created for this request\."
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)

    assert rest_send.committed_payload == _remove_body(SWITCH_A, "loopback30")
    assert instance._pending_deploys == []
    assert SWITCH_A not in instance._switch_interfaces_cache
    assert not instance.state_snapshot.has_switch(SWITCH_A)


def test_loopback_interface_01085() -> None:
    """
    # Summary

    Verify the rollback only removes what carries the placeholder signature: after a flat 500, an interface the inventory re-read shows
    under a submitted name but which another actor created (`adminState` true, has an `ip`) is never removed.

    ## Test

    - The switch inventory is cached first (loopback10 only)
    - Two `mplsLoopback` models; placeholder POST returns a flat 500
    - The inventory re-read shows loopback30 with `adminState: true` and an `ip`
    - `RuntimeError` is raised without a `Removed the placeholder` sentence, and no remove request is sent
    - Nothing is queued for deploy

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks_on_switch()
    - LoopbackInterfaceOrchestrator._is_mpls_placeholder()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance._switch_interfaces(SWITCH_A)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    with pytest.raises(RuntimeError) as exc_info:
        instance.create_bulk(models)

    assert "Removed the placeholder" not in str(exc_info.value)
    assert "Could not remove" not in str(exc_info.value)
    assert rest_send.response_count == 4
    assert instance._pending_deploys == []


def test_loopback_interface_01090() -> None:
    """
    # Summary

    Verify a task mixing plain `loopback` and `mplsLoopback` on one switch still sends one POST per group and handles the plain group
    first.

    ## Test

    - Models in input order: loopback10 (plain), loopback30 (mpls), loopback11 (plain)
    - Requests: switches list, plain POST (loopback10 and loopback11), placeholder POST (loopback30), PUT loopback30
    - Deploy order is loopback10, loopback11, loopback30: the plain group was queued before the mpls conversion finished

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_loopback_model(interface_name="loopback10"),
        _build_mpls_loopback_model(interface_name="loopback30"),
        _build_loopback_model(interface_name="loopback11"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.response_count == 4
    assert instance._pending_deploys == [("loopback10", SWITCH_A), ("loopback11", SWITCH_A), ("loopback30", SWITCH_A)]


def test_loopback_interface_01100() -> None:
    """
    # Summary

    Verify the single-item `create` sends an `mplsLoopback` through the same two-request sequence.

    ## Test

    - `create` is called with one `mplsLoopback` model
    - Requests: switches list, placeholder POST, PUT
    - The deploy is queued once

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.create(_build_mpls_loopback_model(interface_name="loopback30"))

    assert rest_send.response_count == 3
    assert rest_send.verb == HttpVerbEnum.PUT.value
    assert instance._pending_deploys == [("loopback30", SWITCH_A)]


def test_loopback_interface_01110() -> None:
    """
    # Summary

    Verify a failure on the second switch leaves the first switch alone: its converted interface keeps its queued deploy and the
    rollback names only the second switch.

    ## Test

    - One `mplsLoopback` model per switch (A then B), both named loopback30
    - Switch A: placeholder POST and PUT succeed
    - Switch B: placeholder POST succeeds, PUT returns 500, the remove succeeds
    - The remove body names loopback30 on switch B only
    - `_pending_deploys` holds loopback30 on switch A only

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._create_mpls_loopbacks()
    - LoopbackInterfaceOrchestrator._roll_back_mpls_placeholders()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcdef")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_mpls_loopback_model(switch_ip="192.168.12.151", interface_name="loopback30"),
        _build_mpls_loopback_model(switch_ip="192.168.12.152", interface_name="loopback30"),
    ]

    with pytest.raises(RuntimeError, match=r"mplsLoopback create failed on switchId FDO12345ABD"):
        instance.create_bulk(models)

    assert rest_send.committed_payload == _remove_body(SWITCH_B, "loopback30")
    assert instance._pending_deploys == [("loopback30", SWITCH_A)]


def test_loopback_interface_01120() -> None:
    """
    # Summary

    Verify the failure-path finalizer cannot ship a placeholder: after a failed conversion with `deploy` true it deploys only the
    interface that was converted.

    ## Test

    - Two `mplsLoopback` models; PUT loopback30 succeeds; PUT loopback31 returns 500; loopback31 is removed
    - `deploy_accepted_mutations` sends one `interfaceActions/deploy` naming loopback30 only

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcdef")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    with pytest.raises(RuntimeError, match=r"Bulk create failed"):
        instance.create_bulk(models)

    with does_not_raise():
        deployed = instance.deploy_accepted_mutations()

    assert deployed == [("loopback30", SWITCH_A)]
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send.committed_payload == {"interfaces": [{"interfaceName": "loopback30", "switchId": SWITCH_A}]}


@pytest.mark.parametrize(
    "fixture_number,suffixes,interface_count,confirmed,uncertain,phase_results,wrong_cleanup_switch",
    [
        pytest.param(
            "01000",
            "abcd",
            2,
            [30, 31],
            [],
            {
                30: {"placeholder": "succeeded", "conversion": "succeeded"},
                31: {"placeholder": "succeeded", "conversion": "succeeded"},
            },
            False,
            id="conversions-succeed",
        ),
        pytest.param(
            "01020",
            "abcde",
            3,
            [30],
            [],
            {
                30: {"placeholder": "succeeded", "conversion": "succeeded"},
                31: {"placeholder": "succeeded", "conversion": "unknown", "cleanup": "succeeded"},
                32: {"placeholder": "succeeded", "conversion": "not_attempted", "cleanup": "succeeded"},
            },
            False,
            id="conversion-fails-cleanup-confirmed",
        ),
        pytest.param(
            "01020",
            "abcde",
            3,
            [30],
            [31],
            {
                30: {"placeholder": "succeeded", "conversion": "succeeded"},
                31: {"placeholder": "succeeded", "conversion": "unknown", "cleanup": "unknown"},
                32: {"placeholder": "succeeded", "conversion": "not_attempted", "cleanup": "succeeded"},
            },
            True,
            id="receipt-from-wrong-switch-does-not-prove-cleanup",
        ),
        pytest.param(
            "01040",
            "abcd",
            2,
            [],
            [31],
            {
                30: {"placeholder": "succeeded", "conversion": "unknown", "cleanup": "succeeded"},
                31: {"placeholder": "succeeded", "conversion": "not_attempted", "cleanup": "failed"},
            },
            False,
            id="partial-cleanup-keeps-snapshot-unknown",
        ),
        pytest.param(
            "01060",
            "abc",
            2,
            [],
            [],
            {30: {"placeholder": "succeeded", "cleanup": "succeeded"}, 31: {"placeholder": "failed"}},
            False,
            id="partial-placeholder-creation-rolled-back",
        ),
    ],
)
def test_state_machine_reconciles_mpls_create_and_rollback(
    monkeypatch, fixture_number, suffixes, interface_count, confirmed, uncertain, phase_results, wrong_cleanup_switch
) -> None:
    """Fold the existing MPLS requests into confirmed state, with no extra read or deploy."""
    rest_send = _mpls_rest_send(f"test_loopback_interface_{fixture_number}", suffixes, state="merged")
    if wrong_cleanup_switch:
        responses = [responses_loopback_interface(f"test_loopback_interface_{fixture_number}{suffix}") for suffix in suffixes]
        last = responses[-1]
        first_row, second_row = last["DATA"]["results"]
        responses[-1] = {**last, "DATA": {"results": [{**first_row, "switchId": SWITCH_B}, second_row]}}
        rest_send.sender.gen = ResponseGenerator(iter(responses))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "query_all", lambda _instance: [])
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight_create", lambda _instance, _items: None)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight", lambda _instance, _items: None)
    models = [_build_mpls_loopback_model(interface_name=f"loopback{number}") for number in range(30, 30 + interface_count)]
    module = MockAnsibleModule()
    module.params = {"state": "merged", "config": [model.to_config() for model in models]}
    machine = NDStateMachine(module=module, model_orchestrator=instance, defer_interface_mutation_outcomes=True)

    if fixture_number == "01000":
        machine.manage_state()
    else:
        with pytest.raises(NDStateMachineError, match="mplsLoopback create failed") as exc_info:
            machine.manage_state()
        if wrong_cleanup_switch:
            assert "Removed the placeholder loopback(s) ['loopback32']" in str(exc_info.value)
            assert "Could not confirm removal of the placeholder loopback(s) ['loopback31']" in str(exc_info.value)
    machine.finalize_mutation_outcomes()

    output = machine.output.format()
    expected_names = [f"loopback{number}" for number in confirmed]
    assert output["changed"] is bool(confirmed or uncertain)
    assert [item.interface_name for item in machine.sent] == expected_names
    assert instance.pending_deploys == tuple((name, SWITCH_A) for name in expected_names)
    assert rest_send.response_count == len(suffixes)
    assert output["unknown_identifiers"] == [("192.168.12.151", f"loopback{number}") for number in uncertain]
    if uncertain:
        assert output["after_status"] == "unknown"
        assert "after" not in output and "diff" not in output
        for item in output["action_results"]:
            if item["identifier"] in output["unknown_identifiers"]:
                assert item["effect_confirmed"] is True
                assert item["after_known"] is False
    else:
        assert [group["interface_name"] for group in output["after"]] == expected_names
    assert {
        int(record["identifier"][1].removeprefix("loopback")): {item["phase"]: item["outcome"] for item in record["correlation"]}
        for record in output["action_results"]
    } == phase_results


@pytest.mark.parametrize("ambiguous_ack", ["missing", "wrong_switch", "duplicate"])
def test_state_machine_does_not_convert_or_remove_unconfirmed_mpls_placeholders(monkeypatch, ambiguous_ack) -> None:
    """A successful aggregate 207 must acknowledge each requested identity before conversion."""
    switches, placeholder_post, cleanup = [responses_loopback_interface(f"test_loopback_interface_01060{suffix}") for suffix in "abc"]
    accepted, second_row = placeholder_post["DATA"]["results"]
    second_row = {**second_row, "status": "success"}
    rows = [accepted]
    if ambiguous_ack == "wrong_switch":
        rows.append({**second_row, "switchId": SWITCH_B})
    if ambiguous_ack == "duplicate":
        rows.extend((second_row, second_row))
    placeholder_post = {**placeholder_post, "DATA": {"results": rows}}
    rest_send = _build_rest_send(ResponseGenerator(iter([switches, placeholder_post, cleanup])), state="merged")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "query_all", lambda _instance: [])
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight_create", lambda _instance, _items: None)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight", lambda _instance, _items: None)
    models = [_build_mpls_loopback_model(interface_name=f"loopback{number}") for number in (30, 31)]
    module = MockAnsibleModule()
    module.params = {"state": "merged", "config": [model.to_config() for model in models]}
    machine = NDStateMachine(module=module, model_orchestrator=instance, defer_interface_mutation_outcomes=True)

    with pytest.raises(NDStateMachineError, match="Placeholder create did not report an exact success for each loopback"):
        machine.manage_state()
    machine.finalize_mutation_outcomes()

    output = machine.output.format()
    assert rest_send.response_count == 3
    assert rest_send.path == REMOVE_PATH
    assert rest_send.committed_payload == _remove_body(SWITCH_A, "loopback30")
    assert instance.pending_deploys == ()
    assert not machine.sent
    assert output["changed"] is False
    assert output["after_status"] == "unknown"
    assert "after" not in output and "diff" not in output
    assert output["unknown_identifiers"] == [("192.168.12.151", "loopback31")]
    accepted, unknown = output["action_results"]
    assert accepted["correlation"] == [{"phase": "placeholder", "outcome": "succeeded"}, {"phase": "cleanup", "outcome": "succeeded"}]
    assert unknown["correlation"] == [{"phase": "placeholder", "outcome": "unknown"}]
    assert unknown["effect_confirmed"] is False


# =============================================================================
# Test: Tracked plain Loopback create acknowledgements
# =============================================================================


@pytest.mark.parametrize(
    "receipt_rows, expected_outcome, expected_known, retry_first_group",
    [
        pytest.param([], "unknown", False, False, id="missing"),
        pytest.param([{"name": "loopback31", "switchId": SWITCH_B, "status": "success"}], "unknown", False, False, id="wrong-switch"),
        pytest.param([{"name": "loopback31", "status": "success"}] * 2, "unknown", False, False, id="duplicate"),
        pytest.param([{"name": "loopback31", "status": "failed"}], "failed", True, False, id="rejected"),
        pytest.param([{"name": "loopback31", "status": "failed"}], "failed", True, True, id="rejected-after-other-group-retry"),
        pytest.param(
            [{"name": "Loopback31", "status": "success"}, {"name": "loopback99", "status": "success"}],
            "succeeded",
            False,
            False,
            id="foreign-extra",
        ),
    ],
)
def test_tracked_create_keeps_only_exact_acknowledgements(monkeypatch, receipt_rows, expected_outcome, expected_known, retry_first_group) -> None:
    """An incomplete create preserves proven changes and leaves later requests unattempted."""
    switches = responses_loopback_interface("test_loopback_interface_01000a")
    switches["DATA"]["switches"].append({"fabricManagementIp": "192.168.12.152", "switchId": SWITCH_B})
    create_response = responses_loopback_interface("test_loopback_interface_01000b")
    first_group = {
        **create_response,
        "REQUEST_PATH": create_response["REQUEST_PATH"].replace(SWITCH_A, SWITCH_B),
        "DATA": {"results": [{"name": "loopback30", "status": "success"}]},
    }
    second_group = {**create_response, "DATA": {"results": [{"name": "Loopback30", "status": "success"}, *receipt_rows]}}
    responses = [switches]
    if retry_first_group:
        responses.append({**first_group, "RETURN_CODE": 503, "MESSAGE": "Service Unavailable", "DATA": {}})
    responses.extend((first_group, second_group))
    rest_send = _build_rest_send(ResponseGenerator(iter(responses)), state="merged")
    rest_send.timeout = 10
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "query_all", lambda _instance: [])
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight_create", lambda _instance, _items: None)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight", lambda _instance, _items: None)
    models = [
        _build_loopback_model(switch_ip="192.168.12.152", interface_name="loopback30"),
        _build_loopback_model(interface_name="loopback30"),
        _build_loopback_model(interface_name="loopback31"),
        _build_ipfm_loopback_model(),
    ]
    module = MockAnsibleModule()
    module.params = {"state": "merged", "config": [model.to_config() for model in models]}
    machine = NDStateMachine(module=module, model_orchestrator=instance, defer_interface_mutation_outcomes=True)

    with pytest.raises(NDStateMachineError, match="Bulk create failed"):
        machine.manage_state()
    machine.finalize_mutation_outcomes()

    output = machine.output.format()
    expected_pending = [("loopback30", SWITCH_B), ("loopback30", SWITCH_A)]
    if expected_outcome == "succeeded":
        expected_pending.append(("loopback31", SWITCH_A))
    assert rest_send.response_count == 3
    assert [attempt.return_code for attempt in machine.journal.checkpoints[0].attempts] == ([503, 207, 207] if retry_first_group else [207, 207])
    assert instance.pending_deploys == tuple(expected_pending)
    assert [item.interface_name for item in machine.sent] == [name for name, _switch_id in expected_pending]
    assert output["changed"] is True
    assert output["after_status"] == ("confirmed" if expected_known else "unknown")
    assert ("after" in output) is expected_known
    if not expected_known:
        assert "diff" not in output
    assert [result["outcome"] for result in output["action_results"]] == ["succeeded", "succeeded", expected_outcome, "not_attempted"]


@pytest.mark.parametrize(
    "first_modified, retry_response, changed",
    [
        pytest.param({}, None, True, id="later-no-op"),
        pytest.param({"modified": "false"}, None, False, id="all-no-op"),
        pytest.param({}, {}, True, id="later-ambiguous-retry"),
        pytest.param({"modified": "false"}, {"modified": "true"}, True, id="retry-confirmed-change"),
    ],
)
def test_staged_create_keeps_change_evidence_per_group(monkeypatch, first_modified, retry_response, changed) -> None:
    """A group reporting no change cannot erase evidence from other groups or attempts."""
    switches = responses_loopback_interface("test_loopback_interface_01000a")
    switches["DATA"]["switches"].append({"fabricManagementIp": "192.168.12.152", "switchId": SWITCH_B})
    receipt = {
        **responses_loopback_interface("test_loopback_interface_01000b"),
        "DATA": {"results": [{"name": "loopback30", "status": "success"}]},
    }
    second_group = {**receipt, "REQUEST_PATH": receipt["REQUEST_PATH"].replace(SWITCH_A, SWITCH_B)}
    responses = [switches, {**receipt, **first_modified}]
    if retry_response is not None:
        responses.append({**second_group, "RETURN_CODE": 503, "MESSAGE": "Service Unavailable", "DATA": {}, **retry_response})
    responses.append({**second_group, "modified": "false"})

    rest_send = _build_rest_send(ResponseGenerator(iter(responses)), state="merged")
    rest_send.timeout = 10
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send, deploy=False)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "query_all", lambda _instance: [])
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight_create", lambda _instance, _items: None)
    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "preflight", lambda _instance, _items: None)
    models = [_build_loopback_model(switch_ip=f"192.168.12.{octet}", interface_name="loopback30") for octet in (151, 152)]
    module = MockAnsibleModule()
    module.params = {"state": "merged", "config": [model.to_config() for model in models]}
    machine = NDStateMachine(module=module, model_orchestrator=instance, defer_interface_mutation_outcomes=True)

    machine.manage_state()
    machine.finalize_mutation_outcomes()

    output = machine.output.format()
    first_changed = not first_modified
    unknown = retry_response is not None
    assert output["changed"] is changed
    assert output["may_have_changed"] is unknown
    assert output["unknown_identifiers"] == ([models[1].get_identifier_value()] if unknown else [])
    assert output["after_status"] == ("unknown" if unknown else "confirmed")
    assert [model.get_identifier_value() for model in machine.sent] == ([models[0].get_identifier_value()] if first_changed else [])
    assert [row["effect_confirmed"] for row in output["action_results"]] == [first_changed, False]
    if unknown:
        assert "after" not in output and "diff" not in output
    else:
        assert [row["switch_ip"] for row in output["after"]] == ([models[0].switch_ip] if first_changed else [])


# =============================================================================
# Test: MPLS Handoff preflight (issue #595)
# =============================================================================

HANDOFF_OFF = (
    r"MPLS Handoff is disabled on fabric 'fabric_1'; mplsLoopback requires it for loopback30 \(192\.168\.12\.151\)\. "
    r"Enable mpls_handoff with the fabric's nd_manage_fabric_\* module and retry\. No changes were made\."
)


def test_loopback_interface_00900() -> None:
    """
    # Summary

    Verify the handoff preflight refuses a new `mplsLoopback` when MPLS Handoff is disabled, in check mode too, naming the interface
    and the fix.

    ## Test

    - Check mode is on
    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - Fabric details report `management.mplsHandoff: false`
    - `RuntimeError` names the fabric, the interface, its switch IP, and the owning module

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    rest_send.check_mode = True
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=HANDOFF_OFF):
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3


def test_loopback_interface_00910() -> None:
    """
    # Summary

    Verify the handoff preflight passes when MPLS Handoff is enabled.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - Fabric details report `management.mplsHandoff: true`
    - No exception
    - Three requests were sent: switches list, switch inventory, fabric details

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3


def test_loopback_interface_00920() -> None:
    """
    # Summary

    Verify the handoff preflight gives no verdict when the fabric body has no `mplsHandoff` key: with no evidence the check is skipped
    and ND answers the write.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - Fabric details `management` carries no `mplsHandoff` key
    - No exception
    - Three requests were sent: switches list, switch inventory, fabric details

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3


def test_loopback_interface_00930() -> None:
    """
    # Summary

    Verify the handoff preflight costs no fabric details request when every proposed `mplsLoopback` already is one on the controller.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and the switch inventory already shows it as `mplsLoopback`
    - Requests: switches list and the switch inventory only (a third request would exhaust the fixtures and fail)
    - No exception

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "ab")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 2


def test_loopback_interface_00940() -> None:
    """
    # Summary

    Verify the handoff preflight also covers a policy-type transition: an existing plain `loopback` proposed as `mplsLoopback`. The
    request is built with `state: replaced`, the state under which the transition is possible.

    ## Test

    - `state` is `replaced`
    - loopback30 (`mplsLoopback`) is proposed; the switch inventory shows it as a plain `loopback`
    - Fabric details report `management.mplsHandoff: false`
    - `RuntimeError` names the interface

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc", state="replaced")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=HANDOFF_OFF):
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])


def test_loopback_interface_00945() -> None:
    """
    # Summary

    Verify `state: merged` leaves a policy-type change to the merge guard: an existing plain `loopback` proposed as `mplsLoopback` does
    not trip the handoff check, because `merged` never changes an existing interface's policy type.

    ## Test

    - `state` is `merged`
    - loopback30 (`mplsLoopback`) is proposed; the switch inventory shows it as a plain `loopback`
    - No exception
    - Two requests were sent: switches list and switch inventory (no fabric details GET)

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "ab", state="merged")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 2


def test_loopback_interface_00950() -> None:
    """
    # Summary

    Verify the handoff preflight sends nothing when no `mplsLoopback` is proposed.

    ## Test

    - Only a plain `loopback` model and an identifier-only model are proposed
    - No request is sent and no exception is raised

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_loopback_model(interface_name="loopback10"), _build_loopback_model(interface_name="loopback11", include_config=False)]

    with does_not_raise():
        instance._check_mpls_handoff(models)

    assert rest_send.response_count == 0


def test_loopback_interface_00960() -> None:
    """
    # Summary

    Verify `preflight` reaches the handoff check through `preflight_safety`, in check mode, which is how `NDStateMachine` reaches it
    before any mutation. The refusal comes before the capability preflight, so the `capableSwitches` request is never sent.

    ## Test

    - Check mode is on
    - Requests: switches list, switch inventory, fabric details (`mplsHandoff: false`)
    - `RuntimeError` is the handoff message; no `capableSwitches` request follows

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.preflight_safety()
    - NDBaseInterfaceOrchestrator.preflight()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    rest_send.check_mode = True
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=HANDOFF_OFF):
        instance.preflight([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1"


def test_loopback_interface_00961() -> None:
    """
    # Summary

    Verify `preflight_safety` alone refuses a new `mplsLoopback` while MPLS Handoff is disabled, in check mode and without any write. This
    is the hook the `nd_interfaces_workflow` planner calls for its check-mode plan, so a dry run through the planner refuses what a normal
    run refuses (PR #596 review).

    ## Test

    - Check mode is on; `state` is `merged`
    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - Requests: switches list, switch inventory, fabric details (`mplsHandoff: false`); all GET
    - `RuntimeError` is the handoff message

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.preflight_safety()
    - NDBaseInterfaceOrchestrator.preflight_safety()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc", state="merged")
    rest_send.check_mode = True
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=HANDOFF_OFF):
        instance.preflight_safety([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1"


def test_loopback_interface_00962() -> None:
    """
    # Summary

    Verify `preflight_safety` refuses a `replaced` conversion of an existing plain `loopback` to `mplsLoopback` while MPLS Handoff is
    disabled, in check mode and without any write.

    ## Test

    - Check mode is on; `state` is `replaced`
    - loopback30 (`mplsLoopback`) is proposed; the switch inventory shows it as a plain `loopback`
    - Requests: switches list, switch inventory, fabric details (`mplsHandoff: false`); all GET
    - `RuntimeError` is the handoff message

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.preflight_safety()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc", state="replaced")
    rest_send.check_mode = True
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=HANDOFF_OFF):
        instance.preflight_safety([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1"


def test_loopback_interface_00963() -> None:
    """
    # Summary

    Verify `preflight_safety` passes for an `mplsLoopback` that already is one on the controller, without a fabric details request, so an
    unchanged interface keeps its no-op behavior under the shared hook.

    ## Test

    - Check mode is on; `state` is `merged`
    - loopback30 (`mplsLoopback`) is proposed and the switch inventory shows it as `mplsLoopback`
    - Requests: switches list, switch inventory; no fabric details GET
    - No exception

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.preflight_safety()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "ab", state="merged")
    rest_send.check_mode = True
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.preflight_safety([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 2
    assert rest_send.path.startswith("/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces")


def test_loopback_interface_00970() -> None:
    """
    # Summary

    Verify a failed fabric details request fails the preflight instead of silently skipping the check.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - The fabric details GET returns 500
    - `RuntimeError` names the failed request

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=r"GET /api/v1/manage/fabrics/fabric_1 failed"):
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])


def test_loopback_interface_00921() -> None:
    """
    # Summary

    Verify the handoff preflight gives no verdict when the fabric details request returns 404, so `fabric_details` is `None`.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - The fabric details GET returns 404
    - No exception
    - Three requests were sent: switches list, switch inventory, fabric details

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3


def test_loopback_interface_00922() -> None:
    """
    # Summary

    Verify the handoff preflight gives no verdict when the fabric body's `management` is not a dict.

    ## Test

    - loopback30 (`mplsLoopback`) is proposed and absent from the switch inventory
    - Fabric details carry `"management": "unexpected"`
    - No exception
    - Three requests were sent: switches list, switch inventory, fabric details

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator._check_mpls_handoff()
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abc")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance._check_mpls_handoff([_build_mpls_loopback_model(interface_name="loopback30")])

    assert rest_send.response_count == 3


def test_loopback_interface_01130(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify the request bodies of the whole two-request create. The file-backed `Sender` ignores what is sent, so this records the
    `_request` calls and checks the placeholder POST never carries the `mplsLoopback` policy while each PUT does.

    ## Test

    - Two `mplsLoopback` models on one switch; `_request` is wrapped at class level to record `(verb, path, data)`
    - Write request 1 is one POST to the switch's interfaces path with two items, each carrying exactly the placeholder policy
    - Write requests 2 and 3 are PUTs for loopback30 and loopback31 with `policyType: mplsLoopback`, the `dciRoutingTag` default, no
      `vrfInterface`, and `switchId`

    ## Classes and Methods

    - LoopbackInterfaceOrchestrator.create_bulk()
    - LoopbackInterfaceOrchestrator._mpls_placeholder_item()
    - MplsLoopbackPolicyModel.payload_defaults
    """
    method_name = inspect.stack()[0][3]
    rest_send = _mpls_rest_send(method_name, "abcd")
    instance = LoopbackInterfaceOrchestrator(rest_send=rest_send)
    recorded: list[tuple[str, str, dict | None]] = []
    original_request = LoopbackInterfaceOrchestrator._request

    def _recording_request(self, *args, **kwargs):
        recorded.append((str(kwargs["verb"].value), kwargs["path"], kwargs.get("data")))
        return original_request(self, *args, **kwargs)

    monkeypatch.setattr(LoopbackInterfaceOrchestrator, "_request", _recording_request)
    models = [_build_mpls_loopback_model(interface_name="loopback30"), _build_mpls_loopback_model(interface_name="loopback31")]

    with does_not_raise():
        instance.create_bulk(models)

    writes = [request for request in recorded if request[0] != "GET"]
    assert len(writes) == 3
    base = "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces"
    verb, path, data = writes[0]
    assert (verb, path) == ("POST", base)
    assert len(data["interfaces"]) == 2
    for item in data["interfaces"]:
        assert item["configData"]["networkOS"]["policy"] == {"policyType": "loopback", "adminState": False, "vrfInterface": "management"}
    for write, name in zip(writes[1:], ["loopback30", "loopback31"]):
        verb, path, data = write
        policy = data["configData"]["networkOS"]["policy"]
        assert (verb, path) == ("PUT", f"{base}/{name}")
        assert policy["policyType"] == "mplsLoopback"
        assert policy["dciRoutingTag"] == "MPLS_UNDERLAY"
        assert "vrfInterface" not in policy
        assert data["switchId"] == SWITCH_A
