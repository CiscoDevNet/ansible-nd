# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `NDBaseInterfaceOrchestrator`.

Verifies the shared interface-orchestrator infrastructure: lazy `FabricContext`, switch IP-to-serial
resolution, fabric pre-flight validation, capability-preflight gating, endpoint configuration,
deploy/remove queue de-duplication, and bulk `deploy_pending` / `remove_pending` flush against the
`interfaceActions/deploy` and `interfaceActions/remove` endpoints.

Uses `_StubInterfaceOrchestrator`, a minimal concrete subclass, to satisfy `NDBaseOrchestrator`'s
Pydantic field requirements without coupling these tests to any per-feature orchestrator.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines,unused-argument
# pylint: disable=use-implicit-booleaness-not-comparison

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import inspect
import logging
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import (
    NDEndpointBaseModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.interface_pagination import (
    InterfacePaginationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import (
    EpManageInterfacesGet,
    EpManageInterfacesListGet,
    EpManageInterfacesPost,
    EpManageInterfacesPut,
    EpManageInterfacesRemove,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import (
    FabricContext,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import LoopbackInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import (
    BulkCreateGroupKey,
    BulkCreateItem,
    BulkCreateOutcome,
    NDBaseInterfaceOrchestrator,
    finalize_accepted_intent,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import (
    ResponseHandler,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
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


class _StubInterfaceOrchestrator(NDBaseInterfaceOrchestrator):
    """Minimal concrete subclass used only to instantiate `NDBaseInterfaceOrchestrator` for tests.

    The endpoint values below satisfy `NDBaseOrchestrator`'s Pydantic field requirements; tests in
    this file exercise methods on `NDBaseInterfaceOrchestrator` that do not reference any of them
    (the `interfaceActions/deploy` and `interfaceActions/remove` endpoints used by `deploy_pending`
    and `remove_pending` are instantiated internally by `_deploy_interfaces` / `_remove_interfaces`).
    """

    create_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPost
    update_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPut
    delete_endpoint: type[NDEndpointBaseModel] = NDEndpointBaseModel
    query_one_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesGet
    query_all_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesListGet


class _StubOptedInOrchestrator(_StubInterfaceOrchestrator):
    """Stub that opts in to capability preflight via `interface_type` but omits `interface_mode`.

    Used to verify `validate_switches_capable` raises a clear error for a half-configured subclass.
    """

    interface_type = "loopback"


class _StubCapableOrchestrator(_StubInterfaceOrchestrator):
    """Stub that fully opts in to capability preflight via both `interface_type` and `interface_mode`.

    Used to drive `validate_switches_capable` through the resolution + capability-endpoint code path.
    """

    interface_type = "loopback"
    interface_mode = "managed"


class _StubBulkCreateOrchestrator(_StubInterfaceOrchestrator):
    """Stub with a bulk-create endpoint, used to drive `_post_bulk_create_group` through a real `RestSend`."""

    create_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesPost


def responses_base_interface(key: str):
    """Load fixture data for test_base_interface tests."""
    return load_fixture("test_base_interface")[key]


def _build_rest_send(gen_responses: ResponseGenerator, fabric_name: str = "fabric_1") -> RestSend:
    """Build a `RestSend` wired to a file-based `Sender` and `ResponseHandler`."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    rest_send = RestSend({"check_mode": False, "fabric_name": fabric_name})
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


_SWITCH_IDS = {"192.168.12.151": "FDO12345ABC", "192.168.12.152": "FDO67890DEF"}


def _patch_switch_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve the two lab IPs in `_SWITCH_IDS` without a FabricContext request; any other IP raises like FabricContext does."""

    def _resolve(self, switch_ip: str) -> str:  # pylint: disable=unused-argument
        try:
            return _SWITCH_IDS[switch_ip]
        except KeyError as error:
            raise RuntimeError(f"No switch found with fabricManagementIp '{switch_ip}' in fabric 'fabric_1'.") from error

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", _resolve)


def _loopback_item(interface_name: str, switch_ip: str = "192.168.12.151") -> LoopbackInterfaceModel:
    """Identifier-only loopback model, the shape the state machine hands to the acceptance hooks."""
    return LoopbackInterfaceModel.from_config({"switch_ip": switch_ip, "interface_name": interface_name})


# =============================================================================
# Test: initialization
# =============================================================================


def test_base_interface_00010() -> None:
    """
    # Summary

    Verify `NDBaseInterfaceOrchestrator` initializes with empty queues, `deploy=True`, and no `FabricContext`.

    ## Test

    - `_pending_deploys` and `_pending_removes` start empty
    - `deploy` defaults to False
    - `_fabric_context` is None before first access

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.__init__()
    - NDBaseInterfaceOrchestrator.model_post_init()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    assert instance._pending_deploys == []
    assert instance._pending_removes == []
    assert instance.deploy is False
    assert instance._fabric_context is None


def test_base_interface_00020() -> None:
    """
    # Summary

    Verify `fabric_name` is read from `rest_send.params["fabric_name"]`.

    ## Test

    - `instance.fabric_name` returns the value set on `rest_send.params`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.fabric_name
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, fabric_name="my_fabric")
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    assert instance.fabric_name == "my_fabric"


def test_switch_interfaces_paginates_then_publishes_one_cache() -> None:
    """A short first page with remaining rows is completed before the cache becomes visible."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    calls: list[str] = []
    pages = {
        0: {
            "interfaces": [{"interfaceName": "Ethernet1/1"}],
            "meta": {"counts": {"total": 2, "remaining": 1}},
        },
        1: {
            "interfaces": [{"switchId": "SERIAL1", "interfaceName": "Ethernet1/2"}],
            "meta": {"counts": {"total": 2, "remaining": 0}},
        },
    }

    def request(*, path, verb, not_found_ok=False, **_kwargs):
        assert verb == HttpVerbEnum.GET
        assert not_found_ok is False
        calls.append(path)
        offset = int(parse_qs(urlsplit(path).query)["offset"][0])
        return pages[offset]

    object.__setattr__(instance, "_request", request)

    inventory = instance._switch_interfaces("SERIAL1")

    assert list(inventory) == ["ethernet1/1", "ethernet1/2"]
    assert instance._switch_interfaces("SERIAL1") == inventory
    assert instance._switch_interfaces("SERIAL1") is inventory
    assert instance.state_snapshot.cached_switch("SERIAL1") is not inventory
    assert len(calls) == 2
    for expected_offset, path in enumerate(calls):
        assert "/switches/SERIAL1/interfaces?" in path
        query = parse_qs(urlsplit(path).query)
        assert query["max"] == ["500"]
        assert query["offset"] == [str(expected_offset)]
        assert query["sort"] == ["interfaceName:asc"]


@pytest.mark.parametrize(
    "second_page,match",
    [
        (
            {"interfaces": [{"switchId": "OTHER", "interfaceName": "Ethernet1/2"}]},
            "does not match requested switch",
        ),
        (
            {"interfaces": [{"switchId": "", "interfaceName": "Ethernet1/2"}]},
            "switchId must be a non-empty string",
        ),
        (
            {"interfaces": [{"interfaceName": "ethernet1/1"}]},
            "repeated page|duplicate interface identity",
        ),
        (
            {"interfaces": [], "meta": {"counts": {"total": 3, "remaining": 1}}},
            "total changed|empty page",
        ),
    ],
)
def test_switch_interfaces_never_publishes_an_invalid_second_page(second_page, match: str, monkeypatch) -> None:
    """Identity and metadata failures leave no partially populated switch cache."""

    monkeypatch.setattr(_StubInterfaceOrchestrator, "INTERFACE_INVENTORY_SNAPSHOT_ATTEMPTS", 1)

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    first_page = {
        "interfaces": [{"interfaceName": "Ethernet1/1"}],
        "meta": {"counts": {"total": 2, "remaining": 1}},
    }

    def request(*, path, **_kwargs):
        offset = int(parse_qs(urlsplit(path).query)["offset"][0])
        return first_page if offset == 0 else second_page

    object.__setattr__(instance, "_request", request)

    with pytest.raises(InterfacePaginationError, match=match):
        instance._switch_interfaces("SERIAL1")

    assert not instance.state_snapshot.has_switch("SERIAL1")


def test_switch_interfaces_retries_complete_snapshot_after_identity_mismatch(
    monkeypatch,
) -> None:
    """A transient mixed-switch row restarts at offset zero without publishing it."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    calls: list[int] = []
    sleeps: list[int] = []

    def request(*, path, **_kwargs):
        offset = int(parse_qs(urlsplit(path).query)["offset"][0])
        calls.append(offset)
        if len(calls) == 1:
            return {
                "interfaces": [{"switchId": "OTHER", "interfaceName": "Ethernet1/1"}],
                "meta": {"counts": {"total": 1, "remaining": 0}},
            }
        return {
            "interfaces": [{"switchId": "SERIAL1", "interfaceName": "Ethernet1/1"}],
            "meta": {"counts": {"total": 1, "remaining": 0}},
        }

    object.__setattr__(instance, "_request", request)
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface.sleep",
        sleeps.append,
    )

    inventory = instance._switch_interfaces("SERIAL1")

    assert calls == [0, 0]
    assert sleeps == [2]
    assert inventory["ethernet1/1"]["switchId"] == "SERIAL1"


def test_switch_interfaces_restarts_from_page_zero_after_page_two_mismatch(
    monkeypatch,
) -> None:
    """A mixed-switch row on page two discards page one and restarts the snapshot."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    calls: list[int] = []
    sleeps: list[int] = []

    def request(*, path, **_kwargs):
        offset = int(parse_qs(urlsplit(path).query)["offset"][0])
        calls.append(offset)
        if calls == [0]:
            return {
                "interfaces": [{"switchId": "SERIAL1", "interfaceName": "Ethernet1/1"}],
                "meta": {"counts": {"total": 2, "remaining": 1}},
            }
        if calls == [0, 1]:
            return {
                "interfaces": [{"switchId": "OTHER", "interfaceName": "Ethernet1/2"}],
                "meta": {"counts": {"total": 2, "remaining": 0}},
            }
        if offset == 0:
            return {
                "interfaces": [{"switchId": "SERIAL1", "interfaceName": "Ethernet1/1"}],
                "meta": {"counts": {"total": 2, "remaining": 1}},
            }
        return {
            "interfaces": [{"switchId": "SERIAL1", "interfaceName": "Ethernet1/2"}],
            "meta": {"counts": {"total": 2, "remaining": 0}},
        }

    object.__setattr__(instance, "_request", request)
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface.sleep",
        sleeps.append,
    )

    inventory = instance._switch_interfaces("SERIAL1")

    assert calls == [0, 1, 0, 1]
    assert sleeps == [2]
    assert set(inventory) == {"ethernet1/1", "ethernet1/2"}
    assert {record["switchId"] for record in inventory.values()} == {"SERIAL1"}


def test_switch_interfaces_page_two_transport_failure_publishes_no_cache() -> None:
    """A request failure after page one cannot expose page-one-only inventory."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))

    def request(*, path, **_kwargs):
        offset = int(parse_qs(urlsplit(path).query)["offset"][0])
        if offset:
            raise RuntimeError("page two unavailable")
        return {
            "interfaces": [{"interfaceName": "Ethernet1/1"}],
            "meta": {"counts": {"total": 2, "remaining": 1}},
        }

    object.__setattr__(instance, "_request", request)

    with pytest.raises(RuntimeError, match="page two unavailable"):
        instance._switch_interfaces("SERIAL1")

    assert not instance.state_snapshot.has_switch("SERIAL1")


# =============================================================================
# Test: fabric_context property (lazy)
# =============================================================================


def test_base_interface_00100() -> None:
    """
    # Summary

    Verify `fabric_context` is lazily constructed on first access, cached, and bound to the right `fabric_name`.

    ## Test

    - Before first access, `_fabric_context` is None
    - First access returns a `FabricContext` and stores it
    - Second access returns the same instance (no rebuild)
    - The constructed context's `fabric_name` matches the orchestrator's

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.fabric_context
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    assert instance._fabric_context is None
    first = instance.fabric_context
    second = instance.fabric_context

    assert isinstance(first, FabricContext)
    assert first is second
    assert first.fabric_name == "fabric_1"


# =============================================================================
# Test: _resolve_switch_id
# =============================================================================


def test_base_interface_00200() -> None:
    """
    # Summary

    Verify `_resolve_switch_id` returns the `switchId` for a known management IP via the cached `FabricContext`.

    ## Test

    - Switches-list endpoint returns a switch with `fabricManagementIp=192.168.12.151`
    - `_resolve_switch_id("192.168.12.151")` returns `"FDO12345ABC"`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        switch_id = instance._resolve_switch_id("192.168.12.151")

    assert switch_id == "FDO12345ABC"


def test_base_interface_00210() -> None:
    """
    # Summary

    Verify `_resolve_switch_id` raises `RuntimeError` when the IP is not in the fabric.

    ## Test

    - Switches-list returns a different IP
    - `_resolve_switch_id("192.168.12.151")` raises `RuntimeError` containing the IP and fabric name

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"No switch found with fabricManagementIp '192\.168\.12\.151' in fabric 'fabric_1'"
    with pytest.raises(RuntimeError, match=match):
        instance._resolve_switch_id("192.168.12.151")


# =============================================================================
# Test: validate_prerequisites
# =============================================================================


def test_base_interface_00300() -> None:
    """
    # Summary

    Verify `validate_prerequisites` is a no-op when the fabric exists, is local, and is not frozen.

    ## Test

    - Summary returns 200 with `local: true` and `fabricStatus: default`
    - `validate_prerequisites` does not raise

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.validate_prerequisites()


def test_base_interface_00310() -> None:
    """
    # Summary

    Verify `validate_prerequisites` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - Summary returns 404
    - `validate_prerequisites` raises `RuntimeError` matching `Fabric 'missing_fabric' not found`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses, fabric_name="missing_fabric")
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"Fabric 'missing_fabric' not found"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_prerequisites()


def test_base_interface_00320() -> None:
    """
    # Summary

    Verify `validate_prerequisites` raises `RuntimeError` when the fabric is in deployment freeze mode.

    ## Test

    - Summary returns 200 with `fabricStatus: frozen`
    - `validate_prerequisites` raises `RuntimeError` matching `deployment freeze mode`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_prerequisites()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"Fabric 'fabric_1' is in deployment freeze mode"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_prerequisites()


@pytest.mark.parametrize(
    "state, expected_method",
    [
        ("gathered", "read"),
        ("merged", "mutation"),
        ("replaced", "mutation"),
        ("overridden", "mutation"),
        ("deleted", "mutation"),
    ],
)
def test_base_interface_00330(
    state,
    expected_method,
) -> None:
    """
    Verify only gathered state uses read validation; all write states use
    mutation validation.
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    rest_send.params["state"] = state

    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    fabric_context = SimpleNamespace(
        validate_for_read=Mock(),
        validate_for_mutation=Mock(),
    )
    instance._fabric_context = fabric_context

    instance.validate_prerequisites()

    if expected_method == "read":
        fabric_context.validate_for_read.assert_called_once_with()
        fabric_context.validate_for_mutation.assert_not_called()
    else:
        fabric_context.validate_for_read.assert_not_called()
        fabric_context.validate_for_mutation.assert_called_once_with()


# =============================================================================
# Test: _configure_endpoint
# =============================================================================


def test_base_interface_00400() -> None:
    """
    # Summary

    Verify `_configure_endpoint` sets `fabric_name` and `switch_sn` on an endpoint instance and returns it.

    ## Test

    - Endpoint instance is mutated with the orchestrator's `fabric_name` and the supplied `switch_sn`
    - The returned object is the same instance that was passed in
    - The resulting `path` reflects both values

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._configure_endpoint()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    endpoint = EpManageInterfacesPost()
    configured = instance._configure_endpoint(endpoint, switch_sn="FDO12345ABC")

    assert configured is endpoint
    assert endpoint.fabric_name == "fabric_1"
    assert endpoint.switch_sn == "FDO12345ABC"
    assert endpoint.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO12345ABC/interfaces"


# =============================================================================
# Test: _queue_deploy / _queue_remove
# =============================================================================


def test_base_interface_00500() -> None:
    """
    # Summary

    Verify `_queue_deploy` appends a new `(interface_name, switch_id)` pair.

    ## Test

    - Two distinct pairs are queued
    - `_pending_deploys` contains both, in the order they were queued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._queue_deploy()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    assert instance._pending_deploys == [
        ("loopback10", "FDO12345ABC"),
        ("loopback20", "FDO12345ABD"),
    ]


def test_base_interface_00510() -> None:
    """
    # Summary

    Verify `_queue_deploy` de-duplicates identical pairs (idempotent across repeated queueing).

    ## Test

    - Same pair queued three times
    - `_pending_deploys` contains exactly one entry

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._queue_deploy()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback10", "FDO12345ABC")

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_base_interface_00520() -> None:
    """
    # Summary

    Verify `_queue_remove` appends a new `(interface_name, switch_id)` pair.

    ## Test

    - Two distinct pairs are queued
    - `_pending_removes` contains both, in the order they were queued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._queue_remove()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback20", "FDO12345ABD")

    assert instance._pending_removes == [
        ("loopback10", "FDO12345ABC"),
        ("loopback20", "FDO12345ABD"),
    ]


def test_base_interface_00530() -> None:
    """
    # Summary

    Verify `_queue_remove` de-duplicates identical pairs.

    ## Test

    - Same pair queued three times
    - `_pending_removes` contains exactly one entry

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._queue_remove()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback10", "FDO12345ABC")

    assert instance._pending_removes == [("loopback10", "FDO12345ABC")]


def test_base_interface_00540() -> None:
    """Verify public queue transfer APIs de-duplicate targets and expose immutable views."""

    def responses():
        yield {}

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    targets = [("loopback10", "FDO12345ABC"), ("loopback20", "FDO12345ABD")]

    instance.queue_deploy_targets([*targets, targets[0]])
    instance.queue_remove_targets([*targets, targets[0]])

    assert instance.pending_deploys == tuple(targets)
    assert instance.pending_removes == tuple(targets)


# =============================================================================
# Test: deploy_pending
# =============================================================================


def test_base_interface_00600() -> None:
    """
    # Summary

    Verify `deploy_pending` returns None without making any API call when the queue is empty.

    ## Test

    - Queue is empty
    - `deploy_pending` returns None
    - Response generator is not consumed (no fixture queued)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_pending()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.deploy_pending()

    assert result is None


def test_base_interface_00610() -> None:
    """
    # Summary

    Verify `deploy_pending` returns None when `deploy=False`, even if the queue is non-empty.

    ## Test

    - Queue contains one pair
    - `deploy` set to False
    - `deploy_pending` returns None and does NOT clear the queue (semantically, the work is just deferred)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_pending()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = False
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with does_not_raise():
        result = instance.deploy_pending()

    assert result is None
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_base_interface_00620() -> None:
    """
    # Summary

    Verify `deploy_pending` POSTs to `interfaceActions/deploy` with the queued pairs and clears the queue on success.

    ## Test

    - `deploy` is enabled (it defaults to False)
    - Two pairs are queued
    - POST is issued to `/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy`
    - Request body is `{"interfaces": [{"interfaceName": ..., "switchId": ...}, ...]}` in queue order
    - On success, `_pending_deploys` is cleared

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_pending()
    - NDBaseInterfaceOrchestrator._deploy_interfaces()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    with does_not_raise():
        instance.deploy_pending()

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert body == {
        "interfaces": [
            {"interfaceName": "loopback10", "switchId": "FDO12345ABC"},
            {"interfaceName": "loopback20", "switchId": "FDO12345ABD"},
        ]
    }
    assert instance._pending_deploys == []


def test_base_interface_00630() -> None:
    """
    # Summary

    Verify `deploy_pending` wraps an API failure in `RuntimeError` and does NOT clear the queue.

    ## Test

    - `deploy` is enabled (it defaults to False)
    - One pair queued
    - POST returns 500
    - `RuntimeError` matches `Bulk deploy failed`
    - `_pending_deploys` still contains the original entry (so a retry could pick up where we left off)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_pending()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    match = r"Bulk deploy failed"
    with pytest.raises(RuntimeError, match=match):
        instance.deploy_pending()

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def _deploy_multistatus(data: dict) -> dict:
    """Return one synthetic interface deploy response."""

    return {
        "RETURN_CODE": 207,
        "METHOD": "POST",
        "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy",
        "MESSAGE": "Multi-Status",
        "DATA": data,
    }


def _preview_multistatus(rows: list[dict]) -> dict:
    """Return one synthetic interface preview response."""

    return {
        "RETURN_CODE": 207,
        "METHOD": "POST",
        "REQUEST_PATH": "/api/v1/manage/fabrics/fabric_1/interfaceActions/preview",
        "MESSAGE": "Multi-Status",
        "DATA": {"configurationDiffs": rows},
    }


def _preview_row(
    interface_name: str,
    switch_id: str,
    *,
    status: str = "success",
    pending_lines: int = 0,
) -> dict:
    """Return one converged preview row by default."""

    return {
        "interfaceName": interface_name,
        "switchId": switch_id,
        "status": status,
        "combinedConfigs": [
            {"configType": "running", "lines": 1, "config": "interface test"},
            {
                "configType": "pending",
                "lines": pending_lines,
                "config": "" if pending_lines == 0 else "shutdown",
            },
            {"configType": "expected", "lines": 1, "config": "interface test"},
        ],
    }


def test_reconcile_no_diff_redeploys_pending_intent_on_fresh_retry(monkeypatch) -> None:
    """A fresh deploy:true replay recovers intent accepted by an earlier failed deploy."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=1)])
        yield _deploy_multistatus(
            {
                "results": [
                    {
                        "interfaceName": "loopback10",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                    }
                ]
            }
        )

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.deploy = True
    unchanged = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_no_diff([unchanged]) is True

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]
    instance.deploy_pending()
    assert instance.rest_send.response_count == 2
    assert instance._pending_deploys == []


def test_reconcile_no_diff_skips_redeploy_when_preview_is_converged(
    monkeypatch,
) -> None:
    """An unchanged, already-converged interface remains idempotent under deploy:true."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC")])

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.deploy = True
    unchanged = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_no_diff([unchanged]) is False

    assert instance.rest_send.response_count == 1
    assert instance._pending_deploys == []


@pytest.mark.parametrize("check_mode", [False, True])
def test_reconcile_no_diff_queues_only_pending_preview_identity(monkeypatch, check_mode: bool) -> None:
    """A converged bystander in a mixed preview must not enter the deploy request."""

    def responses():
        yield _preview_multistatus(
            [
                _preview_row("Ethernet1/11", "FDO12345ABC", pending_lines=1),
                _preview_row("Ethernet1/12", "FDO12345ABC"),
            ]
        )

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    targets = [
        SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/11"),
        SimpleNamespace(switch_ip="192.0.2.10", interface_name="Ethernet1/12"),
    ]

    assert instance.reconcile_no_diff(targets) is True
    assert instance._pending_deploys == ([] if check_mode else [("Ethernet1/11", "FDO12345ABC")])


def test_reconcile_no_diff_check_mode_reports_pending_without_queue(monkeypatch) -> None:
    """Dry-run preview reports a required deploy but sends no mutation."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=1)])

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = True
    instance.deploy = True
    unchanged = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_no_diff([unchanged]) is True
    assert instance.rest_send.response_count == 1
    assert instance.rest_send.return_code == 207
    assert instance.rest_send.check_mode is True
    assert instance._pending_deploys == []


def test_reconcile_no_diff_check_mode_reads_converged_preview(monkeypatch) -> None:
    """Dry-run sends the read-only preview POST and remains unchanged when it is converged."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC")])

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = True
    instance.deploy = True
    unchanged = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_no_diff([unchanged]) is False
    assert instance.rest_send.response_count == 1
    assert instance.rest_send.return_code == 207
    assert instance.rest_send.check_mode is True
    assert instance._pending_deploys == []


@pytest.mark.parametrize(
    "rows,error",
    [
        ([_preview_row("loopback10", "FDO12345ABC", status="failed")], "status"),
        ([_preview_row("loopback99", "FDO12345ABC", pending_lines=1)], "identities differ"),
        (
            [
                _preview_row("loopback10", "FDO12345ABC", pending_lines=1),
                _preview_row("loopback10", "FDO12345ABC", pending_lines=1),
            ],
            "duplicate identity",
        ),
        ([_preview_row("loopback10", "FDO12345ABC", pending_lines=-1)], "zero pending"),
    ],
    ids=("failed-status", "unexpected-identity", "duplicate-identity", "invalid-pending-count"),
)
def test_reconcile_no_diff_contradictory_preview_fails_without_deploy(monkeypatch, rows, error) -> None:
    """Contradictory preview evidence fails closed instead of triggering a deploy."""

    def responses():
        yield _preview_multistatus(rows)

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.deploy = True
    unchanged = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    with pytest.raises(RuntimeError, match=error):
        instance.reconcile_no_diff([unchanged])

    assert instance.rest_send.response_count == 1
    assert instance.rest_send.path.endswith("/interfaceActions/preview")
    assert instance._pending_deploys == []


def _seed_shared_inventory(instance, switch_id: str, inventory: dict) -> None:
    """Seed the authoritative snapshot and its orchestrator-local read cache together."""
    snapshot = instance.state_snapshot
    snapshot._interfaces_by_switch[switch_id] = deepcopy(inventory)
    snapshot._original_interfaces_by_switch[switch_id] = deepcopy(inventory)
    snapshot._revisions_by_switch[switch_id] = 1
    instance._switch_interfaces_cache[switch_id] = deepcopy(inventory)
    instance._switch_interfaces_cache_revisions[switch_id] = 1


@pytest.mark.parametrize("check_mode", [False, True])
def test_reconcile_absent_delete_recovers_pending_deploy(monkeypatch, check_mode: bool) -> None:
    """An explicit absent delete remains actionable while preview shows pending CLI."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=1)])

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_absent_deletes([deleted]) is True
    expected_queue = [] if check_mode else [("loopback10", "FDO12345ABC")]
    assert instance._pending_deploys == expected_queue
    assert instance.rest_send.check_mode is check_mode


@pytest.mark.parametrize("check_mode", [False, True])
def test_reconcile_absent_delete_empty_preview_is_idempotent(monkeypatch, check_mode: bool) -> None:
    """A truly absent identity with no preview rows requires no deployment."""

    def responses():
        yield _preview_multistatus([])

    monkeypatch.setattr(
        _StubInterfaceOrchestrator,
        "_resolve_switch_id",
        lambda self, switch_ip: "FDO12345ABC",
    )
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_absent_deletes([deleted]) is False
    assert instance.rest_send.response_count == 1
    assert instance.rest_send.return_code == 207
    assert instance.rest_send.check_mode is check_mode
    assert instance._pending_deploys == []


def _staged_delete_tombstone(name: str, interface_type: str, network_os_type: str = "ios-xe") -> dict:
    """Return the raw record ND lists after an accepted, undeployed `interfaceActions/remove` (lab 2026-11-10, 4.2.1.10)."""
    return {
        "interfaceName": name,
        "interfaceType": interface_type,
        "switchId": "FDO12345ABC",
        "configData": {
            "networkOS": {
                "networkOSType": network_os_type,
                "policy": {"policyType": "userDefined", "templateConfig": {"ReadOnlyOnEdit": True}, "templateName": "interface_delete"},
            }
        },
    }


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("network_os_type", ["ios-xe", "nx-os"])
def test_reconcile_absent_delete_replays_staged_delete_tombstone(monkeypatch, check_mode: bool, network_os_type: str) -> None:
    """A delete staged with `deploy: false` is deployed by a later `deploy: true` delete of the same interface."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=1)])

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    monkeypatch.setattr(_StubInterfaceOrchestrator, "staged_delete_echo_interface_types", frozenset({"loopback"}))
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {"loopback10": _staged_delete_tombstone("Loopback10", "loopback", network_os_type)})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_absent_deletes([deleted]) is True
    assert instance._pending_deploys == ([] if check_mode else [("loopback10", "FDO12345ABC")])


def test_reconcile_absent_delete_ignores_tombstone_of_another_interface_type(monkeypatch) -> None:
    """A delete tombstone of a type this orchestrator does not manage is not a replay target and costs no preview."""

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    monkeypatch.setattr(_StubInterfaceOrchestrator, "staged_delete_echo_interface_types", frozenset({"loopback"}))
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {"vlan10": _staged_delete_tombstone("Vlan10", "svi")})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="vlan10")

    assert instance.reconcile_absent_deletes([deleted]) is False
    assert instance._pending_deploys == []
    assert instance.rest_send.response_count == 0


def _policyless_row(name: str, interface_type: str, network_os_type: str = "nx-os") -> dict:
    """Return the raw record ND lists for a removal staged seconds after the create deploy (lab 2026-11-10, 4.2.1.10 and 4.3.1.175)."""
    return {
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": network_os_type}},
        "interfaceName": name,
        "interfaceType": interface_type,
        "operData": {"adminStatus": "up", "ipAddress": "10.100.206.1/32", "operationalStatus": "up", "portChannelId": -1},
        "switchId": "FDO12345ABC",
    }


@pytest.mark.parametrize("check_mode", [False, True])
def test_reconcile_absent_delete_replays_policyless_row_with_pending_removal(monkeypatch, check_mode: bool) -> None:
    """
    # Summary

    Verify a delete staged seconds after the create deploy is still deployed by a later `deploy: true` delete. ND lists that interface as a
    row without a policy instead of the `interface_delete` tombstone, while its preview keeps `no interface` pending.

    ## Test

    - The raw inventory holds a policy-less `loopback` row for the requested name
    - The one-interface preview reports pending lines
    - `reconcile_absent_deletes()` returns True and queues the deploy outside check mode

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.reconcile_absent_deletes()
    - NDBaseInterfaceOrchestrator._can_replay_absent_delete()
    """

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=2)])

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    monkeypatch.setattr(_StubInterfaceOrchestrator, "staged_delete_echo_interface_types", frozenset({"loopback"}))
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {"loopback10": _policyless_row("Loopback10", "loopback")})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_absent_deletes([deleted]) is True
    assert instance._pending_deploys == ([] if check_mode else [("loopback10", "FDO12345ABC")])


def test_reconcile_absent_delete_policyless_row_with_nothing_pending_is_converged(monkeypatch) -> None:
    """
    # Summary

    Verify the stale policy-less row ND keeps after a deployed removal, or lists for an interface it does not manage, queues no deploy.

    ## Test

    - The raw inventory holds a policy-less `loopback` row for the requested name
    - The one-interface preview reports zero pending lines
    - `reconcile_absent_deletes()` returns False and queues nothing

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.reconcile_absent_deletes()
    - NDBaseInterfaceOrchestrator._can_replay_absent_delete()
    """

    def responses():
        yield _preview_multistatus([_preview_row("loopback10", "FDO12345ABC", pending_lines=0)])

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    monkeypatch.setattr(_StubInterfaceOrchestrator, "staged_delete_echo_interface_types", frozenset({"loopback"}))
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {"loopback10": _policyless_row("Loopback10", "loopback")})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")

    assert instance.reconcile_absent_deletes([deleted]) is False
    assert instance._pending_deploys == []


@pytest.mark.parametrize("opted_in", [frozenset(), frozenset({"loopback"})])
def test_reconcile_absent_delete_ignores_policyless_row_of_another_interface_type(monkeypatch, opted_in) -> None:
    """
    # Summary

    Verify a policy-less row is a replay target only for a family that opted in with that row's `interfaceType`.

    ## Test

    - The raw inventory holds a policy-less `svi` row
    - The orchestrator opts in for no type, then for `loopback` only
    - `reconcile_absent_deletes()` returns False and sends no preview

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.reconcile_absent_deletes()
    - NDBaseInterfaceOrchestrator._can_replay_absent_delete()
    """
    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    monkeypatch.setattr(_StubInterfaceOrchestrator, "staged_delete_echo_interface_types", opted_in)
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance.deploy = True
    _seed_shared_inventory(instance, "FDO12345ABC", {"vlan10": _policyless_row("Vlan10", "svi")})
    deleted = SimpleNamespace(switch_ip="192.0.2.10", interface_name="vlan10")

    assert instance.reconcile_absent_deletes([deleted]) is False
    assert instance._pending_deploys == []
    assert instance.rest_send.response_count == 0


@pytest.mark.parametrize("check_mode", [False, True])
def test_reconcile_absent_delete_skips_foreign_policy_and_previews_only_absent_target(monkeypatch, check_mode: bool) -> None:
    """A filtered-out foreign policy cannot hitchhike on a valid pending delete."""

    def responses():
        yield _preview_multistatus([_preview_row("loopback11", "FDO12345ABC", pending_lines=1)])

    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO12345ABC")
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    instance.rest_send.check_mode = check_mode
    instance.deploy = True
    _seed_shared_inventory(
        instance, "FDO12345ABC", {"loopback10": {"interfaceName": "loopback10", "configData": {"networkOS": {"policy": {"policyType": "otherPolicy"}}}}}
    )
    foreign = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback10")
    truly_absent = SimpleNamespace(switch_ip="192.0.2.10", interface_name="loopback11")

    assert instance.reconcile_absent_deletes([foreign, truly_absent]) is True
    assert instance._pending_deploys == ([] if check_mode else [("loopback11", "FDO12345ABC")])
    assert instance.rest_send.response_count == 1


@pytest.mark.parametrize(
    "observed,error",
    [
        (("Ethernet1/9", "FDO12345ABC"), "unexpected identity"),
        (("Ethernet1/1", "FDO12345ABD"), "unexpected identity"),
        (("port-channel999", "FDO12345ABC"), "unexpected identity"),
        (("loopback99", "UNRELATED"), "unexpected identity"),
    ],
    ids=("wrong-member", "wrong-switch", "wrong-port-channel", "unrelated"),
)
def test_deploy_207_rejects_unregistered_derived_identities(observed, error) -> None:
    """Only exact children registered for the submitted parent may trigger preview fallback."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._register_deploy_derived_identities(
        "port-channel501",
        "FDO12345ABC",
        [("Ethernet1/1", "FDO12345ABC"), ("Ethernet1/2", "FDO12345ABC")],
    )
    result = {"results": [{"interfaceName": observed[0], "switchId": observed[1], "status": "success"}]}

    confirmed, classification_error = instance._classify_deploy_results(result, [("port-channel501", "FDO12345ABC")])

    assert confirmed is False
    assert error in classification_error


def test_deploy_207_accepts_only_registered_derived_identity_for_preview() -> None:
    """A proven physical child is insufficient-but-valid evidence, so exact preview may decide convergence."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._register_deploy_derived_identities(
        "port-channel501",
        "FDO12345ABC",
        [("Ethernet1/1", "FDO12345ABC")],
    )
    result = {
        "results": [
            {
                "interfaceName": "Ethernet1/1",
                "switchId": "FDO12345ABC",
                "status": "success",
            }
        ]
    }

    assert instance._classify_deploy_results(result, [("port-channel501", "FDO12345ABC")]) == (False, None)


def test_consolidated_deploy_absorbs_only_registered_child_context() -> None:
    """A workflow may deploy a port-channel through another family's orchestrator."""

    source = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    target = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    source._register_deploy_derived_identities("port-channel501", "FDO12345ABC", [("Ethernet1/1", "FDO12345ABC")])
    source._queue_preview_derived_discovery("port-channel501", "FDO12345ABC")

    target.absorb_deploy_context_from(source)

    assert target._allowed_derived_deploy_pairs([("port-channel501", "FDO12345ABC")]) == {("ethernet1/1", "FDO12345ABC")}
    assert ("port-channel501", "FDO12345ABC") in target._pending_preview_derived_discovery
    assert target._allowed_derived_deploy_pairs([("port-channel999", "FDO12345ABC")]) == set()


def test_consolidated_deploy_absorbs_proven_vpc_peer_scope_and_verifies_both_parents() -> None:
    """A non-vPC deploy target must not reject a proven peer child or verify one side only."""

    source = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    target = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    source._absorbed_preview_scoped_child_switches[("vpc951", "FDO11111AAA")] = {"FDO11111AAA", "FDO22222BBB"}
    pairs = [("Ethernet1/41", "FDO11111AAA"), ("vpc951", "FDO11111AAA")]

    target.absorb_deploy_context_from(source)

    assert target._preview_verification_pairs(pairs) == [
        ("Ethernet1/41", "FDO11111AAA"),
        ("vpc951", "FDO11111AAA"),
        ("vpc951", "FDO22222BBB"),
    ]
    result = {
        "results": [
            {"interfaceName": "Ethernet1/41", "switchId": "FDO11111AAA", "status": "success"},
            {"interfaceName": "vpc951", "switchId": "FDO11111AAA", "status": "success"},
            {"interfaceName": "Ethernet1/5", "switchId": "FDO11111AAA", "status": "success"},
            {"interfaceName": "port-channel951", "switchId": "FDO22222BBB", "status": "success"},
        ]
    }
    assert target._classify_deploy_results(result, pairs) == (False, None)

    result["results"][-1]["switchId"] = "FDO33333CCC"
    assert "unexpected identity" in target._classify_deploy_results(result, pairs)[1]


def test_pending_parent_preview_registers_only_inventory_backed_ethernet_children() -> None:
    """Pending CLI proves an exact stale child without trusting unrelated headers."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/9": {
            "interfaceName": "Ethernet1/9",
            "interfaceType": "ethernet",
            "switchId": "FDO12345ABC",
        },
        "loopback9": {
            "interfaceName": "loopback9",
            "interfaceType": "loopback",
            "switchId": "FDO12345ABC",
        },
    }
    instance._queue_preview_derived_discovery("port-channel501", "FDO12345ABC")
    row = _preview_row("port-channel501", "FDO12345ABC", pending_lines=4)
    row["combinedConfigs"][1]["config"] = "\n".join(
        (
            "no interface port-channel501",
            "interface Ethernet1/9",
            "  no channel-group 501 force mode active",
            "interface loopback9",
            "",
        )
    )

    processed = instance._register_pending_preview_derived_identities(
        {"configurationDiffs": [row]},
        [("port-channel501", "FDO12345ABC")],
    )

    assert processed == {("port-channel501", "FDO12345ABC")}
    allowed = instance._allowed_derived_deploy_pairs([("port-channel501", "FDO12345ABC")])
    assert allowed == {("ethernet1/9", "FDO12345ABC")}
    assert instance._classify_deploy_results(
        {
            "results": [
                {
                    "interfaceName": "Ethernet1/9",
                    "switchId": "FDO12345ABC",
                    "status": "success",
                }
            ]
        },
        [("port-channel501", "FDO12345ABC")],
    ) == (False, None)


def test_pending_parent_preview_rejects_wrong_parent_identity() -> None:
    """A successful preview for another parent cannot widen the allow-list."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/9": {
            "interfaceName": "Ethernet1/9",
            "interfaceType": "ethernet",
            "switchId": "FDO12345ABC",
        }
    }
    instance._queue_preview_derived_discovery("port-channel501", "FDO12345ABC")
    row = _preview_row("port-channel999", "FDO12345ABC", pending_lines=2)
    row["combinedConfigs"][1]["config"] = "interface Ethernet1/9\n  no channel-group 501\n"

    processed = instance._register_pending_preview_derived_identities(
        {"configurationDiffs": [row]},
        [("port-channel501", "FDO12345ABC")],
    )

    assert processed == set()
    assert instance._allowed_derived_deploy_pairs([("port-channel501", "FDO12345ABC")]) == set()


def test_pending_parent_preview_rejects_unrequested_extra_identity() -> None:
    """An otherwise valid extra preview row cannot widen the allow-list."""

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._switch_interfaces_cache["FDO12345ABC"] = {
        "ethernet1/9": {
            "interfaceName": "Ethernet1/9",
            "interfaceType": "ethernet",
            "switchId": "FDO12345ABC",
        }
    }
    instance._queue_preview_derived_discovery("port-channel501", "FDO12345ABC")
    requested = _preview_row("port-channel501", "FDO12345ABC", pending_lines=2)
    requested["combinedConfigs"][1]["config"] = "interface Ethernet1/9\n  no channel-group 501\n"
    unrelated = _preview_row("port-channel999", "FDO12345ABC")

    processed = instance._register_pending_preview_derived_identities(
        {"configurationDiffs": [requested, unrelated]},
        [("port-channel501", "FDO12345ABC")],
    )

    assert processed == set()
    assert instance._allowed_derived_deploy_pairs([("port-channel501", "FDO12345ABC")]) == set()


@pytest.mark.parametrize(
    "deploy_data",
    [
        {},
        {"results": []},
        {
            "results": [
                {
                    "interfaceName": "loopback10",
                    "switchId": "FDO12345ABC",
                    "status": "success",
                }
            ]
        },
    ],
    ids=("missing-results", "empty-results", "partial-results"),
)
def test_deploy_207_incomplete_results_require_exact_converged_preview(
    deploy_data,
) -> None:
    """Incomplete 207 deploy evidence is accepted only after exact zero-pending preview."""

    rows = [
        _preview_row("loopback10", "FDO12345ABC"),
        _preview_row("loopback20", "FDO12345ABD"),
    ]

    def responses():
        yield _deploy_multistatus(deploy_data)
        yield _preview_multistatus(rows)

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    instance.deploy_pending()

    assert rest_send.response_count == 2
    assert rest_send.path.endswith("/interfaceActions/preview")
    assert instance._pending_deploys == []
    assert instance.verified_deploy_targets == (("loopback10", "FDO12345ABC"), ("loopback20", "FDO12345ABD"))


@pytest.mark.parametrize(
    "deploy_data,error",
    [
        (
            {
                "results": [
                    {
                        "interfaceName": "loopback10",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                    },
                    {
                        "interfaceName": "loopback10",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                    },
                ]
            },
            "duplicate identity",
        ),
        (
            {
                "results": [
                    {
                        "interfaceName": "loopback99",
                        "switchId": "FDO12345ABC",
                        "status": "success",
                    }
                ]
            },
            "unexpected identity",
        ),
        (
            {
                "results": [
                    {
                        "interfaceName": "loopback10",
                        "switchId": "FDO12345ABC",
                        "status": "failed",
                    }
                ]
            },
            "failed",
        ),
        ({"results": ["not-a-mapping"]}, "non-mapping row"),
        ({"results": "not-a-list"}, "not a list"),
    ],
    ids=("duplicate", "unexpected", "failed", "malformed-row", "malformed-envelope"),
)
def test_deploy_207_contradictory_results_fail_without_preview(deploy_data, error) -> None:
    """Contradictory deploy evidence cannot be replaced by preview evidence."""

    def responses():
        yield _deploy_multistatus(deploy_data)

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    with pytest.raises(RuntimeError, match=error):
        instance.deploy_pending()

    assert instance.verified_deploy_targets == ()
    assert rest_send.response_count == 1
    assert rest_send.path.endswith("/interfaceActions/deploy")
    assert instance._pending_deploys == [
        ("loopback10", "FDO12345ABC"),
        ("loopback20", "FDO12345ABD"),
    ]


def test_deploy_207_complete_exact_results_do_not_require_preview() -> None:
    """Complete per-pair deploy evidence remains the fast path."""

    deploy_data = {
        "results": [
            {
                "interfaceName": "loopback10",
                "switchId": "FDO12345ABC",
                "status": "success",
            },
            {
                "interfaceName": "loopback20",
                "switchId": "FDO12345ABD",
                "status": "success",
            },
        ]
    }

    def responses():
        yield _deploy_multistatus(deploy_data)

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    instance.deploy_pending()

    assert rest_send.response_count == 1
    assert rest_send.path.endswith("/interfaceActions/deploy")
    assert instance._pending_deploys == []


@pytest.mark.parametrize(
    "rows",
    [
        [_preview_row("loopback10", "FDO12345ABC")],
        [
            _preview_row("loopback10", "FDO12345ABC"),
            _preview_row("loopback10", "FDO12345ABC"),
        ],
        [
            _preview_row("loopback10", "FDO12345ABC"),
            _preview_row("loopback99", "FDO12345ABD"),
        ],
        [
            _preview_row("loopback10", "FDO12345ABC"),
            _preview_row("loopback20", "FDO12345ABD", status="failed"),
        ],
        [
            _preview_row("loopback10", "FDO12345ABC"),
            _preview_row("loopback20", "FDO12345ABD", pending_lines=1),
        ],
    ],
    ids=("missing", "duplicate", "unexpected", "failed-status", "pending-config"),
)
def test_deploy_207_unconfirmed_preview_retains_queue(rows) -> None:
    """No incomplete or unconverged preview may drain the deployment queue."""

    def responses():
        yield _deploy_multistatus({"results": []})
        yield _preview_multistatus(rows)

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")

    with pytest.raises(RuntimeError, match="post-deploy preview"):
        instance.deploy_pending()

    assert instance._pending_deploys == [
        ("loopback10", "FDO12345ABC"),
        ("loopback20", "FDO12345ABD"),
    ]


def test_deploy_207_preview_accepts_zero_lines_with_interface_header() -> None:
    """The controller's zero-line preview may retain an interface header string."""

    rows = [_preview_row("loopback10", "FDO12345ABC")]
    rows[0]["combinedConfigs"][1]["config"] = "interface loopback10\n"

    def responses():
        yield _deploy_multistatus({"results": []})
        yield _preview_multistatus(rows)

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    instance.deploy_pending()

    assert rest_send.response_count == 2
    assert instance._pending_deploys == []


@pytest.mark.parametrize(
    "combined_configs,error",
    [
        ([{"configType": "pending", "lines": False, "config": ""}], "zero pending"),
        ([{"configType": "pending", "lines": 0.0, "config": ""}], "zero pending"),
        (
            [{"configType": "pending", "lines": 0, "config": ""}, "invalid"],
            "non-mapping",
        ),
        ([{"lines": 0, "config": ""}], "valid configType"),
    ],
    ids=("boolean-lines", "float-lines", "non-mapping-entry", "missing-config-type"),
)
def test_deploy_207_preview_rejects_malformed_combined_configs(combined_configs, error) -> None:
    """Only structurally valid integer zero-line preview evidence is trusted."""

    row = _preview_row("loopback10", "FDO12345ABC")
    row["combinedConfigs"] = combined_configs

    def responses():
        yield _deploy_multistatus({"results": []})
        yield _preview_multistatus([row])

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with pytest.raises(RuntimeError, match=error):
        instance.deploy_pending()

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


# =============================================================================
# Test: deploy_accepted_mutations
# =============================================================================


def test_base_interface_00640() -> None:
    """
    # Summary

    Verify `deploy_accepted_mutations` deploys only the queued pairs whose mutation was already accepted, excluding pairs still
    present in `_pending_removes` (their removal intent never reached the controller), and removes the deployed pairs from
    `_pending_deploys` while leaving the delete-queued pair and the remove queue untouched.

    ## Test

    - `deploy` is enabled (it defaults to False)
    - Two mutation-backed pairs are queued for deploy; a third pair is queued for BOTH deploy and remove (delete path)
    - POST is issued to `/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy` with only the two mutation-backed pairs
    - The returned list names the two deployed pairs
    - `_pending_deploys` retains only the delete-queued pair; `_pending_removes` is untouched

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    - NDBaseInterfaceOrchestrator._deploy_interfaces()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback20", "FDO12345ABD")
    instance._queue_remove("loopback30", "FDO12345ABC")
    instance._queue_deploy("loopback30", "FDO12345ABC")

    with does_not_raise():
        result = instance.deploy_accepted_mutations()

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert body == {
        "interfaces": [
            {"interfaceName": "loopback10", "switchId": "FDO12345ABC"},
            {"interfaceName": "loopback20", "switchId": "FDO12345ABD"},
        ]
    }
    assert result == [("loopback10", "FDO12345ABC"), ("loopback20", "FDO12345ABD")]
    assert instance._pending_deploys == [("loopback30", "FDO12345ABC")]
    assert instance._pending_removes == [("loopback30", "FDO12345ABC")]


def test_base_interface_00650() -> None:
    """
    # Summary

    Verify `deploy_accepted_mutations` returns an empty list without any API call when `deploy` is False, even with
    mutation-backed pairs queued. Staged intent is the documented contract for `deploy: false`, so the failure path must not
    deploy either.

    ## Test

    - `deploy` is False (the default)
    - One mutation-backed pair is queued
    - No API call is made (the response generator is never consulted)
    - The returned list is empty and the queue is untouched

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with does_not_raise():
        result = instance.deploy_accepted_mutations()

    assert result == []
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_base_interface_00660() -> None:
    """
    # Summary

    Verify `deploy_accepted_mutations` returns an empty list without any API call when every queued deploy pair is also queued
    for removal (delete path only): no removal intent was sent, so there is nothing accepted to finalize.

    ## Test

    - `deploy` is enabled
    - One pair is queued for BOTH deploy and remove
    - No API call is made
    - The returned list is empty and both queues are untouched

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_remove("loopback30", "FDO12345ABC")
    instance._queue_deploy("loopback30", "FDO12345ABC")

    with does_not_raise():
        result = instance.deploy_accepted_mutations()

    assert result == []
    assert instance._pending_deploys == [("loopback30", "FDO12345ABC")]
    assert instance._pending_removes == [("loopback30", "FDO12345ABC")]


def test_base_interface_00670() -> None:
    """
    # Summary

    Verify `deploy_accepted_mutations` wraps an API failure in `RuntimeError` matching `Failure-path deploy failed` and does
    NOT clear the queue.

    ## Test

    - `deploy` is enabled
    - One mutation-backed pair is queued
    - POST returns 500
    - `RuntimeError` matches `Failure-path deploy failed`
    - `_pending_deploys` still contains the original entry

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    match = r"Failure-path deploy failed"
    with pytest.raises(RuntimeError, match=match):
        instance.deploy_accepted_mutations()

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def test_base_interface_00671() -> None:
    """
    # Summary

    Verify `deploy_accepted_mutations` issues no API call and returns an empty list once `deploy_pending` has already attempted the
    normal deployment and failed: the retained queue is the failed deployment itself, not accepted-but-undeployed intent, so the
    failure-path finalizer must not resubmit it (PR #547 review).

    ## Test

    - `deploy` is enabled and one pair is queued
    - `deploy_pending` POSTs to `interfaceActions/deploy`, receives 500, and raises `RuntimeError` with the queue retained
    - `deploy_accepted_mutations` returns an empty list
    - Exactly one response was recorded (no second deploy request); the queue is still retained

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.deploy_pending()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with pytest.raises(RuntimeError, match=r"Bulk deploy failed"):
        instance.deploy_pending()

    with does_not_raise():
        result = instance.deploy_accepted_mutations()

    assert result == []
    assert len(rest_send.responses) == 1
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


# =============================================================================
# Test: finalize_accepted_intent (module-side failure-path helper)
# =============================================================================


def test_base_interface_00680() -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` returns an empty string when the failure preceded orchestrator creation (`orchestrator`
    is `None`).

    ## Test

    - `orchestrator` is None
    - The returned string is empty

    ## Classes and Methods

    - finalize_accepted_intent()
    """
    with does_not_raise():
        result = finalize_accepted_intent(None, False, logging.getLogger("test"))

    assert result == ""


def test_base_interface_00681() -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` returns an empty string without any API call in check mode, even with `deploy` enabled
    and mutation-backed pairs queued (no mutations were sent in check mode, so there is nothing accepted to finalize).

    ## Test

    - `deploy` is enabled and one pair is queued
    - `check_mode` is True
    - No API call is made (the response generator is never consulted)
    - The returned string is empty and the queue is untouched

    ## Classes and Methods

    - finalize_accepted_intent()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with does_not_raise():
        result = finalize_accepted_intent(instance, True, logging.getLogger("test"))

    assert result == ""
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]
    assert rest_send.committed_payload is None


def test_base_interface_00682() -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` returns an empty string when the orchestrator is not an `NDBaseInterfaceOrchestrator`
    (a non-interface orchestrator has no deploy queue to finalize).

    ## Test

    - `orchestrator` is a `SimpleNamespace` stand-in
    - The returned string is empty

    ## Classes and Methods

    - finalize_accepted_intent()
    """
    with does_not_raise():
        result = finalize_accepted_intent(SimpleNamespace(deploy=True), False, logging.getLogger("test"))  # type: ignore[arg-type]

    assert result == ""


def test_base_interface_00683() -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` returns an empty string without any API call when `deploy` is False, even with
    mutation-backed pairs queued (staged intent is the documented contract for `deploy: false`).

    ## Test

    - `deploy` is False (the default) and one pair is queued
    - No API call is made
    - The returned string is empty and the queue is untouched

    ## Classes and Methods

    - finalize_accepted_intent()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with does_not_raise():
        result = finalize_accepted_intent(instance, False, logging.getLogger("test"))

    assert result == ""
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]
    assert rest_send.committed_payload is None


def test_base_interface_00684() -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` deploys the accepted pairs and returns a NOTE sentence naming them in sorted order.

    ## Test

    - `deploy` is enabled and two mutation-backed pairs are queued (out of sorted order)
    - POST is issued to `/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy` with both pairs
    - The returned sentence names both pairs, sorted, and says they were deployed
    - `_pending_deploys` is empty afterwards

    ## Classes and Methods

    - finalize_accepted_intent()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback20", "FDO12345ABD")
    instance._queue_deploy("loopback10", "FDO12345ABC")

    with does_not_raise():
        result = finalize_accepted_intent(instance, False, logging.getLogger("test"))

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/deploy"
    assert rest_send.verb == HttpVerbEnum.POST.value
    assert result == (
        " NOTE: before the failure, the controller had already accepted changes for interface(s) "
        "[loopback10 (switchId FDO12345ABC), loopback20 (switchId FDO12345ABD)]; those changes were deployed."
    )
    assert instance._pending_deploys == []


def test_base_interface_00685(caplog: pytest.LogCaptureFixture) -> None:
    """
    # Summary

    Verify `finalize_accepted_intent` folds a failure-path deploy error into the returned sentence (so it cannot mask the
    original module error), logs it, and leaves the accepted pairs queued.

    ## Test

    - `deploy` is enabled and one mutation-backed pair is queued
    - POST returns 500
    - The returned sentence reports the changes remain staged and carries the `RuntimeError` text
    - The failure is logged at ERROR level and `_pending_deploys` still contains the pair

    ## Classes and Methods

    - finalize_accepted_intent()
    - NDBaseInterfaceOrchestrator.deploy_accepted_mutations()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True
    instance._queue_deploy("loopback10", "FDO12345ABC")

    log = logging.getLogger("test_base_interface_00685")
    with caplog.at_level(logging.ERROR, logger=log.name):
        with does_not_raise():
            result = finalize_accepted_intent(instance, False, log)

    assert result.startswith(" NOTE: the controller accepted some interface changes before the failure and deploying them also failed; they remain staged: ")
    assert "Failure-path deploy failed for accepted interfaces [('loopback10', 'FDO12345ABC')]" in result
    assert "Failure-path deploy of accepted mutations failed" in caplog.text
    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


# =============================================================================
# Test: remove_pending
# =============================================================================


def test_base_interface_00700() -> None:
    """
    # Summary

    Verify `remove_pending` returns None without making any API call when the queue is empty.

    ## Test

    - Queue is empty
    - `remove_pending` returns None
    - Response generator is not consumed

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.remove_pending()

    assert result is None


def test_base_interface_00710() -> None:
    """
    # Summary

    Verify `remove_pending` POSTs to `interfaceActions/remove` with the queued pairs and clears the queue on success.

    ## Test

    - Two pairs are queued
    - POST is issued to `/api/v1/manage/fabrics/fabric_1/interfaceActions/remove`
    - Request body is `{"interfaces": [{"interfaceName": ..., "switchId": ...}, ...]}`
    - On success, `_pending_removes` is cleared

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    - NDBaseInterfaceOrchestrator._remove_interfaces()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback20", "FDO12345ABD")

    with does_not_raise():
        instance.remove_pending()

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/interfaceActions/remove"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert body == {
        "interfaces": [
            {"interfaceName": "loopback10", "switchId": "FDO12345ABC"},
            {"interfaceName": "loopback20", "switchId": "FDO12345ABD"},
        ]
    }
    assert instance._pending_removes == []


def test_base_interface_00720() -> None:
    """
    # Summary

    Verify `remove_pending` wraps an API failure in `RuntimeError` and does NOT clear the queue.

    ## Test

    - One pair queued
    - POST returns 500
    - `RuntimeError` matches `Bulk remove failed`
    - `_pending_removes` still contains the original entry

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_remove("loopback10", "FDO12345ABC")

    match = r"Bulk remove failed"
    with pytest.raises(RuntimeError, match=match):
        instance.remove_pending()

    assert instance._pending_removes == [("loopback10", "FDO12345ABC")]


def test_base_interface_00730() -> None:
    """
    # Summary

    Verify `remove_pending` reconciles a mixed HTTP 207 from `interfaceActions/remove`: the pairs the controller reports as an exact
    `success` are dequeued (their removal IS on the controller, so the failure-path finalizer must still deploy them) while the
    rejected pairs stay queued, and the raised message names both sets. Matching is on the `(interfaceName, switchId)` pair, so
    the same interface name on two switches is told apart (PR #547 review).

    ## Test

    - Three pairs are queued: loopback10 on switch A, loopback10 on switch B, loopback20 on switch A
    - POST returns 207: loopback10/A `success`, loopback10/B `Failed`, loopback20/A `failed`
    - `RuntimeError` matches `Bulk remove failed` and names the accepted pair
    - `_pending_removes` retains only loopback10/B and loopback20/A, in queue order

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_pairs()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback10", "FDO12345ABD")
    instance._queue_remove("loopback20", "FDO12345ABC")

    match = (
        r"Bulk remove failed for interfaces \[\('loopback10', 'FDO12345ABD'\), \('loopback20', 'FDO12345ABC'\)\]"
        r".*accepted the removal of \[\('loopback10', 'FDO12345ABC'\)\]"
    )
    with pytest.raises(RuntimeError, match=match):
        instance.remove_pending()

    assert instance._pending_removes == [
        ("loopback10", "FDO12345ABD"),
        ("loopback20", "FDO12345ABC"),
    ]


def test_base_interface_00740() -> None:
    """
    # Summary

    Verify `remove_pending` trusts only an exact (case/whitespace-tolerant) `success` item status when reconciling a 207 and
    ignores everything else: `error`, a missing `status` key, a non-dict item, and a `success` for a pair that was never submitted
    (vault: `multi-status-207-status-field-inconsistent`).

    ## Test

    - Three pairs are queued: loopback10, loopback20, loopback30, all on switch A
    - POST returns 207: `Loopback10` ` Success ` (case and whitespace differ), loopback20 `error`, loopback30 without a status key,
      an unsubmitted loopback99 `success`, and a bare string item
    - `RuntimeError` matches `Bulk remove failed`
    - Only loopback10 is dequeued; loopback20 and loopback30 remain queued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_pairs()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback20", "FDO12345ABC")
    instance._queue_remove("loopback30", "FDO12345ABC")

    with pytest.raises(RuntimeError, match=r"Bulk remove failed"):
        instance.remove_pending()

    assert instance._pending_removes == [
        ("loopback20", "FDO12345ABC"),
        ("loopback30", "FDO12345ABC"),
    ]


def test_base_interface_00750() -> None:
    """
    # Summary

    Verify `remove_pending` does not reconcile against a stale response: when the sender raises before any response is recorded,
    `response_current` still holds the previous request's all-success 207, and none of its pairs may be dequeued from the new
    request (issue #554 freshness requirement).

    ## Test

    - First call: loopback10 on switches A and B are queued; POST returns an all-success 207; the queue is cleared
    - The same two pairs are re-queued and the sender is set to raise `ValueError` from `commit`
    - Second call: `RuntimeError` matches `Bulk remove failed` and does not claim any accepted removal
    - Both pairs remain queued; still exactly one response was recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_pairs()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback10", "FDO12345ABD")

    with does_not_raise():
        instance.remove_pending()
    assert instance._pending_removes == []
    assert rest_send.return_code == 207

    instance._queue_remove("loopback10", "FDO12345ABC")
    instance._queue_remove("loopback10", "FDO12345ABD")
    rest_send.sender.raise_method = "commit"
    rest_send.sender.raise_exception = ValueError("simulated transport failure")

    with pytest.raises(RuntimeError, match=r"Bulk remove failed") as exc_info:
        instance.remove_pending()

    assert "accepted the removal" not in str(exc_info.value)
    assert instance._pending_removes == [
        ("loopback10", "FDO12345ABC"),
        ("loopback10", "FDO12345ABD"),
    ]
    assert len(rest_send.responses) == 1


# =============================================================================
# Test: _post_bulk_create_group
# =============================================================================


def _bulk_items(*names: str) -> list[BulkCreateItem]:
    """Build one `BulkCreateItem` per interface name with a minimal payload."""
    return [
        BulkCreateItem(
            interface_name=name,
            payload={"interfaceName": name, "switchId": "FDO12345ABC"},
        )
        for name in names
    ]


def test_base_interface_00760() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` queues a deploy for the items a mixed HTTP 207 create reports as an exact `success` before the
    failure propagates, so the failure-path finalizer ships them instead of stranding them staged (PR #570 review). ND echoes the
    IOS-XE canonical spelling (`Port-channel101`) against the module's lowercase identifier, so the match is case-insensitive and the
    queued pair keeps the module's identifier.

    ## Test

    - One group of two items: port-channel101 and port-channel102 on switch A
    - POST returns 207: `Port-channel101` `success`, `Port-channel102` `failed`
    - `RuntimeError` names the accepted item
    - `_pending_deploys` holds only port-channel101

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="iosXeAccessPoHost")

    match = r"accepted \['port-channel101'\] from the same request"
    with pytest.raises(RuntimeError, match=match):
        instance._post_bulk_create_group(group_key, _bulk_items("port-channel101", "port-channel102"))

    assert instance._pending_deploys == [("port-channel101", "FDO12345ABC")]


def test_base_interface_00770() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` queues a deploy for every item of the group, in request order, and returns the response when
    the create succeeds.

    ## Test

    - One group of two items: loopback10 and loopback20 on switch A
    - POST returns an all-success 207
    - No exception; the response data is returned
    - `_pending_deploys` holds both pairs in request order

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with does_not_raise():
        result = instance._post_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20"))

    assert len(result["results"]) == 2
    assert instance._pending_deploys == [
        ("loopback10", "FDO12345ABC"),
        ("loopback20", "FDO12345ABC"),
    ]


def test_base_interface_00780() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` does not reconcile against a stale response: when the sender raises before any response is
    recorded, `response_current` still holds the previous group's all-success 207, and none of its names may be queued for the new
    group (issue #554 freshness requirement).

    ## Test

    - First group: loopback10 and loopback20; POST returns an all-success 207; both are queued
    - The deploy queue is emptied and the sender is set to raise `ValueError` from `commit`
    - Second group submits the same two names: the exception propagates and claims no accepted item
    - `_pending_deploys` stays empty; still exactly one response was recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with does_not_raise():
        instance._post_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20"))
    assert rest_send.return_code == 207
    instance._pending_deploys = []

    rest_send.sender.raise_method = "commit"
    rest_send.sender.raise_exception = ValueError("simulated transport failure")

    with pytest.raises(Exception) as exc_info:
        instance._post_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20"))

    assert "from the same request" not in str(exc_info.value)
    assert instance._pending_deploys == []
    assert len(rest_send.responses) == 1


def test_base_interface_00790() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` trusts only an exact (case/whitespace-tolerant) `success` item status on a failed 207 and
    ignores everything else: `error`, a missing `status` key, a non-dict item, and a `success` for a name that was never submitted
    (vault: `multi-status-207-status-field-inconsistent`).

    ## Test

    - One group of three items: loopback10, loopback20, loopback30
    - POST returns 207: ` Loopback10 ` ` Success `, loopback20 `error`, loopback30 without a status key, an unsubmitted loopback99
      `success`, and a bare string item
    - An exception is raised
    - Only loopback10 is queued for deploy

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(RuntimeError, match=r"accepted \['loopback10'\] from the same request"):
        instance._post_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20", "loopback30"))

    assert instance._pending_deploys == [("loopback10", "FDO12345ABC")]


def _bulk_orchestrator_with_inventory(gen_responses: ResponseGenerator, names: list[str] | None) -> _StubBulkCreateOrchestrator:
    """Return a bulk-create stub whose cached inventory for FDO12345ABC holds `names` (no cache entry at all when `None`)."""
    instance = _StubBulkCreateOrchestrator(rest_send=_build_rest_send(gen_responses))
    if names is not None:
        instance.state_snapshot._interfaces_by_switch["FDO12345ABC"] = {name: {"interfaceName": name} for name in names}
    return instance


def test_base_interface_00796() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` recovers an item the controller created although the request failed WITHOUT a 207: ND 4.2.1
    answers a flat HTTP 500 naming only the failing item, yet commits the valid sibling (lab-verified 2026-09-21). The switch
    inventory is re-read once, and a submitted name that exists now but did not exist in the cached inventory before the request is
    queued for deploy.

    ## Test

    - Cached inventory before the request: loopback10 only
    - One group: loopback207 (valid) and loopback1024 (out of range); POST returns a flat 500
    - Re-read inventory lists loopback10 and loopback207
    - `RuntimeError` names loopback207 as created; `_pending_deploys` holds only loopback207
    - Exactly two requests: the POST and one inventory GET

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    instance = _bulk_orchestrator_with_inventory(ResponseGenerator(responses()), ["loopback10"])
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(RuntimeError, match=r"created \['loopback207'\] from the same request"):
        instance._post_bulk_create_group(group_key, _bulk_items("loopback207", "loopback1024"))

    assert instance._pending_deploys == [("loopback207", "FDO12345ABC")]
    assert len(instance.rest_send.responses) == 2


def test_base_interface_00797() -> None:
    """
    # Summary

    Verify the non-207 recovery never claims an interface that already existed before the request: presence after the failure proves
    acceptance only for a name the cached inventory did not hold. A system-provisioned interface the user merely named (ND answers
    "already in use") must not be queued for deploy.

    ## Test

    - Cached inventory before the request: loopback10 and loopback100
    - One group: loopback100; POST returns a flat 500 "already in use"
    - Re-read inventory still lists loopback100
    - The original exception propagates without a recovery claim; `_pending_deploys` stays empty

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    instance = _bulk_orchestrator_with_inventory(ResponseGenerator(responses()), ["loopback10", "loopback100"])
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(Exception) as exc_info:
        instance._post_bulk_create_group(group_key, _bulk_items("loopback100"))

    assert "from the same request" not in str(exc_info.value)
    assert instance._pending_deploys == []


def test_base_interface_00798() -> None:
    """
    # Summary

    Verify the non-207 recovery is skipped when the orchestrator holds no cached inventory for the switch: without a "before" there is
    nothing to compare against, so no request is added and nothing is queued.

    ## Test

    - No cache entry for the switch
    - POST returns a flat 500
    - The original exception propagates; exactly one request was made; `_pending_deploys` stays empty

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    instance = _bulk_orchestrator_with_inventory(ResponseGenerator(responses()), None)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(Exception, match=r"Out of Range"):
        instance._post_bulk_create_group(group_key, _bulk_items("loopback207", "loopback1024"))

    assert instance._pending_deploys == []
    assert len(instance.rest_send.responses) == 1


def test_base_interface_00799() -> None:
    """
    # Summary

    Verify a failing inventory re-read never masks the create failure: the original error is the one raised, nothing is queued, and
    the stale cache entry is gone so a later reader fetches fresh data.

    ## Test

    - Cached inventory before the request: loopback10
    - POST returns a flat 500; the inventory re-read returns 500 as well
    - The raised exception carries the create error (`Out of Range`), not the inventory error
    - `_pending_deploys` stays empty; the switch has no cache entry

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    instance = _bulk_orchestrator_with_inventory(ResponseGenerator(responses()), ["loopback10"])
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(Exception, match=r"Out of Range") as exc_info:
        instance._post_bulk_create_group(group_key, _bulk_items("loopback207", "loopback1024"))

    assert "inventory unavailable" not in str(exc_info.value)
    assert instance._pending_deploys == []
    assert not instance.state_snapshot.has_switch("FDO12345ABC")


def test_base_interface_00795() -> None:
    """
    # Summary

    Verify `_post_bulk_create_group` refuses to run on an orchestrator that defines no `create_bulk_endpoint`, before any request.

    ## Test

    - The stub orchestrator has `create_bulk_endpoint = None`
    - `RuntimeError` names the orchestrator class
    - No response is recorded and nothing is queued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    """
    rest_send = _build_rest_send(ResponseGenerator(iter(())))
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with pytest.raises(RuntimeError, match=r"_StubInterfaceOrchestrator.*create_bulk_endpoint"):
        instance._post_bulk_create_group(group_key, _bulk_items("loopback10"))

    assert len(rest_send.responses) == 0
    assert instance._pending_deploys == []


# =============================================================================
# Test: bulk-create / remove freshness bookkeeping never copies the response history (PR #570 review)
# =============================================================================


def _switch_inventory_response(switch_id: str) -> dict:
    """Build a GET-inventory-shaped response for `switch_id` so the RestSend history resembles a real per-switch query fan-out."""
    return {
        "RETURN_CODE": 200,
        "METHOD": "GET",
        "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/interfaces?switchId={switch_id}",
        "MESSAGE": "OK",
        "DATA": {"interfaces": [{"interfaceName": f"port-channel{index}", "switchId": switch_id} for index in range(1, 65)]},
    }


def _scale_bulk_orchestrator(switch_count: int) -> _StubBulkCreateOrchestrator:
    """
    Build a bulk-create stub whose RestSend history already holds one inventory response per switch, mirroring the state after
    `query_all` fanned out over `switch_count` switches, so every per-group freshness snapshot faces a history that grows with the
    fabric.
    """
    instance = _StubBulkCreateOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    for index in range(switch_count):
        instance.rest_send.add_response(_switch_inventory_response(f"FDO{index:08d}"))
    return instance


def _forbid_response_history_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any read of the deep-copying `RestSend.responses` property fail the test."""

    def _no_copy(self):  # pylint: disable=unused-argument
        raise AssertionError("freshness bookkeeping must not read the deep-copying RestSend.responses property")

    monkeypatch.setattr(RestSend, "responses", property(_no_copy))


def test_base_interface_00791(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Scale regression for the bulk-create freshness snapshot: `create_bulk` sends one group per `(switch, policyType)`, and the per-group
    snapshot must be a cheap counter, not a deep copy of the whole response history, which already holds one inventory response per
    switch and so makes the run quadratic in the switch count (PR #570 review benchmark: ~18 s of local copying at 200 switches).

    ## Test

    - The RestSend history holds 50 inventory responses; `RestSend.responses` is patched to raise if read
    - `_request` is replaced by a stub that records one 207 per POST
    - `_post_bulk_create_group` is called once per switch, 50 times, and never reads `responses`
    - Every item is deploy-queued; `response_count` grew by exactly one per group

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - RestSend.response_count
    """
    switch_count = 50
    instance = _scale_bulk_orchestrator(switch_count)
    posted: list[str] = []

    def _stub_request(self, path, verb, data=None, **kwargs):  # pylint: disable=unused-argument
        posted.append(data["interfaces"][0]["switchId"])
        self.rest_send.add_response(
            {
                "RETURN_CODE": 207,
                "METHOD": "POST",
                "REQUEST_PATH": path,
                "MESSAGE": "Multi-Status",
                "DATA": {},
            }
        )
        return {}

    monkeypatch.setattr(_StubBulkCreateOrchestrator, "_request", _stub_request)
    _forbid_response_history_copy(monkeypatch)

    with does_not_raise():
        for index in range(switch_count):
            switch_id = f"FDO{index:08d}"
            group_key = BulkCreateGroupKey(switch_id=switch_id, policy_type="iosXeAccessPoHost")
            items = [
                BulkCreateItem(
                    interface_name="port-channel101",
                    payload={"interfaceName": "port-channel101", "switchId": switch_id},
                )
            ]
            instance._post_bulk_create_group(group_key, items)

    assert posted == [f"FDO{index:08d}" for index in range(switch_count)]
    assert instance._pending_deploys == [("port-channel101", f"FDO{index:08d}") for index in range(switch_count)]
    assert instance.rest_send.response_count == 2 * switch_count


def test_base_interface_00792(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify the failure side of the bulk-create freshness check is also copy-free and still correct: when the request raises WITHOUT
    the controller answering (the sender raised; issue #554 keeps the previous `response_current`), the 207 branch must see that the
    count did not grow, claim nothing, and let the error propagate, all without reading the deep-copying `responses`.

    ## Test

    - The RestSend history holds 20 inventory responses; `RestSend.responses` is patched to raise if read
    - No cached inventory for the switch, so the non-207 recovery is skipped without a GET
    - `_request` raises without recording a response
    - The error propagates without a `from the same request` claim; nothing is queued; `response_count` is unchanged

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    - NDBaseInterfaceOrchestrator._created_despite_failure()
    - RestSend.response_count
    """
    switch_count = 20
    instance = _scale_bulk_orchestrator(switch_count)

    def _stub_request(self, path, verb, data=None, **kwargs):  # pylint: disable=unused-argument
        raise RuntimeError("sender raised before any response")

    monkeypatch.setattr(_StubBulkCreateOrchestrator, "_request", _stub_request)
    _forbid_response_history_copy(monkeypatch)
    group_key = BulkCreateGroupKey(switch_id="FDO00000003", policy_type="iosXeAccessPoHost")

    with pytest.raises(RuntimeError, match=r"sender raised before any response") as exc_info:
        instance._post_bulk_create_group(group_key, _bulk_items("port-channel101"))

    assert "from the same request" not in str(exc_info.value)
    assert instance._pending_deploys == []
    assert instance.rest_send.response_count == switch_count


def test_base_interface_00793(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify the remove-path freshness snapshot (`remove_pending`, PR #547) is copy-free as well: both its reads of the history, before
    the request and on the failure path, must use the counter, never the deep-copying `responses`.

    ## Test

    - 50 pairs are queued for removal; the RestSend history holds 50 inventory responses; `RestSend.responses` is patched to raise
    - `_remove_interfaces` is replaced by a stub that records one 207 and returns; `remove_pending` succeeds and empties the queue
    - The stub is then made to raise without recording a response; `remove_pending` raises `Bulk remove failed` with no accepted claim,
      leaves the queue intact, and never reads `responses`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.remove_pending()
    - RestSend.response_count
    """
    switch_count = 50
    instance = _scale_bulk_orchestrator(switch_count)
    pairs = [("port-channel101", f"FDO{index:08d}") for index in range(switch_count)]
    for name, switch_id in pairs:
        instance._queue_remove(name, switch_id)

    def _stub_remove(self):
        self.rest_send.add_response(
            {
                "RETURN_CODE": 207,
                "METHOD": "POST",
                "REQUEST_PATH": "/remove",
                "MESSAGE": "Multi-Status",
                "DATA": {},
            }
        )
        return {}

    monkeypatch.setattr(_StubBulkCreateOrchestrator, "_remove_interfaces", _stub_remove)
    _forbid_response_history_copy(monkeypatch)

    with does_not_raise():
        instance.remove_pending()
    assert instance._pending_removes == []
    assert instance.rest_send.response_count == switch_count + 1

    for name, switch_id in pairs:
        instance._queue_remove(name, switch_id)

    def _stub_remove_raises(self):
        raise RuntimeError("sender raised before any response")

    monkeypatch.setattr(_StubBulkCreateOrchestrator, "_remove_interfaces", _stub_remove_raises)

    with pytest.raises(RuntimeError, match=r"Bulk remove failed") as exc_info:
        instance.remove_pending()

    assert "accepted the removal" not in str(exc_info.value)
    assert instance._pending_removes == pairs
    assert instance.rest_send.response_count == switch_count + 1


# =============================================================================
# Test: validate_switches_capable
# =============================================================================


def test_base_interface_00800() -> None:
    """
    # Summary

    Verify `validate_switches_capable` is a no-op when `interface_type` is `""` (the opted-out base default).

    ## Test

    - `_StubInterfaceOrchestrator` leaves `interface_type` as `""`
    - `validate_switches_capable` returns without resolving switches or raising, even for a non-empty input

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.validate_switches_capable([SimpleNamespace(switch_ip="192.168.12.151")])


def test_base_interface_00810() -> None:
    """
    # Summary

    Verify `validate_switches_capable` raises a clear `RuntimeError` when a subclass sets `interface_type` but leaves `interface_mode` empty.

    ## Test

    - `_StubOptedInOrchestrator` sets `interface_type` but inherits the empty `interface_mode`
    - `validate_switches_capable` raises `RuntimeError` naming the class and both ClassVars

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubOptedInOrchestrator(rest_send=rest_send)

    match = r"_StubOptedInOrchestrator sets interface_type but not interface_mode"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_switches_capable([SimpleNamespace(switch_ip="192.168.12.151")])


def test_base_interface_00820() -> None:
    """
    # Summary

    Verify `validate_switches_capable` aggregates multiple unresolvable `switch_ip` values into a single `RuntimeError`
    (issue #301), so one typo cannot mask resolution or capability problems on the remaining entries.

    ## Test

    - Switches inventory contains only `192.168.12.151`
    - Three model_instances are passed: the valid IP and two distinct unknown IPs
    - `validate_switches_capable` raises `RuntimeError` naming BOTH unknown IPs in a single message
    - The capability endpoint is NOT contacted (no second fixture consumed)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubCapableOrchestrator(rest_send=rest_send)

    model_instances = [
        SimpleNamespace(switch_ip="192.168.12.151"),
        SimpleNamespace(switch_ip="10.1.1.99"),
        SimpleNamespace(switch_ip="10.1.1.100"),
    ]
    match = r"Cannot resolve switch_ip to switchId in fabric 'fabric_1' for: 10\.1\.1\.100, 10\.1\.1\.99"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_switches_capable(model_instances)


def test_base_interface_00830() -> None:
    """
    # Summary

    Verify `validate_switches_capable` downgrades a capability endpoint failure to a warning in `--check` mode
    (issue #302), so dry-runs stay green when the unpublished `capableSwitches` endpoint is unavailable.

    ## Test

    - `rest_send.check_mode` is True
    - Switches inventory resolves the one target IP to `FDO12345ABC`
    - `capableSwitches` GET returns 404 -> `InterfaceCapabilityPreflight._query_get` raises `RuntimeError`
    - `validate_switches_capable` does NOT raise
    - A warning containing `Capability preflight skipped in check mode` is recorded on the mock module

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.check_mode = True
    instance = _StubCapableOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.validate_switches_capable([SimpleNamespace(switch_ip="192.168.12.151")])

    warnings = rest_send.sender.ansible_module.warnings
    assert len(warnings) == 1
    assert "Capability preflight skipped in check mode" in warnings[0]


def test_base_interface_00840() -> None:
    """
    # Summary

    Verify `validate_switches_capable` downgrades a capability MISMATCH (offending switch) to a warning in `--check`
    mode (issue #302), so dry-runs still surface the information without failing the run.

    ## Test

    - `rest_send.check_mode` is True
    - Switches inventory resolves the target IP to `FDO12345ABC`
    - `capableSwitches` returns 200 with an empty `switches` list -> `validate` raises with offender details
    - `validate_switches_capable` does NOT raise
    - A warning is recorded mentioning the offending `switchId`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.check_mode = True
    instance = _StubCapableOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.validate_switches_capable([SimpleNamespace(switch_ip="192.168.12.151")])

    warnings = rest_send.sender.ansible_module.warnings
    assert len(warnings) == 1
    assert "Capability preflight skipped in check mode" in warnings[0]
    assert "FDO12345ABC" in warnings[0]


def test_base_interface_00850() -> None:
    """
    # Summary

    Verify `validate_switches_capable` still raises a capability mismatch OUTSIDE `--check` mode (issue #302 regression
    guard): the softening behavior must be gated on `check_mode`.

    ## Test

    - `rest_send.check_mode` is False
    - Switches inventory resolves the target IP
    - `capableSwitches` returns 200 with an empty `switches` list
    - `validate_switches_capable` raises `RuntimeError` naming the offending `switchId`
    - No warning is recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubCapableOrchestrator(rest_send=rest_send)

    match = r"not capable of hosting interface_type='loopback' mode='managed'"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_switches_capable([SimpleNamespace(switch_ip="192.168.12.151")])

    assert rest_send.sender.ansible_module.warnings == []


def test_base_interface_00860() -> None:
    """
    # Summary

    Verify `preflight` delegates to `validate_switches_capable`. `NDStateMachine` calls `preflight` (the generic
    pre-mutation hook) rather than `validate_switches_capable` directly, so this guards the interface override that
    wires the two together.

    ## Test

    - `rest_send.check_mode` is True
    - Switches inventory resolves the target IP to `FDO12345ABC`
    - `capableSwitches` returns 200 with an empty `switches` list (the target is incapable)
    - `preflight` does NOT raise (check-mode softening, inherited from `validate_switches_capable`)
    - A warning mentioning the offending `switchId` is recorded -> proves `preflight` routed through `validate_switches_capable`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.check_mode = True
    instance = _StubCapableOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.preflight([SimpleNamespace(switch_ip="192.168.12.151")])

    warnings = rest_send.sender.ansible_module.warnings
    assert len(warnings) == 1
    assert "Capability preflight skipped in check mode" in warnings[0]
    assert "FDO12345ABC" in warnings[0]


# =============================================================================
# Test: preflight_create() policy-required-on-create guard (issue #350)
# =============================================================================


def _iface_model(
    switch_ip: str,
    interface_name: str,
    *,
    policy: bool = True,
    config_data: bool = True,
    network_os: bool = True,
):
    """Build a lightweight stand-in for an interface model instance for `preflight_create` tests.

    `preflight_create` reads `config_data` -> `network_os` -> `policy` via `getattr`, so a `SimpleNamespace`
    faithfully exercises the traversal without coupling these tests to any per-feature Pydantic model. Set
    `config_data=False` for an identifier-only item, or `policy=False` for a `config_data` with no policy.
    """
    if not config_data:
        config_data_obj = None
    else:
        network_os_obj = SimpleNamespace(policy=(SimpleNamespace() if policy else None)) if network_os else None
        config_data_obj = SimpleNamespace(network_os=network_os_obj)
    return SimpleNamespace(switch_ip=switch_ip, interface_name=interface_name, config_data=config_data_obj)


def test_base_interface_00900() -> None:
    """
    # Summary

    Verify `preflight_create` does not raise when every create item carries a policy.

    ## Test

    - Two items each have `config_data.network_os.policy` set
    - `preflight_create` does not raise

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    items = [
        _iface_model("192.168.12.151", "loopback100"),
        _iface_model("192.168.12.152", "loopback101"),
    ]
    with does_not_raise():
        instance.preflight_create(items)


def test_base_interface_00910() -> None:
    """
    # Summary

    Verify `preflight_create` raises `RuntimeError` for a create item with no `config_data` at all, naming the
    offending `switch_ip`, `interface_name`, and the fabric.

    ## Test

    - One item has `config_data` of None (identifier only)
    - `preflight_create` raises `RuntimeError` naming the switch_ip, interface_name, and fabric_1

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"without a policy.*fabric 'fabric_1'.*switch_ip=192\.168\.12\.151, interface_name=loopback100"
    with pytest.raises(RuntimeError, match=match):
        instance.preflight_create([_iface_model("192.168.12.151", "loopback100", config_data=False)])


def test_base_interface_00920() -> None:
    """
    # Summary

    Verify `preflight_create` raises when `config_data` is present but `policy` is None (the `config_data`-without-policy
    case, distinct from no `config_data` at all).

    ## Test

    - One item has `config_data.network_os` present but `policy` is None
    - `preflight_create` raises `RuntimeError` naming the offending interface

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"switch_ip=192\.168\.12\.151, interface_name=Vlan100"
    with pytest.raises(RuntimeError, match=match):
        instance.preflight_create([_iface_model("192.168.12.151", "Vlan100", policy=False)])


def test_base_interface_00930() -> None:
    """
    # Summary

    Verify `preflight_create` aggregates multiple offenders into a single `RuntimeError` naming each.

    ## Test

    - Two items both lack a policy
    - `preflight_create` raises one `RuntimeError` naming both interface_names

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    items = [
        _iface_model("192.168.12.151", "loopback100", config_data=False),
        _iface_model("192.168.12.152", "loopback101", policy=False),
    ]
    with pytest.raises(RuntimeError) as exc_info:
        instance.preflight_create(items)
    message = str(exc_info.value)
    assert "interface_name=loopback100" in message
    assert "interface_name=loopback101" in message


def test_base_interface_00940() -> None:
    """
    # Summary

    Verify `preflight_create` names only the policy-less offender and not the valid sibling in a mixed batch.

    ## Test

    - One item has a policy, one does not
    - `preflight_create` raises `RuntimeError` naming the offender only

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    items = [
        _iface_model("192.168.12.151", "loopback_ok"),
        _iface_model("192.168.12.152", "loopback_bad", config_data=False),
    ]
    with pytest.raises(RuntimeError) as exc_info:
        instance.preflight_create(items)
    message = str(exc_info.value)
    assert "interface_name=loopback_bad" in message
    assert "loopback_ok" not in message


def test_base_interface_00950() -> None:
    """
    # Summary

    Verify `preflight_create` is a no-op for an empty create set (the common case where a state run produces only updates).

    ## Test

    - `preflight_create([])` does not raise

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.preflight_create([])


def test_base_interface_00960() -> None:
    """
    # Summary

    Verify `preflight_create` still raises in `--check` mode. The guard is a deterministic input-validation error with no
    API dependency, so it fails fast in a dry-run rather than downgrading to a warning like the capability preflight.

    ## Test

    - `rest_send.check_mode` is True
    - A policy-less create item still raises `RuntimeError`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_create()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.check_mode = True
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with pytest.raises(RuntimeError, match=r"without a policy"):
        instance.preflight_create([_iface_model("192.168.12.151", "loopback100", config_data=False)])


# =============================================================================
# Test: preflight resolves switches even when capability preflight is opted out (PR #550 review)
# =============================================================================


def test_base_interface_00970() -> None:
    """
    # Summary

    Verify `preflight` resolves every target `switch_ip` even on an orchestrator that opts OUT of the capability preflight
    (`interface_type == ""`), so a `--check` run fails on an unknown switch exactly like a normal run would inside a mutation.

    ## Test

    - `_StubInterfaceOrchestrator` leaves `interface_type` as `""`
    - Switches inventory contains only `192.168.12.151`; `preflight` receives one known and one unknown IP
    - `RuntimeError` names the unknown IP; no capability GET is attempted (single fixture)

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._require_resolvable_switches()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    match = r"Cannot resolve switch_ip to switchId in fabric 'fabric_1' for: 10\.1\.1\.99\."
    with pytest.raises(RuntimeError, match=match):
        instance.preflight(
            [
                SimpleNamespace(switch_ip="192.168.12.151"),
                SimpleNamespace(switch_ip="10.1.1.99"),
            ]
        )


def test_base_interface_00980() -> None:
    """
    # Summary

    Verify `preflight` on an opted-out orchestrator passes when every `switch_ip` resolves, and still skips the capability
    endpoint (the switches-list fetch is the only request).

    ## Test

    - `_StubInterfaceOrchestrator` leaves `interface_type` as `""`
    - Switches inventory contains `192.168.12.151`; `preflight` receives that IP twice (deduplicated resolution)
    - No exception; only the switches-list fixture is consumed

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._require_resolvable_switches()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        instance.preflight(
            [
                SimpleNamespace(switch_ip="192.168.12.151"),
                SimpleNamespace(switch_ip="192.168.12.151"),
            ]
        )
    assert instance._require_resolvable_switches([SimpleNamespace(switch_ip="192.168.12.151")]) == {"FDO12345ABC"}


@pytest.mark.parametrize("deploy", [True, False])
def test_base_interface_00990(deploy: bool) -> None:
    """
    # Summary

    Verify `apply_config_actions` sets `deploy` from an explicit `config_actions.deploy` and returns the resolved value.

    ## Test

    - `params["config_actions"]["deploy"]` is set explicitly
    - `apply_config_actions(params)` returns that value
    - `instance.deploy` equals that value

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.apply_config_actions()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.apply_config_actions({"config_actions": {"deploy": deploy}})

    assert result is deploy
    assert instance.deploy is deploy


@pytest.mark.parametrize("params", [{}, {"config_actions": None}, {"config_actions": {}}])
def test_base_interface_01000(params: dict) -> None:
    """
    # Summary

    Verify `apply_config_actions` defaults `deploy` to `False` (deployment is opt-in) when `config_actions` is absent, `None`, or empty.

    ## Test

    - `config_actions` is omitted, `None`, or `{}`
    - `apply_config_actions(params)` returns `False`
    - `instance.deploy` is `False`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.apply_config_actions()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubInterfaceOrchestrator(rest_send=rest_send)
    instance.deploy = True  # prove the helper actively resets rather than relying on the class default

    with does_not_raise():
        result = instance.apply_config_actions(params)

    assert result is False
    assert instance.deploy is False


# =============================================================================
# Test: _check_xe_removal_discovered (PR #570 / #571 review)
# =============================================================================


def _xe_record(name: str, status: str | None, network_os_type: str = "ios-xe") -> dict:
    """Build a minimal interface-list record with the given `operData.operationalStatus` (key omitted when `None`)."""
    oper_data = {"operationalDescription": "Not discovered"} if status is None else {"operationalStatus": status}
    return {
        "interfaceName": name,
        "configData": {"networkOS": {"networkOSType": network_os_type}},
        "operData": oper_data,
    }


def _seeded_orchestrator(gen_responses: ResponseGenerator, records: list[dict]) -> _StubInterfaceOrchestrator:
    """Return a stub orchestrator whose inventory cache for CAT9KV1701 already holds `records` (no interface-list GET needed)."""
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(gen_responses))
    instance.state_snapshot._interfaces_by_switch["CAT9KV1701"] = {record["interfaceName"].lower(): record for record in records}
    return instance


def test_base_interface_01100() -> None:
    """
    # Summary

    Verify `_check_xe_removal_discovered` makes no request and does not raise when every removal candidate is discovered
    (`operationalStatus` `up` or `down`, case- and whitespace-tolerant), including a candidate the inventory does not list.

    ## Test

    - Candidates: port-channel101 (`up`), vlan980 (` Down `), port-channel999 (absent from the inventory)
    - No exception; no response is recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    instance = _seeded_orchestrator(
        ResponseGenerator(iter(())),
        [_xe_record("port-channel101", "up"), _xe_record("vlan980", " Down ")],
    )
    pairs = [
        ("Port-channel101", "CAT9KV1701"),
        ("vlan980", "CAT9KV1701"),
        ("port-channel999", "CAT9KV1701"),
    ]

    with does_not_raise():
        instance._check_xe_removal_discovered(pairs)

    assert len(instance.rest_send.responses) == 0


def test_base_interface_01110() -> None:
    """
    # Summary

    Verify `_check_xe_removal_discovered` ignores NX-OS interfaces: the discovery prerequisite is an IOS-XE behaviour, so an
    undiscovered NX-OS candidate triggers neither a request nor a failure.

    ## Test

    - Candidate port-channel501 is `nx-os` with `operationalStatus: unknown`
    - No exception; no response is recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    instance = _seeded_orchestrator(
        ResponseGenerator(iter(())),
        [_xe_record("port-channel501", "unknown", network_os_type="nx-os")],
    )

    with does_not_raise():
        instance._check_xe_removal_discovered([("port-channel501", "CAT9KV1701")])

    assert len(instance.rest_send.responses) == 0


def test_base_interface_01115() -> None:
    """
    # Summary

    Verify `_check_xe_removal_discovered` skips ND's staged-delete tombstone (`userDefined` / `interface_delete`). ND flips a
    tombstone's `operationalStatus` to `unknown` for several seconds after any deploy on the switch (lab 2026-11-10, 4.2.1.10), and
    its deployment history still ends with the create push, so the guard would refuse a removal ND has already accepted.

    ## Test

    - Candidate vlan983 is an `ios-xe` tombstone with `operationalStatus: unknown`
    - No exception; no deployment-history request is made

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    tombstone = _staged_delete_tombstone("Vlan983", "svi")
    tombstone["operData"] = {"operationalStatus": "unknown"}
    instance = _seeded_orchestrator(ResponseGenerator(iter(())), [tombstone])

    with does_not_raise():
        instance._check_xe_removal_discovered([("vlan983", "CAT9KV1701")])

    assert len(instance.rest_send.responses) == 0


def test_base_interface_01120() -> None:
    """
    # Summary

    Verify undiscovered IOS-XE candidates whose deployment history holds no push of their configuration are allowed: the intent was
    never deployed, so nothing is on the switch and removing it is safe. One history GET per candidate, filtered to its records and
    capped at `XE_HISTORY_MAX`; companion records ND files under the same entity (the SVI's `vlan 985`) are not a push of the
    interface and do not count.

    ## Test

    - Candidates port-channel120 and vlan985 are `ios-xe` with `operationalStatus: unknown`
    - port-channel120's history is empty; vlan985's holds only `vlan 985` records
    - No exception; exactly two requests, the last one the filtered, sorted, capped history GET for vlan985

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    - NDBaseInterfaceOrchestrator._xe_interface_deployed()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    instance = _seeded_orchestrator(
        ResponseGenerator(responses()),
        [_xe_record("port-channel120", "unknown"), _xe_record("vlan985", "unknown")],
    )

    with does_not_raise():
        instance._check_xe_removal_discovered([("Port-channel120", "CAT9KV1701"), ("vlan985", "CAT9KV1701")])

    assert len(instance.rest_send.responses) == 2
    path, query = instance.rest_send.path.split("?", 1)
    assert path == "/api/v1/manage/fabrics/fabric_1/switches/CAT9KV1701/deploymentHistory"
    assert set(query.split("&")) == {
        "filter=entityName%3Avlan985",
        "sort=completeTimestamp%3Adesc",
        "max=10",
    }


def test_base_interface_01125() -> None:
    """
    # Summary

    Verify an undiscovered IOS-XE candidate whose newest configuration push was a successful `no interface <name>` is allowed: the
    interface was removed from the switch and re-staged, so nothing is on the switch. The older create push does not count.

    ## Test

    - Candidate port-channel120 is `ios-xe` with `operationalStatus: unknown`
    - History (newest first): a successful `no interface Port-channel120`, then the create push
    - No exception; exactly one request

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    - NDBaseInterfaceOrchestrator._xe_interface_deployed()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    instance = _seeded_orchestrator(ResponseGenerator(responses()), [_xe_record("port-channel120", "unknown")])

    with does_not_raise():
        instance._check_xe_removal_discovered([("Port-channel120", "CAT9KV1701")])

    assert len(instance.rest_send.responses) == 1


@pytest.mark.parametrize(
    "status",
    ["unknown", None, "initializing"],
    ids=["unknown", "missing", "unrecognized"],
)
def test_base_interface_01130(status: str | None) -> None:
    """
    # Summary

    Verify an undiscovered IOS-XE candidate whose newest configuration push is a create fails the whole operation: its intent is on
    the switch, and ND generates the switch-side removal only once it has discovered the interface. A missing, `unknown` or
    unrecognized `operationalStatus` all count as not discovered. This is also the reviewer's corner: a deployed, undiscovered
    interface that was then edited without a deploy has the same history, so it is refused too.

    ## Test

    - Candidate port-channel101 is `ios-xe` with the parametrized `operationalStatus`
    - History holds the successful `interface Port-channel101` create push
    - `RuntimeError` names the interface, its status, and the retry condition; exactly one request

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    - NDBaseInterfaceOrchestrator._xe_interface_deployed()
    """

    def responses():
        yield responses_base_interface("test_base_interface_01130a")

    instance = _seeded_orchestrator(ResponseGenerator(responses()), [_xe_record("port-channel101", status)])

    match = r"Cannot remove IOS-XE interface.*Port-channel101.*has not finished discovering.*Retry after operationalStatus becomes up or down"
    with pytest.raises(RuntimeError, match=match):
        instance._check_xe_removal_discovered([("Port-channel101", "CAT9KV1701")])

    assert len(instance.rest_send.responses) == 1


@pytest.mark.parametrize("key", ["a", "b"], ids=["failed_removal_newest", "ascending_response_order"])
def test_base_interface_01135(key: str) -> None:
    """
    # Summary

    Verify the history verdict errs on the side of refusing: a `no interface <name>` push that did not succeed leaves the interface on
    the switch, and the newest push is chosen by its own `completeTimestamp`, so a response the controller did not sort newest-first
    still resolves to the create push.

    ## Test

    - `a`: newest record is `no interface Port-channel101` with `status: failed`, older one is the create push
    - `b`: records arrive oldest first: a successful removal, then a newer create push
    - `RuntimeError` names Port-channel101 in both cases

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._xe_interface_deployed()
    """

    def responses():
        yield responses_base_interface(f"test_base_interface_01135{key}")

    instance = _seeded_orchestrator(ResponseGenerator(responses()), [_xe_record("port-channel101", "unknown")])

    with pytest.raises(RuntimeError, match=r"Cannot remove IOS-XE interface.*Port-channel101"):
        instance._check_xe_removal_discovered([("Port-channel101", "CAT9KV1701")])


def test_base_interface_01140() -> None:
    """
    # Summary

    Verify each undiscovered candidate on a switch gets its own history GET, and that the failure names only the candidates whose
    configuration is on the switch.

    ## Test

    - Candidates port-channel120 (never deployed, empty history) and port-channel121 (create push in history), both `unknown`, same switch
    - `RuntimeError` names port-channel121 and not port-channel120
    - Exactly two requests

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    - NDBaseInterfaceOrchestrator._xe_interface_deployed()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")
        yield responses_base_interface(f"{method_name}b")

    instance = _seeded_orchestrator(
        ResponseGenerator(responses()),
        [
            _xe_record("port-channel120", "unknown"),
            _xe_record("port-channel121", "unknown"),
        ],
    )

    with pytest.raises(RuntimeError, match=r"port-channel121") as exc_info:
        instance._check_xe_removal_discovered([("port-channel120", "CAT9KV1701"), ("port-channel121", "CAT9KV1701")])

    assert "port-channel120" not in str(exc_info.value)
    assert len(instance.rest_send.responses) == 2


# =============================================================================
# Issue #597: acceptance hooks read the deploy queue and the delete-side queues
# =============================================================================


def test_base_interface_01200(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify `accepted_mutations` keeps exactly the submitted items whose `(interface_name, switch_id)` pair is deploy-queued, matching
    names case-insensitively and distinguishing switches with the same interface name (issue #597).

    ## Test

    - Deploy queue holds `("Loopback10", FDO12345ABC)` and `("loopback11", FDO67890DEF)`
    - Submitted: loopback10 on .151, loopback11 on .151, loopback11 on .152, loopback12 on .151
    - Returned: loopback10/.151 and loopback11/.152, in submission order

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.accepted_mutations()
    """
    _patch_switch_resolution(monkeypatch)
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._queue_deploy("Loopback10", "FDO12345ABC")
    instance._queue_deploy("loopback11", "FDO67890DEF")
    submitted = [_loopback_item("loopback10"), _loopback_item("loopback11"), _loopback_item("loopback11", "192.168.12.152"), _loopback_item("loopback12")]

    with does_not_raise():
        accepted = instance.accepted_mutations(submitted)

    assert [(item.interface_name, item.switch_ip) for item in accepted] == [("loopback10", "192.168.12.151"), ("loopback11", "192.168.12.152")]


def test_base_interface_01210(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify `accepted_mutations` treats an item whose `switch_ip` cannot be resolved as not accepted and never raises on the
    failure path (issue #597).

    ## Test

    - Deploy queue holds `("loopback10", FDO12345ABC)`
    - Submitted: loopback10 on .151 and loopback10 on an unknown IP
    - Returned: loopback10/.151 only; no exception

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.accepted_mutations()
    """
    _patch_switch_resolution(monkeypatch)
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._queue_deploy("loopback10", "FDO12345ABC")
    submitted = [_loopback_item("loopback10"), _loopback_item("loopback10", "10.0.0.9")]

    with does_not_raise():
        accepted = instance.accepted_mutations(submitted)

    assert [(item.interface_name, item.switch_ip) for item in accepted] == [("loopback10", "192.168.12.151")]


def test_base_interface_01220(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    # Summary

    Verify `unaccepted_removals` keeps exactly the items whose pair is still in a delete-side queue (`_unsent_delete_pairs`), so a
    removal the controller accepted (dequeued) is not restored to `after` (issue #597 delete side).

    ## Test

    - Remove queue holds `("loopback11", FDO12345ABC)` only (loopback10's removal was accepted and dequeued)
    - Submitted (the state machine's `removed`): loopback10 and loopback11 on .151
    - Returned: loopback11 only; an empty queue returns []

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.unaccepted_removals()
    - NDBaseInterfaceOrchestrator._unsent_delete_pairs()
    """
    _patch_switch_resolution(monkeypatch)
    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))
    instance._queue_remove("loopback11", "FDO12345ABC")
    removed = [_loopback_item("loopback10"), _loopback_item("loopback11")]

    with does_not_raise():
        unaccepted = instance.unaccepted_removals(removed)
    assert [item.interface_name for item in unaccepted] == ["loopback11"]

    instance._pending_removes.clear()
    assert instance.unaccepted_removals(removed) == []


# =============================================================================
# Test: _send_bulk_create_group (send-and-recover step, issue #595)
# =============================================================================


def test_base_interface_01300() -> None:
    """
    # Summary

    Verify `_send_bulk_create_group` returns a success outcome naming every submitted interface and queues no deploy.

    ## Test

    - One group of two items; POST returns an all-success 207
    - The outcome has no error, lists both names in request order, and carries the response DATA
    - `_pending_deploys` stays empty: queueing is the caller's decision

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._send_bulk_create_group()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with does_not_raise():
        outcome = instance._send_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20"))

    assert isinstance(outcome, BulkCreateOutcome)
    assert outcome.error is None
    assert outcome.accepted == ["loopback10", "loopback20"]
    assert outcome.result == {"results": [{"name": "loopback10", "status": "success"}, {"name": "loopback20", "status": "success"}]}
    assert instance._pending_deploys == []


def test_base_interface_01310() -> None:
    """
    # Summary

    Verify `_send_bulk_create_group` does not raise on a mixed 207: it returns the error and the names the controller accepted, and
    queues nothing.

    ## Test

    - One group of two items; POST returns 207 with loopback10 `success` and loopback20 `failed`
    - The outcome carries an exception, `accepted == ["loopback10"]`, `verb == "accepted"`
    - `_pending_deploys` stays empty

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._send_bulk_create_group()
    - NDBaseInterfaceOrchestrator._accepted_multistatus_names()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_base_interface(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = _StubBulkCreateOrchestrator(rest_send=rest_send)
    group_key = BulkCreateGroupKey(switch_id="FDO12345ABC", policy_type="loopback")

    with does_not_raise():
        outcome = instance._send_bulk_create_group(group_key, _bulk_items("loopback10", "loopback20"))

    assert isinstance(outcome.error, Exception)
    assert outcome.result is None
    assert outcome.accepted == ["loopback10"]
    assert outcome.verb == "accepted"
    assert instance._pending_deploys == []


@pytest.mark.parametrize(
    ("response", "expected_error"),
    [
        ([], "unexpected response type"),
        ({"interfaces": {}}, "expected a list"),
        ({"interfaces": ""}, "expected a list"),
        ({"interfaces": 0}, "expected a list"),
        ({"interfaces": [None]}, "non-object entry"),
    ],
    ids=[
        "non-object-response",
        "mapping-page",
        "string-page",
        "integer-page",
        "non-object-entry",
    ],
)
def test_base_interface_01150_rejects_malformed_paginated_responses(
    monkeypatch: pytest.MonkeyPatch,
    response,
    expected_error,
) -> None:
    """
    # Summary

    Verify the shared gathered interface paginator fails closed when the
    List Interfaces endpoint returns a malformed response or page.

    ## Test

    - A non-object response is rejected.
    - Falsy non-list interface pages are rejected.
    - A page containing a non-object entry is rejected.

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator._query_interfaces_with_lucene()
    """

    instance = _StubInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter(()))))

    monkeypatch.setattr(
        instance,
        "_request",
        lambda **kwargs: response,
    )

    with pytest.raises(RuntimeError, match=expected_error):
        instance._query_interfaces_with_lucene(
            "SERIAL-1",
            "interfaceType:ethernet",
        )


# =============================================================================
# Test: shared CRUD templates (issue #348)
# =============================================================================

_CRUD_SWITCH_IP = "192.168.12.151"
_CRUD_SWITCH_ID = "FDO12345ABC"
_CRUD_INTERFACES_PATH = f"/api/v1/manage/fabrics/fabric_1/switches/{_CRUD_SWITCH_ID}/interfaces"


class _StubCrudOrchestrator(_StubInterfaceOrchestrator):
    """Stub that relies on the base `NDBaseInterfaceOrchestrator` CRUD templates (issue #348) for every operation."""

    query_interface_type = "loopback"
    supports_bulk_create = True
    supports_bulk_delete = True
    create_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesPost
    delete_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesRemove

    def _managed_policy_types(self) -> set[str]:
        return {"loopback"}


class _StubCrudNoBulkOrchestrator(_StubCrudOrchestrator):
    """CRUD stub with both bulk flags disabled, used to verify the templates keep `requires_bulk_support`."""

    supports_bulk_create = False
    supports_bulk_delete = False


class _StubCrudNoQueryTypeOrchestrator(_StubCrudOrchestrator):
    """CRUD stub that forgets to set `query_interface_type`."""

    query_interface_type = ""


class _StubCrudNoManagedTypesOrchestrator(_StubInterfaceOrchestrator):  # pylint: disable=abstract-method
    """CRUD stub that sets `query_interface_type` but does not override `_managed_policy_types`."""

    query_interface_type = "loopback"


def _crud_patch_switch_resolution(monkeypatch) -> None:
    """Resolve every `switch_ip` to `_CRUD_SWITCH_ID` without a request, for every stub derived from `_StubInterfaceOrchestrator`."""
    monkeypatch.setattr(_StubInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: _CRUD_SWITCH_ID)


def _crud_loopback_item(interface_name: str = "loopback10") -> LoopbackInterfaceModel:
    """Return a validated NX-OS loopback model whose `to_payload()` carries a policy body."""
    return LoopbackInterfaceModel.from_config(
        {
            "switch_ip": _CRUD_SWITCH_IP,
            "interface_name": interface_name,
            "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"policy_type": "loopback", "admin_state": True}}},
        }
    )


def _crud_response(return_code: int, method: str, path: str, data, message: str = "OK") -> dict:
    """Return one synthetic controller response for the CRUD template tests."""
    return {"RETURN_CODE": return_code, "METHOD": method, "REQUEST_PATH": path, "MESSAGE": message, "DATA": data}


def _crud_instance(responses, cls=_StubCrudOrchestrator):
    """Build a CRUD stub over a `RestSend` that replays `responses`."""
    return cls(rest_send=_build_rest_send(ResponseGenerator(iter(responses))))


def test_crud_template_create_posts_wrapped_payload_and_queues_deploy(monkeypatch) -> None:
    """
    # Summary

    Verify the base `create` posts the model payload, stamped with `switchId`, inside an `interfaces` array to the per-switch
    interfaces endpoint and queues a deploy for the interface.

    ## Test

    - POST returns 200
    - The committed payload is `{"interfaces": [payload_with_switchId]}`, sent as POST to the switch interfaces path
    - `_pending_deploys` holds the interface pair

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.create()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([_crud_response(200, "POST", _CRUD_INTERFACES_PATH, {})])
    model = _crud_loopback_item()
    expected = model.to_payload()
    expected["switchId"] = _CRUD_SWITCH_ID

    with does_not_raise():
        instance.create(model)

    assert instance.rest_send.committed_payload == {"interfaces": [expected]}
    assert instance.rest_send.verb == HttpVerbEnum.POST
    assert instance.rest_send.path == _CRUD_INTERFACES_PATH
    assert instance._pending_deploys == [("loopback10", _CRUD_SWITCH_ID)]


def test_crud_template_create_calls_decorate_then_prepare_in_order(monkeypatch) -> None:
    """
    # Summary

    Verify the base `create` runs `_decorate_write_payload` before the request and `_prepare_deploy_context` after it, and that the
    decorated payload is the one sent.

    ## Test

    - `_decorate_write_payload`, `_request` and `_prepare_deploy_context` are replaced with recorders
    - Call order is decorate, request, prepare
    - The request body carries the key added by the decorator

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.create()
    - NDBaseInterfaceOrchestrator._decorate_write_payload()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([])
    calls: list[str] = []
    sent: list[dict] = []

    def decorate(payload, model_instance, switch_id):
        calls.append("decorate")
        payload["decorated"] = switch_id

    def request(path, verb, data=None, **kwargs):
        calls.append("request")
        sent.append(data)
        return {}

    def prepare(model_instance, switch_id):
        calls.append("prepare")

    monkeypatch.setattr(instance, "_decorate_write_payload", decorate)
    monkeypatch.setattr(instance, "_request", request)
    monkeypatch.setattr(instance, "_prepare_deploy_context", prepare)

    with does_not_raise():
        instance.create(_crud_loopback_item())

    assert calls == ["decorate", "request", "prepare"]
    assert sent[0]["interfaces"][0]["decorated"] == _CRUD_SWITCH_ID
    assert sent[0]["interfaces"][0]["switchId"] == _CRUD_SWITCH_ID


def test_crud_template_create_failure_wraps_and_queues_nothing(monkeypatch) -> None:
    """
    # Summary

    Verify a failed create is wrapped as `Create failed for <identifier>: ...` and queues no deploy.

    ## Test

    - POST returns 500
    - `RuntimeError` starts with `Create failed for `
    - `_pending_deploys` is empty

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.create()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([_crud_response(500, "POST", _CRUD_INTERFACES_PATH, {"message": "boom"}, "Internal Server Error")])

    with pytest.raises(RuntimeError, match=r"^Create failed for .*: "):
        instance.create(_crud_loopback_item())

    assert instance._pending_deploys == []


def test_crud_template_update_hook_order_and_context(monkeypatch) -> None:
    """
    # Summary

    Verify the base `update` runs its hooks in the documented order and hands the `_before_update` context to `_after_update_accepted`.

    ## Test

    - Every hook, `_request`, `_prepare_deploy_context` and `_queue_deploy` record their call
    - Order is before, request, on_accepted, prepare, queue, after
    - `_after_update_accepted` receives `"ctx"`; `_before_update` receives `previous_model`; the PUT path names the interface

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.update()
    - NDBaseInterfaceOrchestrator._before_update()
    - NDBaseInterfaceOrchestrator._on_update_accepted()
    - NDBaseInterfaceOrchestrator._after_update_accepted()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([])
    calls: list[str] = []
    seen: dict = {}
    previous = _crud_loopback_item()

    def before(model_instance, switch_id, previous_model):
        calls.append("before")
        seen["previous"] = previous_model
        return "ctx"

    def request(path, verb, data=None, **kwargs):
        calls.append("request")
        seen["path"] = path
        seen["verb"] = verb
        seen["data"] = data
        return {}

    def on_accepted(model_instance, switch_id):
        calls.append("on_accepted")

    def prepare(model_instance, switch_id):
        calls.append("prepare")

    original_queue = instance._queue_deploy

    def queue(interface_name, switch_id):
        calls.append("queue")
        original_queue(interface_name, switch_id)

    def after(model_instance, switch_id, context):
        calls.append("after")
        seen["context"] = context

    monkeypatch.setattr(instance, "_before_update", before)
    monkeypatch.setattr(instance, "_request", request)
    monkeypatch.setattr(instance, "_on_update_accepted", on_accepted)
    monkeypatch.setattr(instance, "_prepare_deploy_context", prepare)
    monkeypatch.setattr(instance, "_queue_deploy", queue)
    monkeypatch.setattr(instance, "_after_update_accepted", after)

    with does_not_raise():
        instance.update(_crud_loopback_item(), previous_model=previous)

    assert calls == ["before", "request", "on_accepted", "prepare", "queue", "after"]
    assert seen["context"] == "ctx"
    assert seen["previous"] is previous
    assert seen["path"].endswith("/interfaces/loopback10")
    assert seen["verb"] == HttpVerbEnum.PUT
    assert seen["data"]["switchId"] == _CRUD_SWITCH_ID
    assert "interfaces" not in seen["data"]
    assert instance._pending_deploys == [("loopback10", _CRUD_SWITCH_ID)]


def test_crud_template_update_after_hook_failure_keeps_deploy_queued(monkeypatch) -> None:
    """
    # Summary

    Verify a failure in `_after_update_accepted` is wrapped as `Update failed for <identifier>: ...` while the accepted PUT's deploy stays
    queued for the failure-path finalizer.

    ## Test

    - PUT returns 200; `_after_update_accepted` raises `RuntimeError("preview")`
    - `RuntimeError` matches `^Update failed for .*: preview$`
    - `_pending_deploys` still holds the interface pair

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.update()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([_crud_response(200, "PUT", f"{_CRUD_INTERFACES_PATH}/loopback10", {})])

    def after(model_instance, switch_id, context):
        raise RuntimeError("preview")

    monkeypatch.setattr(instance, "_after_update_accepted", after)

    with pytest.raises(RuntimeError, match=r"^Update failed for .*: preview$"):
        instance.update(_crud_loopback_item())

    assert instance._pending_deploys == [("loopback10", _CRUD_SWITCH_ID)]


def test_crud_template_delete_uses_delete_side_name_and_delete_context(monkeypatch) -> None:
    """
    # Summary

    Verify the base `delete` queues the `_delete_side_name` spelling for remove and deploy after running `_prepare_delete_context`, and
    sends no request.

    ## Test

    - `_delete_side_name` returns `Loopback10`; `_prepare_delete_context` records its arguments
    - `_pending_removes` and `_pending_deploys` both hold `("Loopback10", switch_id)`
    - No response was recorded

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.delete()
    - NDBaseInterfaceOrchestrator._delete_side_name()
    - NDBaseInterfaceOrchestrator._prepare_delete_context()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([])
    model = _crud_loopback_item()
    recorded: list[tuple] = []

    monkeypatch.setattr(instance, "_delete_side_name", lambda model_instance: "Loopback10")
    monkeypatch.setattr(instance, "_prepare_delete_context", lambda model_instance, name, switch_id: recorded.append((model_instance, name, switch_id)))

    with does_not_raise():
        result = instance.delete(model)

    assert result is None
    assert recorded == [(model, "Loopback10", _CRUD_SWITCH_ID)]
    assert instance._pending_removes == [("Loopback10", _CRUD_SWITCH_ID)]
    assert instance._pending_deploys == [("Loopback10", _CRUD_SWITCH_ID)]
    assert instance.rest_send.response_count == 0


def test_crud_template_delete_bulk_is_the_delete_loop_and_respects_flag(monkeypatch) -> None:
    """
    # Summary

    Verify the base `delete_bulk` queues every model exactly as `delete` would, and stays gated by `supports_bulk_delete`.

    ## Test

    - Two models: both pairs land in `_pending_removes` and `_pending_deploys`, with the default delete-side name
    - A stub with `supports_bulk_delete = False` raises `AttributeError`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.delete_bulk()
    - NDBaseInterfaceOrchestrator._delete_side_name()
    """
    _crud_patch_switch_resolution(monkeypatch)
    instance = _crud_instance([])

    with does_not_raise():
        instance.delete_bulk([_crud_loopback_item("loopback10"), _crud_loopback_item("loopback20")])

    expected = [("loopback10", _CRUD_SWITCH_ID), ("loopback20", _CRUD_SWITCH_ID)]
    assert instance._pending_removes == expected
    assert instance._pending_deploys == expected
    assert instance.rest_send.response_count == 0

    disabled = _crud_instance([], cls=_StubCrudNoBulkOrchestrator)
    with pytest.raises(AttributeError, match=r"supports_bulk_delete"):
        disabled.delete_bulk([_crud_loopback_item()])


def test_crud_template_create_bulk_groups_and_wraps(monkeypatch) -> None:
    """
    # Summary

    Verify the base `create_bulk` posts one request per bulk-create group, stays gated by `supports_bulk_create`, and wraps a mixed 207
    as `Bulk create failed: ...` while the accepted item stays queued for deploy.

    ## Test

    - Two models on one switch: one POST carrying both payloads; both pairs queued
    - A stub with `supports_bulk_create = False` raises `AttributeError`
    - Mixed 207 (loopback10 success, loopback20 failed): `RuntimeError` names the accepted item; only loopback10 is queued

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator.bulk_create_groups()
    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    """
    _crud_patch_switch_resolution(monkeypatch)
    success = {"results": [{"name": "loopback10", "status": "success"}, {"name": "loopback20", "status": "success"}]}
    instance = _crud_instance([_crud_response(207, "POST", _CRUD_INTERFACES_PATH, success, "Multi-Status")])

    with does_not_raise():
        result = instance.create_bulk([_crud_loopback_item("loopback10"), _crud_loopback_item("loopback20")])

    assert len(result) == 1
    assert instance.rest_send.response_count == 1
    assert [item["interfaceName"] for item in instance.rest_send.committed_payload["interfaces"]] == ["loopback10", "loopback20"]
    assert instance._pending_deploys == [("loopback10", _CRUD_SWITCH_ID), ("loopback20", _CRUD_SWITCH_ID)]

    disabled = _crud_instance([], cls=_StubCrudNoBulkOrchestrator)
    with pytest.raises(AttributeError, match=r"supports_bulk_create"):
        disabled.create_bulk([_crud_loopback_item()])

    mixed = {"results": [{"name": "loopback10", "status": "success"}, {"name": "loopback20", "status": "failed", "message": "rejected"}]}
    partial = _crud_instance([_crud_response(207, "POST", _CRUD_INTERFACES_PATH, mixed, "Multi-Status")])

    with pytest.raises(RuntimeError, match=r"(?s)^Bulk create failed: .*accepted \['loopback10'\]"):
        partial.create_bulk([_crud_loopback_item("loopback10"), _crud_loopback_item("loopback20")])

    assert partial._pending_deploys == [("loopback10", _CRUD_SWITCH_ID)]


def test_crud_template_query_one_path_and_wrap(monkeypatch) -> None:
    """
    # Summary

    Verify the base `query_one` GETs the per-interface path and wraps a failure as `Query failed for <identifier>: ...`.

    ## Test

    - GET 200: the request path names the interface and the verb is GET
    - GET 404 (no `not_found_ok`): `RuntimeError` starts with `Query failed for `

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.query_one()
    """
    _crud_patch_switch_resolution(monkeypatch)
    path = f"{_CRUD_INTERFACES_PATH}/loopback10"
    instance = _crud_instance(
        [
            _crud_response(200, "GET", path, {"interfaceName": "loopback10"}),
            _crud_response(404, "GET", path, {}, "Not Found"),
        ]
    )

    with does_not_raise():
        instance.query_one(_crud_loopback_item())

    assert instance.rest_send.path == path
    assert instance.rest_send.verb == HttpVerbEnum.GET

    with pytest.raises(RuntimeError, match=r"^Query failed for .*: "):
        instance.query_one(_crud_loopback_item())


def test_crud_template_query_all_filters_and_leaves_cache_pristine(monkeypatch) -> None:
    """
    # Summary

    Verify the base `query_all` keeps only records whose `interfaceType` is `query_interface_type` and whose policy type is managed, and
    stamps `switchIp` on a shallow copy so the cached record stays untouched.

    ## Test

    - Cache holds loopback/loopback, loopback/underlayLoopback and ethernet/trunkHost on one switch
    - Only the loopback/loopback record is returned, with `switchIp`
    - The cached record has no `switchIp` key and is not the returned object

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator._managed_records()
    - NDBaseInterfaceOrchestrator._policy_type_of()
    """
    instance = _crud_instance([])

    def record(name: str, interface_type: str, policy_type: str) -> dict:
        return {
            "interfaceName": name,
            "interfaceType": interface_type,
            "configData": {"networkOS": {"policy": {"policyType": policy_type}}},
        }

    inventory = {
        "loopback10": record("loopback10", "loopback", "loopback"),
        "loopback0": record("loopback0", "loopback", "underlayLoopback"),
        "ethernet1/1": record("Ethernet1/1", "ethernet", "trunkHost"),
    }
    _seed_shared_inventory(instance, _CRUD_SWITCH_ID, inventory)
    monkeypatch.setattr(instance, "_switches_to_query", lambda: {_CRUD_SWITCH_IP: _CRUD_SWITCH_ID})
    monkeypatch.setattr(_StubCrudOrchestrator, "validate_prerequisites", lambda self: None)

    with does_not_raise():
        result = instance.query_all()

    cached = instance._switch_interfaces_cache[_CRUD_SWITCH_ID]["loopback10"]
    assert result == [{**inventory["loopback10"], "switchIp": _CRUD_SWITCH_IP}]
    assert "switchIp" not in cached
    assert result[0] is not cached
    assert instance.rest_send.response_count == 0


def test_crud_template_query_all_gathered_scans_whole_fabric(monkeypatch) -> None:
    """
    # Summary

    Verify the base `query_all` scans every switch in the fabric for `state: gathered`, whatever `config` names, and does not consult
    `_switches_to_query`.

    ## Test

    - `state` is `gathered` and `config` names only the first of two fabric switches
    - Each switch's cache holds one managed loopback
    - Both records are returned, each stamped with its own `switchIp`
    - `_switches_to_query` is never called

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.query_all()
    """
    instance = _crud_instance([])
    instance.rest_send.params["state"] = "gathered"
    instance.rest_send.params["config"] = [{"switch_ip": _CRUD_SWITCH_IP}]
    other_ip, other_id = "192.168.12.152", "FDO67890DEF"
    instance._fabric_context = SimpleNamespace(fabric_name="fabric_1", switch_map={_CRUD_SWITCH_IP: _CRUD_SWITCH_ID, other_ip: other_id})

    def record(name: str) -> dict:
        return {"interfaceName": name, "interfaceType": "loopback", "configData": {"networkOS": {"policy": {"policyType": "loopback"}}}}

    _seed_shared_inventory(instance, _CRUD_SWITCH_ID, {"loopback10": record("loopback10")})
    _seed_shared_inventory(instance, other_id, {"loopback20": record("loopback20")})
    monkeypatch.setattr(_StubCrudOrchestrator, "validate_prerequisites", lambda self: None)

    def fail_switches_to_query():
        raise AssertionError("_switches_to_query must not scope a gathered query")

    monkeypatch.setattr(instance, "_switches_to_query", fail_switches_to_query)

    with does_not_raise():
        result = instance.query_all()

    assert result == [{**record("loopback10"), "switchIp": _CRUD_SWITCH_IP}, {**record("loopback20"), "switchIp": other_ip}]
    assert instance.rest_send.response_count == 0


def test_crud_template_query_all_requires_query_interface_type() -> None:
    """
    # Summary

    Verify the base `query_all` refuses a subclass that left `query_interface_type` empty, before the `Query all failed` wrap.

    ## Test

    - Stub with `query_interface_type = ""`
    - `RuntimeError` names `query_interface_type` and does not start with `Query all failed`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.query_all()
    """
    instance = _crud_instance([], cls=_StubCrudNoQueryTypeOrchestrator)

    with pytest.raises(RuntimeError, match=r"query_interface_type") as exc_info:
        instance.query_all()

    assert not str(exc_info.value).startswith("Query all failed")
    assert instance.rest_send.response_count == 0


def test_crud_template_query_all_surfaces_not_implemented_managed_types() -> None:
    """
    # Summary

    Verify the base `query_all` surfaces the base `_managed_policy_types` `NotImplementedError` unwrapped.

    ## Test

    - Stub sets `query_interface_type` but does not override `_managed_policy_types`
    - `NotImplementedError` matches `Subclasses must implement _managed_policy_types`

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.query_all()
    - NDBaseInterfaceOrchestrator._managed_policy_types()
    """
    instance = _crud_instance([], cls=_StubCrudNoManagedTypesOrchestrator)

    with pytest.raises(NotImplementedError, match=r"Subclasses must implement _managed_policy_types"):
        instance.query_all()

    assert instance.rest_send.response_count == 0
