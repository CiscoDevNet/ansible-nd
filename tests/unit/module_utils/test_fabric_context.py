# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for fabric_context.py.

Verifies that `FabricContext` drives `RestSend` correctly for the fabric summary
and switches list endpoints, surfaces 404s as "fabric not found", parses the
`fabricManagementIp` -> `switchId` mapping, and raises `RuntimeError` from
`validate_for_mutation` when the fabric is missing.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines

from __future__ import annotations

import inspect

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, PlatformType
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext, _Sentinel
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import load_fixture
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_fabric_context(key: str):
    """Load fixture data for fabric_context tests."""
    return load_fixture("test_fabric_context")[key]


def _build_rest_send(gen_responses: ResponseGenerator) -> RestSend:
    """Build a RestSend instance wired to a file-based Sender and ResponseHandler."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    rest_send = RestSend({"check_mode": False})
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


# =============================================================================
# Test: FabricContext initialization
# =============================================================================


def test_fabric_context_00010() -> None:
    """
    # Summary

    Verify `FabricContext` initializes with `rest_send` and `fabric_name` without fetching.

    ## Test

    - `fabric_name` returns the value passed at construction
    - No HTTP calls are made during `__init__`

    ## Classes and Methods

    - FabricContext.__init__()
    - FabricContext.fabric_name
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    assert instance.fabric_name == "fabric_1"
    # Internal sentinels indicate data has not been fetched yet.
    assert instance._switch_map is None  # pylint: disable=protected-access


# =============================================================================
# Test: fabric_summary / fabric_exists
# =============================================================================


def test_fabric_context_00100() -> None:
    """
    # Summary

    Verify `fabric_summary` fetches and caches the fabric detail dict.

    ## Test

    - GET to `/api/v1/manage/fabrics/{fabric_name}/summary` returns 200 with DATA
    - `fabric_summary` returns the DATA dict
    - `fabric_exists` returns True
    - Second access does not re-fetch (cache hit)

    ## Classes and Methods

    - FabricContext.fabric_summary
    - FabricContext.fabric_exists
    - FabricContext._query_get
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        summary = instance.fabric_summary
        exists = instance.fabric_exists()
        # Cache hit: should not consume another response.
        cached = instance.fabric_summary

    assert summary == {"name": "fabric_1", "ownerCluster": "cluster_a"}
    assert exists is True
    assert cached is summary


def test_fabric_context_00110() -> None:
    """
    # Summary

    Verify `fabric_summary` returns None on 404 and `fabric_exists` returns False.

    ## Test

    - GET returns 404 -> `_query_get` returns `{}`
    - `fabric_summary` stores `None` and returns `None`
    - `fabric_exists` returns False

    ## Classes and Methods

    - FabricContext.fabric_summary
    - FabricContext.fabric_exists
    - FabricContext._query_get
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
        summary = instance.fabric_summary
        exists = instance.fabric_exists()

    assert summary is None
    assert exists is False


def test_fabric_context_00170() -> None:
    """
    # Summary

    Verify `fabric_summary` fails closed when a 200 response body carries an embedded `code` error key (issue #400).

    ## Test

    - GET (summary) returns 200 with DATA `{"code": 404, "message": "..."}`
    - `fabric_summary` raises `RuntimeError` rather than accepting the payload as a valid summary

    ## Classes and Methods

    - FabricContext.fabric_summary
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    match = r"returned an embedded error instead of a fabric summary"
    with pytest.raises(RuntimeError, match=match):
        result = instance.fabric_summary  # pylint: disable=unused-variable


def test_fabric_context_00180() -> None:
    """
    # Summary

    Verify a fetched-but-absent (`None`) fabric summary is cached, so repeated reads do not re-issue the GET.

    `None` is a legitimate fetched value here ("the fabric does not exist"), so `_fabric_summary` cannot use `None` to
    mean "not yet fetched" — it is initialized to the `_Sentinel.UNSET` sentinel instead. Without that sentinel every
    `fabric_exists()` call against a nonexistent fabric re-queries the controller.

    ## Test

    - GET (summary) returns 404 exactly once; the fixture supplies a single response
    - `fabric_summary` and `fabric_exists` are read repeatedly
    - Every read is served from cache; a second GET would exhaust the response generator and fail the test

    ## Classes and Methods

    - FabricContext.fabric_summary
    - FabricContext.fabric_exists
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
        assert instance._fabric_summary is _Sentinel.UNSET  # pylint: disable=protected-access
        first = instance.fabric_summary
        # The cached value is now None (fetched, absent) -- these reads must not re-query.
        second = instance.fabric_summary
        exists_first = instance.fabric_exists()
        exists_second = instance.fabric_exists()

    assert first is None
    assert second is None
    assert exists_first is False
    assert exists_second is False
    assert instance._fabric_summary is None  # pylint: disable=protected-access


def test_fabric_context_00190() -> None:
    """
    # Summary

    Verify `invalidate` clears a cached-absent (`None`) fabric summary rather than pinning it, so a fabric created
    after the first read is observed on the next access.

    Guards the sentinel's reset path: `invalidate` must restore `_Sentinel.UNSET`, not `None`, or the summary would be
    treated as already-fetched-and-absent forever.

    ## Test

    - GET (summary) returns 404; `fabric_summary` caches `None`
    - `invalidate` is called
    - GET (summary) returns 200; `fabric_summary` re-fetches and returns the new summary

    ## Classes and Methods

    - FabricContext.fabric_summary
    - FabricContext.invalidate
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")
        yield responses_fabric_context(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
        before = instance.fabric_summary
        instance.invalidate()
        assert instance._fabric_summary is _Sentinel.UNSET  # pylint: disable=protected-access
        after = instance.fabric_summary

    assert before is None
    assert after is not None
    assert after.get("name") == "missing_fabric"


# =============================================================================
# Test: fabric_is_deployment_frozen
# =============================================================================


def test_fabric_context_00120() -> None:
    """
    # Summary

    Verify `fabric_is_deployment_frozen` returns True when `fabricStatus` in the summary is "frozen".

    ## Test

    - GET (summary) returns 200 with `fabricStatus: "frozen"`
    - `fabric_is_deployment_frozen()` returns True
    - No additional API call is made (state is read from the cached summary)

    ## Classes and Methods

    - FabricContext.fabric_is_deployment_frozen
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        result = instance.fabric_is_deployment_frozen()

    assert result is True


def test_fabric_context_00130() -> None:
    """
    # Summary

    Verify `fabric_is_deployment_frozen` returns False when `fabricStatus` is "default" and the summary cache prevents
    a second fetch on subsequent calls.

    ## Test

    - GET (summary) returns 200 with `fabricStatus: "default"`
    - `fabric_is_deployment_frozen()` returns False
    - A second call returns False without consuming another response (summary cache hit)

    ## Classes and Methods

    - FabricContext.fabric_is_deployment_frozen
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        first = instance.fabric_is_deployment_frozen()
        cached = instance.fabric_is_deployment_frozen()

    assert first is False
    assert cached is False


# =============================================================================
# Test: fabric_is_local
# =============================================================================


def test_fabric_context_00140() -> None:
    """
    # Summary

    Verify `fabric_is_local` returns True when the summary reports `local: true`.

    ## Test

    - GET (summary) returns 200 with `local: true`
    - `fabric_is_local()` returns True

    ## Classes and Methods

    - FabricContext.fabric_is_local
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        result = instance.fabric_is_local()

    assert result is True


def test_fabric_context_00150() -> None:
    """
    # Summary

    Verify `fabric_is_local` returns False when the summary reports `local: false` (fabric owned by a different controller in the cluster).

    ## Test

    - GET (summary) returns 200 with `local: false`
    - `fabric_is_local()` returns False

    ## Classes and Methods

    - FabricContext.fabric_is_local
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        result = instance.fabric_is_local()

    assert result is False


def test_fabric_context_00160() -> None:
    """
    # Summary

    Verify `fabric_is_local` defaults to True when the `local` field is absent from the summary (older API / single-controller setup).

    ## Test

    - GET (summary) returns 200 without a `local` field
    - `fabric_is_local()` returns True

    ## Classes and Methods

    - FabricContext.fabric_is_local
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        result = instance.fabric_is_local()

    assert result is True


# =============================================================================
# Test: switch_map / get_switch_id
# =============================================================================


def test_fabric_context_00200() -> None:
    """
    # Summary

    Verify `switch_map` builds a `fabricManagementIp -> switchId` dict from the switches list.

    ## Test

    - GET to `/api/v1/manage/fabrics/{fabric_name}/switches` returns two switches
    - `switch_map` contains both IPs mapped to their switchIds
    - `get_switch_id` resolves known IPs
    - `get_switch_id` raises `RuntimeError` for unknown IP

    ## Classes and Methods

    - FabricContext.switch_map
    - FabricContext.get_switch_id
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        switch_map = instance.switch_map

    assert switch_map == {
        "192.168.12.151": "FDO12345ABC",
        "192.168.12.152": "FDO12345ABD",
    }
    assert instance.get_switch_id("192.168.12.151") == "FDO12345ABC"
    assert instance.get_switch_id("192.168.12.152") == "FDO12345ABD"

    match = r"No switch found with fabricManagementIp '10\.0\.0\.1' in fabric 'fabric_1'"
    with pytest.raises(RuntimeError, match=match):
        instance.get_switch_id("10.0.0.1")


def test_fabric_context_00210() -> None:
    """
    # Summary

    Verify `switch_map_by_id` builds a `switchId -> fabricManagementIp` dict and `get_switch_ip` resolves switch IDs.

    ## Test

    - GET to `/api/v1/manage/fabrics/{fabric_name}/switches` returns two switches
    - `switch_map_by_id` contains both switchIds mapped to their IPs
    - `get_switch_ip` resolves known switchIds
    - `get_switch_ip` raises `RuntimeError` for unknown switchId

    ## Classes and Methods

    - FabricContext.switch_map_by_id
    - FabricContext.get_switch_ip
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        switch_map_by_id = instance.switch_map_by_id

    assert switch_map_by_id == {
        "FDO12345ABC": "192.168.12.151",
        "FDO12345ABD": "192.168.12.152",
    }
    assert instance.get_switch_ip("FDO12345ABC") == "192.168.12.151"
    assert instance.get_switch_ip("FDO12345ABD") == "192.168.12.152"

    match = r"No switch found with switchId 'FDO99999XYZ' in fabric 'fabric_1'"
    with pytest.raises(RuntimeError, match=match):
        instance.get_switch_ip("FDO99999XYZ")


@pytest.mark.parametrize(
    ("status", "expected"),
    (
        ("inSync", True),
        ("In-Sync", True),
        ("SYNCHRONIZED", True),
        ("outOfSync", False),
        ("Out-of-Sync", False),
        ("not_synchronized", False),
        ("pending", False),
        ("Pending", False),
        ("NA", None),
        (None, None),
    ),
)
def test_fabric_context_00211(status, expected) -> None:
    """Verify in-sync, deploy-needed, and unknown controller synchronization spellings normalize safely."""
    assert FabricContext._normalize_config_sync_status(status) is expected


def test_fabric_context_00212() -> None:
    """Verify nested and top-level switch status reuse the switch-list cache without another GET."""
    method_name = "test_fabric_context_00200"

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    assert instance.switch_map["192.168.12.151"] == "FDO12345ABC"
    assert instance.switch_config_in_sync("FDO12345ABC") is None

    instance._switch_records_by_id = {
        "FDO12345ABC": {"switchId": "FDO12345ABC", "additionalData": {"configSyncStatus": "Out-of-Sync"}},
        "FDO12345ABD": {"switchId": "FDO12345ABD", "configSyncStatus": "In_Sync"},
        "FDO12345ABE": {
            "switchId": "FDO12345ABE",
            "additionalData": {"configSyncStatus": "NA"},
            "configSyncStatus": "outOfSync",
        },
        "FDO12345ABF": {"switchId": "FDO12345ABF", "additionalData": {"configSyncStatus": "Pending"}},
    }

    assert instance.switch_config_in_sync("FDO12345ABC") is False
    assert instance.switch_config_in_sync("FDO12345ABD") is True
    assert instance.switch_config_in_sync("FDO12345ABE") is False
    assert instance.switch_config_in_sync("FDO12345ABF") is False
    assert instance.switch_config_in_sync("UNKNOWN") is None


def test_fabric_context_00220() -> None:
    """
    # Summary

    Verify `invalidate` drops cached state so the next switch_map access re-fetches from the API.

    ## Test

    - First `switch_map` access fetches the one-switch response and caches it
    - `invalidate()` is called
    - Second `switch_map` access fetches the two-switch response and reflects the new state
    - Both IP- and ID-keyed maps are refreshed

    ## Classes and Methods

    - FabricContext.invalidate
    - FabricContext.switch_map
    - FabricContext.switch_map_by_id
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")
        yield responses_fabric_context(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    with does_not_raise():
        first_map = instance.switch_map
        instance.invalidate()
        second_map = instance.switch_map
        second_map_by_id = instance.switch_map_by_id

    assert first_map == {"192.168.12.151": "FDO12345ABC"}
    assert second_map == {
        "192.168.12.151": "FDO12345ABC",
        "192.168.12.152": "FDO12345ABD",
    }
    assert second_map_by_id == {
        "FDO12345ABC": "192.168.12.151",
        "FDO12345ABD": "192.168.12.152",
    }


def test_fabric_context_00230() -> None:
    """
    # Summary

    Verify `switches` retains the raw switch records and `get_platform_type` resolves each switch's `platformType`
    (nested under `additionalData`) to a `PlatformType`.

    ## Test

    - GET (switches) returns four switches: nx-os, ios-xe, one with no `additionalData`, and sonic
    - `switches` returns the raw four-record list
    - `get_platform_type` returns `PlatformType.NX_OS` / `PlatformType.IOS_XE` for the first two
    - `get_platform_type` returns `None` for the switch that reports no `platformType`
    - `get_platform_type` returns `PlatformType.SONIC` for the sonic switch (guards the omitted-member defect:
      an unrecognized value falls through `try/except ValueError` to `None`, silently hiding the platform)
    - `get_platform_type` raises `RuntimeError` for an IP not in the fabric

    ## Classes and Methods

    - FabricContext.switches
    - FabricContext.get_platform_type
    - FabricContext._load_switch_maps
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        switches = instance.switches

    assert len(switches) == 4
    assert switches[0]["switchId"] == "FDO12345ABC"
    # `switches` returns a shallow copy: mutating it must not corrupt the cache.
    switches.append({"fabricManagementIp": "10.0.0.9", "switchId": "BOGUS"})
    assert len(instance.switches) == 4
    assert instance.get_platform_type("192.168.12.151") == PlatformType.NX_OS
    assert instance.get_platform_type("192.168.12.152") == PlatformType.IOS_XE
    # Switch exists but reports no platformType -> None (not a raise).
    assert instance.get_platform_type("192.168.12.153") is None
    # SONIC must resolve rather than falling through to None (omitted-member defect).
    assert instance.get_platform_type("192.168.12.154") == PlatformType.SONIC

    match = r"No switch found with fabricManagementIp '10\.0\.0\.1' in fabric 'fabric_1'"
    with pytest.raises(RuntimeError, match=match):
        instance.get_platform_type("10.0.0.1")


def test_fabric_context_00240() -> None:
    """
    # Summary

    Verify `switch_map` fails closed when a 200 switches response body carries an embedded `code` error key.

    ## Test

    - GET (switches) returns 200 with DATA `{"code": 500, "message": "..."}`
    - `switch_map` raises `RuntimeError` rather than accepting the payload as empty switch inventory

    ## Classes and Methods

    - FabricContext.switch_map
    - FabricContext._load_switch_maps
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    match = r"returned an embedded error instead of switch inventory"
    with pytest.raises(RuntimeError, match=match):
        result = instance.switch_map  # pylint: disable=unused-variable


def test_fabric_context_00250() -> None:
    """
    # Summary

    Verify a switches-endpoint 404 for a nonexistent fabric raises "fabric not found" rather than a misleading
    "switch not found" (issue #399). The 404 is confirmed against `fabric_summary` before raising.

    ## Test

    - GET (switches) returns 404
    - `_load_switch_maps` consults `fabric_summary` (also 404) and raises the fabric-level error
    - The message matches `validate_for_mutation`'s "fabric not found" wording

    ## Classes and Methods

    - FabricContext.switch_map
    - FabricContext._load_switch_maps
    - FabricContext.fabric_exists
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")  # switches 404
        yield responses_fabric_context(f"{method_name}b")  # summary 404 (fabric_exists confirmation)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
    match = r"Fabric 'missing_fabric' not found"
    with pytest.raises(RuntimeError, match=match):
        result = instance.switch_map  # pylint: disable=unused-variable


# =============================================================================
# Test: validate_for_read
# =============================================================================


def test_fabric_context_00290(monkeypatch) -> None:
    """
    Verify reads are allowed during deployment freeze, writes remain blocked,
    and both checks reuse the same cached fabric summary.
    """
    instance = FabricContext(
        rest_send=object(),
        fabric_name="fabric_1",
    )
    queried_paths = []

    def fake_query_get(path):
        queried_paths.append(path)
        return {
            "local": True,
            "fabricStatus": "frozen",
        }

    monkeypatch.setattr(instance, "_query_get", fake_query_get)

    instance.validate_for_read()
    instance.validate_for_read()

    assert len(queried_paths) == 1

    with pytest.raises(
        RuntimeError,
        match=r"Fabric 'fabric_1' is in deployment freeze mode",
    ):
        instance.validate_for_mutation()

    # validate_for_mutation() must reuse the already-cached summary.
    assert len(queried_paths) == 1


# =============================================================================
# Test: validate_for_mutation
# =============================================================================


def test_fabric_context_00300() -> None:
    """
    # Summary

    Verify `validate_for_mutation` is a no-op when the fabric exists, is local, and is not in deployment freeze mode.

    ## Test

    - GET (summary) returns 200 with `local: true` and `fabricStatus: "default"`
    - `validate_for_mutation` does not raise

    ## Classes and Methods

    - FabricContext.validate_for_mutation
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
        instance.validate_for_mutation()


def test_fabric_context_00310() -> None:
    """
    # Summary

    Verify `validate_for_mutation` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - GET summary returns 404
    - `validate_for_mutation` raises with a message referencing the fabric name

    ## Classes and Methods

    - FabricContext.validate_for_mutation
    """
    method_name = inspect.stack()[0][3]
    key = f"{method_name}a"

    def responses():
        yield responses_fabric_context(key)

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
    match = r"Fabric 'missing_fabric' not found"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_for_mutation()


def test_fabric_context_00320() -> None:
    """
    # Summary

    Verify `validate_for_mutation` raises `RuntimeError` when the fabric is in deployment freeze mode.

    ## Test

    - GET (summary) returns 200 with `fabricStatus: "frozen"`
    - `validate_for_mutation` raises with a message that mentions deployment freeze and the fabric name

    ## Classes and Methods

    - FabricContext.validate_for_mutation
    - FabricContext.fabric_is_deployment_frozen
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    match = r"Fabric 'fabric_1' is in deployment freeze mode"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_for_mutation()


def test_fabric_context_00330() -> None:
    """
    # Summary

    Verify `validate_for_mutation` raises `RuntimeError` when the fabric is owned by a different controller in the cluster.

    ## Test

    - GET (summary) returns 200 with `local: false`
    - `validate_for_mutation` raises with a message that mentions a different controller and the fabric name

    ## Classes and Methods

    - FabricContext.validate_for_mutation
    - FabricContext.fabric_is_local
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    match = r"Fabric 'fabric_1' is owned by a different controller"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_for_mutation()


# =============================================================================
# Test: validate_for_read
# =============================================================================


def test_fabric_context_00400() -> None:
    """
    # Summary

    Verify `validate_for_read` does not raise when the fabric is in deployment freeze mode.

    ## Test

    - GET (summary) returns 200 with `local: true` and `fabricStatus: frozen`
    - `validate_for_read` is a no-op: deployment freeze blocks configuration changes reaching the
      switches, and does not prevent reading existing configuration

    ## Classes and Methods

    - FabricContext.validate_for_read
    - FabricContext.fabric_is_deployment_frozen
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    with does_not_raise():
        instance.validate_for_read()


def test_fabric_context_00410() -> None:
    """
    # Summary

    Verify `validate_for_read` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - GET (summary) returns 404
    - `validate_for_read` raises with a message that mentions the fabric name

    ## Classes and Methods

    - FabricContext.validate_for_read
    - FabricContext.fabric_exists
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")
    match = r"Fabric 'missing_fabric' not found"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_for_read()


def test_fabric_context_00420() -> None:
    """
    # Summary

    Verify `validate_for_read` raises `RuntimeError` when the fabric is owned by a different controller.

    ## Test

    - GET (summary) returns 200 with `local: false`
    - `validate_for_read` raises with a message that mentions a different controller and the fabric name

    ## Classes and Methods

    - FabricContext.validate_for_read
    - FabricContext.fabric_is_local
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    match = r"Fabric 'fabric_1' is owned by a different controller"
    with pytest.raises(RuntimeError, match=match):
        instance.validate_for_read()


# =============================================================================
# Test: fabric_details
# =============================================================================


def test_fabric_context_00500() -> None:
    """
    # Summary

    Verify `fabric_details` fetches the full fabric body once and caches it.

    ## Test

    - GET to `/api/v1/manage/fabrics/fabric_1` returns 200 with a `management` object
    - `fabric_details` returns the DATA dict
    - A second access returns the same object without another request

    ## Classes and Methods

    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    with does_not_raise():
        first = instance.fabric_details
        second = instance.fabric_details

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1"
    assert first == {"name": "fabric_1", "category": "fabric", "management": {"type": "vxlanIbgp", "mplsHandoff": False}}
    assert second is first
    assert rest_send.response_count == 1


def test_fabric_context_00510() -> None:
    """
    # Summary

    Verify `fabric_details` returns `None` for a fabric that does not exist and caches that answer.

    ## Test

    - GET returns 404
    - `fabric_details` is `None` on both accesses, with one request sent

    ## Classes and Methods

    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="missing_fabric")

    with does_not_raise():
        first = instance.fabric_details
        second = instance.fabric_details

    assert first is None
    assert second is None
    assert rest_send.response_count == 1


def test_fabric_context_00520() -> None:
    """
    # Summary

    Verify `invalidate` drops the cached fabric details so the next access re-fetches.

    ## Test

    - First access returns `mplsHandoff: false`
    - `invalidate()` is called
    - Second access sends a new GET and returns `mplsHandoff: true`

    ## Classes and Methods

    - FabricContext.fabric_details
    - FabricContext.invalidate()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")
        yield responses_fabric_context(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    with does_not_raise():
        before = instance.fabric_details
        instance.invalidate()
        after = instance.fabric_details

    assert before is not None and before["management"]["mplsHandoff"] is False
    assert after is not None and after["management"]["mplsHandoff"] is True
    assert rest_send.response_count == 2


def test_fabric_context_00530() -> None:
    """
    # Summary

    Verify `fabric_details` fails closed on a 200 body that carries an embedded `code` error.

    ## Test

    - GET returns 200 with `{"code": 500, "message": "backend unavailable"}`
    - `fabric_details` raises `RuntimeError` naming the embedded message

    ## Classes and Methods

    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    match = r"returned an embedded error instead of fabric details: backend unavailable"
    with pytest.raises(RuntimeError, match=match):
        result = instance.fabric_details  # pylint: disable=unused-variable


def test_fabric_context_00540() -> None:
    """
    # Summary

    Verify `fabric_details` raises when the fabric details request fails.

    ## Test

    - GET returns 500
    - `fabric_details` raises `RuntimeError` naming the request path

    ## Classes and Methods

    - FabricContext.fabric_details
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    match = r"GET /api/v1/manage/fabrics/fabric_1 failed"
    with pytest.raises(RuntimeError, match=match):
        result = instance.fabric_details  # pylint: disable=unused-variable


def test_fabric_context_00550() -> None:
    """
    # Summary

    Verify `get_switch_role` reads the role from the cached switch inventory without another GET.

    ## Test

    - The switch list is fetched once (a second GET would exhaust the response generator)
    - A record's `switchRole` is returned
    - An unknown switch, a record without the key and a non-string role return `None`

    ## Classes and Methods

    - FabricContext.get_switch_role
    """
    method_name = "test_fabric_context_00200"

    def responses():
        yield responses_fabric_context(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")

    assert instance.switch_map["192.168.12.151"] == "FDO12345ABC"
    instance._switch_records_by_id = {
        "FDO12345ABC": {"switchId": "FDO12345ABC", "switchRole": "borderGateway"},
        "FDO12345ABD": {"switchId": "FDO12345ABD"},
        "FDO12345ABE": {"switchId": "FDO12345ABE", "switchRole": 7},
    }

    assert instance.get_switch_role("FDO12345ABC") == "borderGateway"
    assert instance.get_switch_role("FDO12345ABC") == "borderGateway"
    assert instance.get_switch_role("FDO12345ABD") is None
    assert instance.get_switch_role("FDO12345ABE") is None
    assert instance.get_switch_role("UNKNOWN") is None


def test_fabric_context_00560() -> None:
    """
    # Summary

    Verify `get_switch_role` returns `None` for a context whose identity maps were injected without switch records.

    ## Test

    - `_switch_map` is injected, `_switch_records_by_id` stays `None`
    - `get_switch_role` returns `None` and sends no request

    ## Classes and Methods

    - FabricContext.get_switch_role
    """
    gen_responses = ResponseGenerator(iter(()))
    rest_send = _build_rest_send(gen_responses)
    instance = FabricContext(rest_send=rest_send, fabric_name="fabric_1")
    instance._switch_map = {"192.0.2.1": "SERIAL1"}

    assert instance.get_switch_role("SERIAL1") is None
