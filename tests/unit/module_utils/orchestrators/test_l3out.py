# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `L3OutOrchestrator`.

Verifies that the orchestrator drives `RestSend` correctly for L3Out CRUD operations,
wraps create payloads in the `{"l3Outs": [...]}` envelope, validates 207 multi-status
bulk responses, and filters `query_all` results by fabric name.

Scope: methods defined in `manage_l3out.py` only.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines
# pylint: disable=assignment-from-no-return,use-implicit-booleaness-not-comparison

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import inspect

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.l3out.l3out import (
    ConnectivityDetailsModel,
    L3OutModel,
    LinkModel,
    SwitchDetailsModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_l3out import (
    L3OutOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import (
    NDConfigCollection,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_plan import (
    NDStatePlanner,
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


def responses_l3out(key: str):
    """Load fixture data for test_l3out tests."""
    return load_fixture("test_l3out")[key]


def _build_rest_send(gen_responses: ResponseGenerator, state: str = "merged") -> RestSend:
    """Build a `RestSend` wired to a file-based `Sender` and `ResponseHandler`."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    rest_send = RestSend({"check_mode": False, "fabric_name": "test_fabric", "state": state})
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


def _build_l3out_model(
    name: str = "test-l3out-bgp",
    include_config: bool = True,
) -> L3OutModel:
    """Build a minimal `L3OutModel` instance for tests."""
    kwargs: dict = {"name": name}
    if include_config:
        kwargs.update(
            {
                "fabric1_name": "DC1-Fabric",
                "fabric2_name": "External-Fabric",
                "vrf1_name": "production",
                "vrf2_name": "external",
                "configured_fabrics": "both",
                "ip_version": "ipv4",
            }
        )
    return L3OutModel(**kwargs)


# =============================================================================
# Test: initialization
# =============================================================================


def test_l3out_00010() -> None:
    """
    # Summary

    Verify `L3OutOrchestrator` instantiates without HTTP and exposes the expected ClassVars.

    ## Test

    - `model_class` is `L3OutModel`
    - `supports_bulk_create` and `supports_bulk_delete` are True
    - `fabric_name` reads from `rest_send.params`

    ## Classes and Methods

    - L3OutOrchestrator.__init__()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)

    with does_not_raise():
        instance = L3OutOrchestrator(rest_send=rest_send)

    assert instance.model_class is L3OutModel
    assert instance.supports_bulk_create is True
    assert instance.supports_bulk_delete is True


def test_l3out_00020() -> None:
    """
    # Summary

    Verify `fabric_name` is read from `rest_send.params`.

    ## Test

    - Orchestrator is constructed with a `RestSend` whose params include `fabric_name: test_fabric`
    - `instance.fabric_name` returns `"test_fabric"`

    ## Classes and Methods

    - L3OutOrchestrator.fabric_name
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    assert instance.fabric_name == "test_fabric"


# =============================================================================
# Test: create
# =============================================================================


def test_l3out_00100() -> None:
    """
    # Summary

    Verify `create` wraps the payload in `{"l3Outs": [...]}` envelope and issues POST.

    ## Test

    - POST is issued against `/api/v1/manage/l3Outs`
    - Request body is `{"l3Outs": [{...payload...}]}`
    - Payload uses camelCase keys
    - `attach` field is excluded from payload

    ## Classes and Methods

    - L3OutOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model()

    with does_not_raise():
        instance.create(model)

    assert rest_send.path == "/api/v1/manage/l3Outs"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert "l3Outs" in body
    assert len(body["l3Outs"]) == 1
    payload_item = body["l3Outs"][0]
    assert payload_item["name"] == "test-l3out-bgp"
    assert payload_item["fabric1Name"] == "DC1-Fabric"
    assert "attach" not in payload_item


def test_l3out_00110() -> None:
    """
    # Summary

    Verify `create` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - POST returns 500
    - `RuntimeError` is raised; message matches `Create failed for .*test-l3out-bgp`

    ## Classes and Methods

    - L3OutOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model()

    match = r"Create failed for .*test-l3out-bgp"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)


def test_l3out_00120() -> None:
    """
    # Summary

    Verify `create` detects a per-item failure in a multi-status response body.

    ## Test

    - POST returns 200 but response body has item with status "failed"
    - `RuntimeError` is raised surfacing the per-item failure message (now via the centralized
      `NdV1Strategy` per-item failure detection in RestSend, which scans the body on any
      success code, not only 207)

    ## Classes and Methods

    - L3OutOrchestrator.create()
    - NdV1Strategy.is_success()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model()

    match = r"Create failed for .*L3Out already exists"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)


# =============================================================================
# Test: update
# =============================================================================


def test_l3out_00200() -> None:
    """
    # Summary

    Verify `update` issues a PUT against the per-L3Out URL.

    ## Test

    - PUT is issued against `/api/v1/manage/l3Outs/test-l3out-bgp`
    - Payload uses camelCase keys

    ## Classes and Methods

    - L3OutOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model()

    with does_not_raise():
        instance.update(model)

    assert rest_send.path == "/api/v1/manage/l3Outs/test-l3out-bgp"
    assert rest_send.verb == HttpVerbEnum.PUT.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert body["name"] == "test-l3out-bgp"


def test_l3out_00210() -> None:
    """
    # Summary

    Verify `update` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - PUT returns 500
    - `RuntimeError` matches `Update failed for .*test-l3out-bgp`

    ## Classes and Methods

    - L3OutOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model()

    match = r"Update failed for .*test-l3out-bgp"
    with pytest.raises(RuntimeError, match=match):
        instance.update(model)


# =============================================================================
# Test: delete
# =============================================================================


def test_l3out_00300() -> None:
    """
    # Summary

    Verify `delete` issues a DELETE against the per-L3Out URL.

    ## Test

    - DELETE is issued against `/api/v1/manage/l3Outs/test-l3out-bgp`

    ## Classes and Methods

    - L3OutOrchestrator.delete()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model(include_config=False)

    with does_not_raise():
        instance.delete(model)

    assert rest_send.path == "/api/v1/manage/l3Outs/test-l3out-bgp"
    assert rest_send.verb == HttpVerbEnum.DELETE.value


def test_l3out_00310() -> None:
    """
    # Summary

    Verify `delete` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - DELETE returns 500
    - `RuntimeError` matches `Delete failed for .*test-l3out-bgp`

    ## Classes and Methods

    - L3OutOrchestrator.delete()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model(include_config=False)

    match = r"Delete failed for .*test-l3out-bgp"
    with pytest.raises(RuntimeError, match=match):
        instance.delete(model)


# =============================================================================
# Test: create_bulk
# =============================================================================


def test_l3out_00400() -> None:
    """
    # Summary

    Verify `create_bulk` wraps multiple payloads in a single `{"l3Outs": [...]}` envelope.

    ## Test

    - Two L3Outs are submitted in one POST
    - Request body contains both payloads in the l3Outs array

    ## Classes and Methods

    - L3OutOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    models = [
        _build_l3out_model(name="test-l3out-bgp"),
        _build_l3out_model(name="test-l3out-static"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.path == "/api/v1/manage/l3Outs"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert "l3Outs" in body
    assert len(body["l3Outs"]) == 2
    names = [item["name"] for item in body["l3Outs"]]
    assert "test-l3out-bgp" in names
    assert "test-l3out-static" in names


def test_l3out_00410() -> None:
    """
    # Summary

    Verify `create_bulk` wraps a `_request` failure in `RuntimeError` matching `Bulk create failed`.

    ## Test

    - POST returns 500
    - `RuntimeError` matches `Bulk create failed`

    ## Classes and Methods

    - L3OutOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    models = [
        _build_l3out_model(name="test-l3out-bgp"),
        _build_l3out_model(name="test-l3out-static"),
    ]

    match = r"Bulk create failed"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)


# =============================================================================
# Test: delete_bulk
# =============================================================================


def test_l3out_00500() -> None:
    """
    # Summary

    Verify `delete_bulk` sends POST to /l3OutActions/remove with `{"l3OutNames": [...]}`.

    ## Test

    - POST is issued against `/api/v1/manage/l3OutActions/remove`
    - Request body contains L3Out names

    ## Classes and Methods

    - L3OutOrchestrator.delete_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    models = [
        _build_l3out_model(name="test-l3out-bgp", include_config=False),
        _build_l3out_model(name="test-l3out-static", include_config=False),
    ]

    with does_not_raise():
        instance.delete_bulk(models)

    assert rest_send.path == "/api/v1/manage/l3OutActions/remove"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert "l3OutNames" in body
    assert sorted(body["l3OutNames"]) == ["test-l3out-bgp", "test-l3out-static"]


def test_l3out_00510() -> None:
    """
    # Summary

    Verify `delete_bulk` wraps a `_request` failure in `RuntimeError` matching `Bulk delete failed`.

    ## Test

    - POST returns 500
    - `RuntimeError` matches `Bulk delete failed`

    ## Classes and Methods

    - L3OutOrchestrator.delete_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    models = [
        _build_l3out_model(name="test-l3out-bgp", include_config=False),
        _build_l3out_model(name="test-l3out-static", include_config=False),
    ]

    match = r"Bulk delete failed"
    with pytest.raises(RuntimeError, match=match):
        instance.delete_bulk(models)


def test_l3out_00520() -> None:
    """
    # Summary

    Verify `delete_bulk` detects a per-item failure in a multi-status response body.

    ## Test

    - POST returns 200 but response body has one item with status "failed"
    - `RuntimeError` is raised surfacing the per-item failure message (now via the centralized
      `NdV1Strategy` per-item failure detection in RestSend, which scans the body on any
      success code, not only 207)

    ## Classes and Methods

    - L3OutOrchestrator.delete_bulk()
    - NdV1Strategy.is_success()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    models = [
        _build_l3out_model(name="test-l3out-bgp", include_config=False),
        _build_l3out_model(name="test-l3out-static", include_config=False),
    ]

    match = r"Bulk delete failed.*L3Out not found"
    with pytest.raises(RuntimeError, match=match):
        instance.delete_bulk(models)


# =============================================================================
# Test: query_one
# =============================================================================


def test_l3out_00600() -> None:
    """
    # Summary

    Verify `query_one` issues a GET against the per-L3Out URL and returns the DATA dict.

    ## Test

    - GET hits `/api/v1/manage/l3Outs/test-l3out-bgp`
    - Returned DATA matches the fixture

    ## Classes and Methods

    - L3OutOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model(include_config=False)

    with does_not_raise():
        result = instance.query_one(model)

    assert rest_send.path == "/api/v1/manage/l3Outs/test-l3out-bgp"
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert result["name"] == "test-l3out-bgp"
    assert result["fabric1Name"] == "DC1-Fabric"
    assert result["routingDetails"]["routingProtocol"] == "bgp"


def test_l3out_00610() -> None:
    """
    # Summary

    Verify `query_one` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - GET returns 500
    - `RuntimeError` matches `Query failed for .*test-l3out-bgp`

    ## Classes and Methods

    - L3OutOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    model = _build_l3out_model(include_config=False)

    match = r"Query failed for .*test-l3out-bgp"
    with pytest.raises(RuntimeError, match=match):
        instance.query_one(model)


# =============================================================================
# Test: query_all
# =============================================================================


def test_l3out_00700() -> None:
    """
    # Summary

    Verify `query_all` sets fabric_name on endpoint, unwraps l3Outs from response.

    ## Test

    - POST hits `/api/v1/manage/l3Outs?fabricName=test_fabric`
    - Result is a list of L3Out dicts unwrapped from the `l3Outs` envelope
    - Two items returned

    ## Classes and Methods

    - L3OutOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)
    with does_not_raise():
        result = instance.query_all()

    assert rest_send.path == "/api/v1/manage/l3Outs?fabricName=test_fabric"
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert isinstance(result, list)
    assert len(result) == 2
    names = [item["name"] for item in result]
    assert "l3out-bgp" in names
    assert "l3out-static" in names


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_query_all_full_objects_prevent_repeat_update(monkeypatch, state) -> None:
    """The full-list response is sufficient for state planning without N+1 GETs."""
    desired = _lifecycle_model()
    detail = desired.to_payload()
    detail["attach"] = True
    rest_send = _build_rest_send(
        ResponseGenerator(
            iter(
                [
                    {
                        "RETURN_CODE": 200,
                        "METHOD": "GET",
                        "MESSAGE": "OK",
                        "DATA": {"l3Outs": [detail]},
                    }
                ]
            )
        )
    )
    instance = L3OutOrchestrator(rest_send=rest_send)
    monkeypatch.setattr(
        L3OutOrchestrator,
        "query_one",
        lambda self, _model: pytest.fail("query_all issued a per-item GET"),
    )

    observed = instance.query_all()
    before = NDConfigCollection.from_api_response(observed, L3OutModel)
    proposed = NDConfigCollection(model_class=L3OutModel, items=[desired])
    plan = NDStatePlanner.plan(
        state=state,
        before=before,
        proposed=proposed,
    )

    assert plan.changed is False
    assert plan.updates == ()


def test_l3out_00710() -> None:
    """
    # Summary

    Verify `query_all` returns empty list when no L3Outs exist.

    ## Test

    - Response has empty l3Outs array
    - `query_all` returns []

    ## Classes and Methods

    - L3OutOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == []


def test_l3out_00720() -> None:
    """
    # Summary

    Verify `query_all` wraps a `_request` failure in `RuntimeError`.

    ## Test

    - POST returns 500
    - `RuntimeError` matches `Query all failed`

    ## Classes and Methods

    - L3OutOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    match = r"Query all failed"
    with pytest.raises(RuntimeError, match=match):
        instance.query_all()


def test_l3out_00730() -> None:
    """
    # Summary

    Verify `query_all` returns empty list on 404 (not_found_ok).

    ## Test

    - POST returns 404
    - `query_all` returns [] (not an error)

    ## Classes and Methods

    - L3OutOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_l3out(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    with does_not_raise():
        result = instance.query_all()

    assert result == []


def test_l3out_00740_gathered_paginates_using_total(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    # Summary

    Verify gathered state follows controller-provided total-count pagination.

    ## Test

    - Gathered state requests the L3Out collection with max and offset.
    - The first page reports three total records and returns two.
    - The second request advances the offset by the number of returned rows.
    - All three unique L3Outs are returned.
    - Every request uses GET.

    ## Classes and Methods

    - L3OutOrchestrator.query_all()
    - L3OutOrchestrator._query_all_for_gathered()
    - L3OutOrchestrator._has_next_page()
    """

    def responses():
        yield {}

    rest_send = _build_rest_send(
        ResponseGenerator(responses()),
        state="gathered",
    )
    instance = L3OutOrchestrator(rest_send=rest_send)

    monkeypatch.setattr(L3OutOrchestrator, "query_all_page_size", 2)

    pages = [
        {
            "l3Outs": [
                {"name": "L3OUT1"},
                {"name": "L3OUT2"},
            ],
            "meta": {"counts": {"total": 3}},
        },
        {
            "l3Outs": [{"name": "L3OUT3"}],
            "meta": {"counts": {"total": 3}},
        },
    ]
    requested_paths = []
    requested_verbs = []

    def fake_request(**kwargs):
        requested_paths.append(kwargs["path"])
        requested_verbs.append(kwargs["verb"])
        return pages.pop(0)

    monkeypatch.setattr(instance, "_request", fake_request)

    result = instance.query_all()

    assert [item["name"] for item in result] == [
        "L3OUT1",
        "L3OUT2",
        "L3OUT3",
    ]
    assert requested_paths == [
        "/api/v1/manage/l3Outs?fabricName=test_fabric&max=2&offset=0",
        "/api/v1/manage/l3Outs?fabricName=test_fabric&max=2&offset=2",
    ]
    assert requested_verbs == [
        HttpVerbEnum.GET,
        HttpVerbEnum.GET,
    ]


@pytest.mark.parametrize(
    (
        "result",
        "page_count",
        "offset",
        "page_size",
        "expected",
    ),
    [
        (
            {"meta": {"counts": {"total": 3}}},
            2,
            0,
            2,
            True,
        ),
        (
            {"meta": {"counts": {"total": 3}}},
            1,
            2,
            2,
            False,
        ),
        (
            {"meta": {"counts": {"remaining": 1}}},
            2,
            0,
            2,
            True,
        ),
        (
            {"meta": {"counts": {"remaining": 0}}},
            2,
            0,
            2,
            False,
        ),
        ({}, 2, 0, 2, True),
        ({}, 1, 0, 2, False),
        ({}, 0, 0, 2, False),
    ],
    ids=[
        "total-more-results",
        "total-complete",
        "remaining-more-results",
        "remaining-complete",
        "full-page-fallback",
        "short-page-fallback",
        "empty-page-fallback",
    ],
)
def test_l3out_00750_has_next_page(
    result,
    page_count,
    offset,
    page_size,
    expected,
) -> None:
    """
    # Summary

    Verify L3Out pagination uses total, remaining, and page-size fallback
    in the documented precedence order.

    ## Classes and Methods

    - L3OutOrchestrator._has_next_page()
    """

    assert (
        L3OutOrchestrator._has_next_page(
            result=result,
            page_count=page_count,
            offset=offset,
            page_size=page_size,
        )
        is expected
    )


def test_l3out_00760_gathered_rejects_empty_page_with_remaining(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    # Summary

    Verify gathered state fails instead of returning incomplete data when
    the controller returns an empty page while reporting remaining records.

    ## Classes and Methods

    - L3OutOrchestrator._query_all_for_gathered()
    """

    def responses():
        yield {}

    instance = L3OutOrchestrator(
        rest_send=_build_rest_send(
            ResponseGenerator(responses()),
            state="gathered",
        )
    )

    monkeypatch.setattr(
        instance,
        "_request",
        lambda **kwargs: {
            "l3Outs": [],
            "meta": {"counts": {"remaining": 1}},
        },
    )

    with pytest.raises(
        RuntimeError,
        match="empty page.*additional results",
    ):
        instance.query_all()


def test_l3out_00770_gathered_rejects_duplicate_only_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    # Summary

    Verify pagination fails when a later page contains no new L3Outs while
    the controller continues to report additional results.

    ## Classes and Methods

    - L3OutOrchestrator._query_all_for_gathered()
    """

    def responses():
        yield {}

    instance = L3OutOrchestrator(
        rest_send=_build_rest_send(
            ResponseGenerator(responses()),
            state="gathered",
        )
    )
    monkeypatch.setattr(L3OutOrchestrator, "query_all_page_size", 1)

    pages = [
        {
            "l3Outs": [{"name": "L3OUT1"}],
            "meta": {"counts": {"remaining": 1}},
        },
        {
            "l3Outs": [{"name": "L3OUT1"}],
            "meta": {"counts": {"remaining": 1}},
        },
    ]

    monkeypatch.setattr(
        instance,
        "_request",
        lambda **kwargs: pages.pop(0),
    )

    with pytest.raises(
        RuntimeError,
        match="pagination did not advance",
    ):
        instance.query_all()


def test_l3out_00780_gathered_page_limit_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    # Summary

    Verify reaching the gathered pagination limit raises instead of
    returning an incomplete L3Out inventory.

    ## Classes and Methods

    - L3OutOrchestrator._query_all_for_gathered()
    """

    def responses():
        yield {}

    instance = L3OutOrchestrator(
        rest_send=_build_rest_send(
            ResponseGenerator(responses()),
            state="gathered",
        )
    )

    monkeypatch.setattr(L3OutOrchestrator, "query_all_page_size", 1)
    monkeypatch.setattr(L3OutOrchestrator, "query_all_max_pages", 1)
    monkeypatch.setattr(
        instance,
        "_request",
        lambda **kwargs: {
            "l3Outs": [{"name": "L3OUT1"}],
            "meta": {"counts": {"remaining": 1}},
        },
    )

    with pytest.raises(
        RuntimeError,
        match="pagination reached the safety limit",
    ):
        instance.query_all()


@pytest.mark.parametrize(
    ("response", "expected_error"),
    [
        (
            [],
            "unexpected response type",
        ),
        (
            {"l3Outs": {}},
            "expected a list",
        ),
        (
            {"l3Outs": [None]},
            "non-object entry",
        ),
        (
            {"l3Outs": [{"name": ""}]},
            "valid L3Out name",
        ),
    ],
    ids=[
        "non-dict-response",
        "non-list-l3outs",
        "non-object-entry",
        "invalid-name",
    ],
)
def test_l3out_00790_gathered_rejects_invalid_pages(
    monkeypatch: pytest.MonkeyPatch,
    response,
    expected_error,
) -> None:
    """
    # Summary

    Verify gathered state fails closed when the List L3Outs endpoint returns
    a malformed response.
    """

    def responses():
        yield {}

    instance = L3OutOrchestrator(
        rest_send=_build_rest_send(
            ResponseGenerator(responses()),
            state="gathered",
        )
    )

    monkeypatch.setattr(
        instance,
        "_request",
        lambda **kwargs: response,
    )

    with pytest.raises(
        RuntimeError,
        match=expected_error,
    ):
        instance.query_all()


# =============================================================================
# Test: _validate_bulk_response (static method)
# =============================================================================


def test_l3out_00800() -> None:
    """
    # Summary

    Verify `_validate_bulk_response` does nothing for success responses.

    ## Test

    - All items have status "success"
    - No exception raised

    ## Classes and Methods

    - L3OutOrchestrator._validate_bulk_response()
    """
    result = {
        "results": [
            {"name": "l3out-1", "status": "success", "statusCode": 200},
            {"name": "l3out-2", "status": "success", "statusCode": 200},
        ]
    }
    with does_not_raise():
        L3OutOrchestrator._validate_bulk_response(result, "Test operation")


def test_l3out_00810() -> None:
    """
    # Summary

    Verify `_validate_bulk_response` raises RuntimeError for failed items.

    ## Test

    - One item has status "failed" with statusCode 409
    - RuntimeError raised with "partially failed" and the item name

    ## Classes and Methods

    - L3OutOrchestrator._validate_bulk_response()
    """
    result = {
        "results": [
            {"name": "l3out-1", "status": "success", "statusCode": 200},
            {"name": "l3out-2", "status": "failed", "statusCode": 409, "message": "Already exists"},
        ]
    }
    match = r"partially failed.*l3out-2.*Already exists"
    with pytest.raises(RuntimeError, match=match):
        L3OutOrchestrator._validate_bulk_response(result, "Test operation")


def test_l3out_00820() -> None:
    """
    # Summary

    Verify `_validate_bulk_response` handles None and empty inputs gracefully.

    ## Test

    - None input: no exception
    - Empty dict: no exception
    - Dict without results: no exception

    ## Classes and Methods

    - L3OutOrchestrator._validate_bulk_response()
    """
    with does_not_raise():
        L3OutOrchestrator._validate_bulk_response(None, "op")
        L3OutOrchestrator._validate_bulk_response({}, "op")
        L3OutOrchestrator._validate_bulk_response({"other": "data"}, "op")


def test_l3out_00830() -> None:
    """
    # Summary

    Verify `_validate_bulk_response` detects failures via statusCode >= 400 even without status field.

    ## Test

    - Item has statusCode 500 but no "status" field
    - RuntimeError raised

    ## Classes and Methods

    - L3OutOrchestrator._validate_bulk_response()
    """
    result = {
        "results": [
            {"name": "l3out-1", "statusCode": 500, "message": "Internal error"},
        ]
    }
    match = r"partially failed.*l3out-1"
    with pytest.raises(RuntimeError, match=match):
        L3OutOrchestrator._validate_bulk_response(result, "Test operation")


# =============================================================================
# Test: switch_id resolution helpers
# =============================================================================


def test_l3out_00900() -> None:
    """
    # Summary

    Verify `_is_ip_address` correctly identifies IPv4 addresses.

    ## Test

    - "10.1.1.11" → True
    - "FDO12345678" → False
    - "192.168.1.1" → True
    - "not-an-ip" → False

    ## Classes and Methods

    - L3OutOrchestrator._is_ip_address()
    """
    assert L3OutOrchestrator._is_ip_address("10.1.1.11") is True
    assert L3OutOrchestrator._is_ip_address("192.168.1.1") is True
    assert L3OutOrchestrator._is_ip_address("FDO12345678") is False
    assert L3OutOrchestrator._is_ip_address("not-an-ip") is False


def test_l3out_00910() -> None:
    """
    # Summary

    Verify `_is_ip_address` correctly identifies IPv6 addresses.

    ## Test

    - "2001:db8::1" → True
    - "::1" → True
    - "fe80::1%eth0" → True (zone IDs are valid in Python 3.9+)

    ## Classes and Methods

    - L3OutOrchestrator._is_ip_address()
    """
    assert L3OutOrchestrator._is_ip_address("2001:db8::1") is True
    assert L3OutOrchestrator._is_ip_address("::1") is True
    assert L3OutOrchestrator._is_ip_address("fe80::1%eth0") is True


def test_l3out_00920() -> None:
    """
    # Summary

    Verify `_resolve_switch_id` returns serial numbers unchanged.

    ## Test

    - Serial number "FDO12345678" passes through without calling FabricContext

    ## Classes and Methods

    - L3OutOrchestrator._resolve_switch_id()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    result = instance._resolve_switch_id("DC1-Fabric", "FDO12345678")
    assert result == "FDO12345678"


def test_l3out_00930() -> None:
    """
    # Summary

    Verify `_resolve_switch_id` resolves a management IP to serial number via FabricContext.

    ## Test

    - Given IP "10.1.1.11", FabricContext resolves to "FDO11111111"
    - Uses mocked switch_map

    ## Classes and Methods

    - L3OutOrchestrator._resolve_switch_id()
    - FabricContext.get_switch_id()
    """
    from unittest.mock import MagicMock, patch

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    mock_ctx = MagicMock()
    mock_ctx.get_switch_id.return_value = "FDO11111111"

    with patch.object(instance, "_get_fabric_context", return_value=mock_ctx):
        result = instance._resolve_switch_id("DC1-Fabric", "10.1.1.11")

    assert result == "FDO11111111"
    mock_ctx.get_switch_id.assert_called_once_with("10.1.1.11")


def test_l3out_00940() -> None:
    """
    # Summary

    Verify `_resolve_switch_id` raises RuntimeError when IP is not found in fabric.

    ## Test

    - FabricContext.get_switch_id raises RuntimeError for unknown IP
    - Error propagates from _resolve_switch_id

    ## Classes and Methods

    - L3OutOrchestrator._resolve_switch_id()
    """
    from unittest.mock import MagicMock, patch

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    mock_ctx = MagicMock()
    mock_ctx.get_switch_id.side_effect = RuntimeError("No switch found with fabricManagementIp '10.99.99.99' in fabric 'DC1-Fabric'.")

    with patch.object(instance, "_get_fabric_context", return_value=mock_ctx):
        with pytest.raises(RuntimeError, match=r"No switch found.*10\.99\.99\.99"):
            instance._resolve_switch_id("DC1-Fabric", "10.99.99.99")


def test_l3out_00950() -> None:
    """
    # Summary

    Verify `_resolve_links` resolves IP addresses in switch1_details and switch2_details.

    ## Test

    - Model with links containing IPs in switch_id fields
    - After _resolve_links, switch_id values are replaced with serial numbers
    - switch1 resolves against fabric1_name, switch2 against fabric2_name

    ## Classes and Methods

    - L3OutOrchestrator._resolve_links()
    """
    from unittest.mock import MagicMock, patch

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    model = L3OutModel(
        name="test-l3out",
        fabric1_name="DC1-Fabric",
        fabric2_name="External-Fabric",
        connectivity_details=ConnectivityDetailsModel(
            routing_interface_type="routed",
            links=[
                LinkModel(
                    switch1_details=SwitchDetailsModel(
                        switch_id="10.1.1.11",
                        interface_name="Ethernet1/1",
                    ),
                    switch2_details=SwitchDetailsModel(
                        switch_id="10.2.2.22",
                        interface_name="Ethernet1/2",
                    ),
                )
            ],
        ),
    )

    mock_ctx_dc1 = MagicMock()
    mock_ctx_dc1.get_switch_id.return_value = "FDO11111111"
    mock_ctx_ext = MagicMock()
    mock_ctx_ext.get_switch_id.return_value = "FDO22222222"

    def mock_get_context(fabric_name):
        if fabric_name == "DC1-Fabric":
            return mock_ctx_dc1
        return mock_ctx_ext

    with patch.object(instance, "_get_fabric_context", side_effect=mock_get_context):
        instance._resolve_links(model)

    assert model.connectivity_details.links[0].switch1_details.switch_id == "FDO11111111"
    assert model.connectivity_details.links[0].switch2_details.switch_id == "FDO22222222"
    mock_ctx_dc1.get_switch_id.assert_called_once_with("10.1.1.11")
    mock_ctx_ext.get_switch_id.assert_called_once_with("10.2.2.22")


def test_l3out_00960() -> None:
    """
    # Summary

    Verify `_resolve_links` is a no-op when switch_id values are already serial numbers.

    ## Test

    - Model with serial numbers in switch_id fields
    - After _resolve_links, values are unchanged
    - FabricContext is never queried

    ## Classes and Methods

    - L3OutOrchestrator._resolve_links()
    """
    from unittest.mock import patch

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    model = L3OutModel(
        name="test-l3out",
        fabric1_name="DC1-Fabric",
        fabric2_name="External-Fabric",
        connectivity_details=ConnectivityDetailsModel(
            routing_interface_type="routed",
            links=[
                LinkModel(
                    switch1_details=SwitchDetailsModel(
                        switch_id="FDO11111111",
                        interface_name="Ethernet1/1",
                    ),
                    switch2_details=SwitchDetailsModel(
                        switch_id="FDO22222222",
                        interface_name="Ethernet1/2",
                    ),
                )
            ],
        ),
    )

    with patch.object(instance, "_get_fabric_context") as mock_get_ctx:
        instance._resolve_links(model)

    # FabricContext should never be called for serial numbers
    mock_get_ctx.assert_not_called()
    assert model.connectivity_details.links[0].switch1_details.switch_id == "FDO11111111"
    assert model.connectivity_details.links[0].switch2_details.switch_id == "FDO22222222"


def test_l3out_00970() -> None:
    """
    # Summary

    Verify `_resolve_links` is a no-op when connectivity_details is None.

    ## Test

    - Model without connectivity_details
    - No error raised

    ## Classes and Methods

    - L3OutOrchestrator._resolve_links()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = L3OutOrchestrator(rest_send=rest_send)

    model = L3OutModel(name="test-l3out")
    with does_not_raise():
        instance._resolve_links(model)


def test_l3out_00980() -> None:
    """
    # Summary

    Verify a terminal per-item attach failure is submitted exactly once (no inner or outer replay).

    ## Test

    - attach POST returns 207 with a non-not-found per-item failure
    - RestSend timeout (10) exceeds send_interval (1), so only the terminal break prevents inner replay
    - set_attachments re-raises immediately and does not retry the mutation
    - Exactly one response is consumed: the generator holds only one, and a replay would exhaust it with a different error

    ## Classes and Methods

    - L3OutOrchestrator.attach_l3outs()
    - RestSend._commit_normal_mode()
    """

    def responses():
        yield {
            "RETURN_CODE": 207,
            "MESSAGE": "Multi-Status",
            "DATA": {"results": [{"name": "L3Out1", "status": "failed", "message": "L3Out already attached"}]},
        }

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.timeout = 10
    rest_send.send_interval = 1
    instance = L3OutOrchestrator(rest_send=rest_send)

    match = r"already attached"
    with pytest.raises(Exception, match=match):
        instance.set_attachments([{"name": "L3Out1", "attach": True}])


def test_l3out_00990() -> None:
    """
    # Summary

    Verify a not-found attachment failure is fatal and is never replayed.

    ## Test

    - Attach POST returns 207 whose per-item failure message contains "not found"
    - set_attachments fails immediately
    - The generator contains only one response, so a replay would exhaust it

    ## Classes and Methods

    - L3OutOrchestrator.attach_l3outs()
    - RestSend._commit_normal_mode()
    """

    def responses():
        yield {
            "RETURN_CODE": 207,
            "MESSAGE": "Multi-Status",
            "DATA": {"results": [{"name": "L3Out1", "status": "failed", "message": "L3Out L3Out1 not found"}]},
        }

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    rest_send.timeout = 10
    rest_send.send_interval = 1
    instance = L3OutOrchestrator(rest_send=rest_send)

    with pytest.raises(Exception, match="not found"):
        instance.set_attachments([{"name": "L3Out1", "attach": True}])

    assert instance.attachment_effects == {}


def _lifecycle_model(protocol="bgp", attach=True, address="10.0.0.1"):
    routing = {"routing_protocol": protocol}
    if protocol == "bgp":
        routing["bgp"] = {"fabric1_details": {"local_asn": "65001"}}
    else:
        routing["static"] = {
            "fabric1_static_routes": [
                {
                    "ip_version": "ipv4",
                    "ip_prefix": "0.0.0.0/0",
                    "next_hop": "10.0.0.2",
                    "switch_ids": ["SERIAL1"],
                }
            ]
        }
    return L3OutModel(
        name="l3out-lifecycle",
        attach=attach,
        fabric1_name="fabric-1",
        fabric2_name="fabric-2",
        vrf1_name="BLUE",
        vrf2_name="RED",
        configured_fabrics="both",
        ip_version="ipv4",
        connectivity_details={
            "routing_interface_type": "routed",
            "links": [
                {
                    "ipv4_mask_length": 30,
                    "switch1_details": {
                        "switch_id": "SERIAL1",
                        "interface_name": "Ethernet1/1",
                        "interface_ipv4_address": address,
                    },
                    "switch2_details": {
                        "switch_id": "SERIAL2",
                        "interface_name": "Ethernet1/1",
                        "interface_ipv4_address": "10.0.0.2",
                    },
                }
            ],
        },
        routing_details=routing,
    )


def test_l3out_connectivity_update_detaches_and_restores(monkeypatch) -> None:
    """Attached connectivity changes are bounded by detach/reattach."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    calls = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "set_attachments",
        lambda self, payload: calls.append(("attach", payload)) or {},
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "_request",
        lambda self, **kwargs: calls.append(("put", kwargs["data"])) or {},
    )

    instance.update(
        _lifecycle_model(address="10.0.0.5"),
        previous_model=_lifecycle_model(),
    )

    assert calls[0] == ("attach", [{"name": "l3out-lifecycle", "attach": False}])
    assert calls[1][0] == "put"
    assert calls[2] == ("attach", [{"name": "l3out-lifecycle", "attach": True}])


def test_l3out_same_protocol_routing_update_records_attachment_reset(
    monkeypatch,
) -> None:
    """A same-protocol routing-only PUT records ND's attachment reset."""
    previous = _lifecycle_model()
    proposed = _lifecycle_model()
    proposed.routing_details.bgp.fabric1_details.local_asn = "65009"
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    calls = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "set_attachments",
        lambda self, payload: calls.append(("attach", payload)) or {},
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "_request",
        lambda self, **kwargs: calls.append(("put", kwargs["data"])) or {},
    )

    instance.update(proposed, previous_model=previous)

    assert [kind for kind, _payload in calls] == ["put"]
    assert instance.attachment_effects == {"l3out-lifecycle": False}


def test_l3out_protocol_change_uses_delete_create(monkeypatch) -> None:
    """ND-incompatible BGP/static PUTs use a detached replacement flow."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    calls = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "set_attachments",
        lambda self, payload: calls.append(("attach", payload)) or {},
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "delete",
        lambda self, model: calls.append(("delete", model.name)) or {},
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "create",
        lambda self, model: calls.append(("create", model.name)) or {},
    )

    instance.update(
        _lifecycle_model(protocol="static"),
        previous_model=_lifecycle_model(protocol="bgp"),
    )

    assert calls == [
        ("attach", [{"name": "l3out-lifecycle", "attach": False}]),
        ("delete", "l3out-lifecycle"),
        ("create", "l3out-lifecycle"),
        ("attach", [{"name": "l3out-lifecycle", "attach": True}]),
    ]


def test_l3out_bulk_delete_detaches_attached_items_first(monkeypatch) -> None:
    """Deletion never asks ND to remove a still-attached L3Out."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    attached = _lifecycle_model()
    detached = _lifecycle_model(attach=False)
    detached.name = "already-detached"
    calls = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "set_attachments",
        lambda self, payload: calls.append(("attach", payload)) or {},
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "_request",
        lambda self, **kwargs: calls.append(("delete", kwargs["data"])) or {},
    )

    instance.delete_bulk([attached, detached])

    assert calls == [
        ("attach", [{"name": "l3out-lifecycle", "attach": False}]),
        ("delete", {"l3OutNames": ["l3out-lifecycle", "already-detached"]}),
    ]


def test_l3out_replaced_ignores_controller_bfd_false_default() -> None:
    """An omitted BFD setting equals Manage's deterministic false echo."""
    existing = _lifecycle_model()
    existing.routing_details.bgp.bfd = False
    proposed = _lifecycle_model()

    assert existing.get_diff(proposed, exclude_unset=False) is True


def test_set_attachments_uses_one_bulk_write_without_readback(monkeypatch) -> None:
    """All transitions use one strict bulk mutation and no readback GETs."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    writes = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "attach_l3outs",
        lambda self, payload: writes.append(payload)
        or {
            "results": [
                {"name": "l3out-one", "status": "success", "message": "attached"},
                {"name": "l3out-two", "status": "success", "message": "detached"},
            ]
        },
    )
    monkeypatch.setattr(
        L3OutOrchestrator,
        "query_one",
        lambda self, model: pytest.fail(f"unexpected readback for {model.name}"),
    )

    result = instance.set_attachments(
        [
            {"name": "l3out-one", "attach": True},
            {"name": "l3out-two", "attach": False},
        ]
    )

    assert result == {
        "results": [
            {"name": "l3out-one", "status": "success", "message": "attached"},
            {"name": "l3out-two", "status": "success", "message": "detached"},
        ]
    }
    assert writes == [
        [
            {"name": "l3out-one", "attach": True},
            {"name": "l3out-two", "attach": False},
        ]
    ]
    assert instance.attachment_effects == {"l3out-one": True, "l3out-two": False}


def test_set_attachments_records_successes_before_bulk_validation_failure(monkeypatch) -> None:
    """Exact success rows are journaled even when another bulk row fails."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    writes = []
    monkeypatch.setattr(
        L3OutOrchestrator,
        "attach_l3outs",
        lambda self, payload: writes.append(payload)
        or {
            "results": [
                {"name": "l3out-one", "status": "success"},
                {"name": "l3out-two", "status": "failed", "message": "not found"},
            ]
        },
    )

    with pytest.raises(RuntimeError, match="l3out-two.*not found"):
        instance.set_attachments(
            [
                {"name": "l3out-one", "attach": True},
                {"name": "l3out-two", "attach": True},
            ]
        )

    assert len(writes) == 1
    assert instance.attachment_effects == {"l3out-one": True}


@pytest.mark.parametrize(
    "attachments, match",
    [
        (["not-a-mapping"], "must be a mapping"),
        ([{"attach": True}], "missing name"),
        ([{"name": "one", "attach": "yes"}], "boolean attach"),
        ([{"name": "one", "attach": True}, {"name": "one", "attach": False}], "Duplicate"),
    ],
)
def test_set_attachments_rejects_invalid_requests(attachments, match) -> None:
    """Malformed or ambiguous transitions fail before any controller write."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))

    with pytest.raises(ValueError, match=match):
        instance.set_attachments(attachments)


@pytest.mark.parametrize(
    "response, match",
    [
        ({}, "missing the required results list"),
        ({"results": []}, "missing result"),
        ({"results": [None]}, "not a mapping"),
        ({"results": [{"status": "success"}]}, "missing name"),
        ({"results": [{"name": "other", "status": "success"}]}, "unexpected result"),
        (
            {"results": [{"name": "one", "status": "success"}, {"name": "one", "status": "success"}]},
            "duplicate results",
        ),
        ({"results": [{"name": "one", "status": "unknown"}]}, "status=unknown"),
        ({"results": [{"name": "one", "status": "success", "statusCode": 400}]}, "status=success"),
        ({"results": [{"name": "one", "status": "success", "statusCode": "invalid"}]}, "invalid statusCode"),
    ],
)
def test_set_attachments_rejects_ambiguous_or_failed_responses(monkeypatch, response, match) -> None:
    """Only one exact success row per requested L3Out is authoritative."""
    instance = L3OutOrchestrator(rest_send=_build_rest_send(ResponseGenerator(iter([{}]))))
    monkeypatch.setattr(
        L3OutOrchestrator,
        "attach_l3outs",
        lambda self, _payload: response,
    )

    with pytest.raises(RuntimeError, match=match):
        instance.set_attachments([{"name": "one", "attach": True}])

    assert instance.attachment_effects == {}
