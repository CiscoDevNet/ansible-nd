# Copyright: (c) 2026, Cisco and/or its affiliates.
#
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest

from ansible.module_utils.connection import ConnectionError
from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi as NDHttpApi

FABRICS = "/api/v1/manage/fabrics"
GUARD_PATH = Path(__file__).resolve().parents[1] / "integration/targets/nd_fabric_test_guard/httpapi_plugins/nd_fabric_test_guard.py"


class FakeFabricTransport:
    """Implement fabric lifecycle operations using an in-memory inventory."""

    def __init__(self):
        self.fabrics = {}
        self.requests = []
        self.sensitive_requests = []
        self.create_timeout = set()
        self.create_returns_accepted = set()
        self.create_receipt_ids = {}
        self.inventory_override = None
        self.stale_inventory = {}

    @staticmethod
    def fabric(name, management_type="vxlanIbgp"):
        category = "fabricGroup" if management_type == "vxlan" else "fabric"
        return {"name": name, "category": category, "management": {"type": management_type}}

    @staticmethod
    def response(status, body=None):
        body = copy.deepcopy(body)
        return {"RETURN_CODE": status, "status": status, "body": body, "DATA": body}

    @property
    def writes(self):
        return [(method, path) for method, path in self.requests if method != "GET"]

    def send(self, method, path, data=None, *, sensitive_payload=False):
        self.requests.append((method, path))
        if sensitive_payload:
            self.sensitive_requests.append((method, path))
        request = urlsplit(path)
        if method == "GET" and request.path == FABRICS:
            query = parse_qs(request.query)
            page_size = int(query["max"][0])
            offset = int(query["offset"][0])
            assert page_size > 0
            assert offset >= 0
            if self.inventory_override is not None:
                return self.response(200, self.inventory_override)
            inventory = {
                **self.fabrics,
                **self.stale_inventory,
            }
            rows = [record for name, record in sorted(inventory.items()) if "category" not in query or record["category"] in query["category"]]
            page = rows[offset : offset + page_size]
            return self.response(200, {"fabrics": page, "meta": {"counts": {"total": len(rows)}}})

        if method == "POST" and request.path == FABRICS:
            payload = json.loads(data) if isinstance(data, (bytes, str)) else data
            name = payload["name"]
            if name in self.fabrics:
                return self.response(409)
            if name in self.create_returns_accepted:
                return self.response(202)
            self.fabrics[name] = copy.deepcopy(payload)
            if name in self.create_timeout:
                raise TimeoutError("the create response did not arrive")
            receipt = dict(self.fabrics[name])
            if name in self.create_receipt_ids:
                receipt["id"] = self.create_receipt_ids[name]
            return self.response(200, receipt)

        if request.path.startswith(FABRICS + "/"):
            name = request.path.removeprefix(FABRICS + "/")
            if method == "GET":
                return self.response(200, self.fabrics[name]) if name in self.fabrics else self.response(404)
            if method == "DELETE":
                self.fabrics.pop(name)
                return self.response(204)
            if method == "PUT":
                self.fabrics[name] = copy.deepcopy(json.loads(data))
                return self.response(200, self.fabrics[name])

        raise AssertionError(f"Unexpected synthetic controller request: {method} {path}")


@pytest.fixture
def controller(monkeypatch):
    transport = FakeFabricTransport()

    def transport_send(_self, method, path, data=None, *, sensitive_payload=False):
        return transport.send(method, path, data, sensitive_payload=sensitive_payload)

    monkeypatch.setattr(NDHttpApi, "send_request", transport_send)
    spec = importlib.util.spec_from_file_location("fabric_integration_guard", GUARD_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module.HttpApi(MagicMock()), transport


def create(guard, transport, name, management_type="vxlanIbgp"):
    return guard.send_request("POST", FABRICS, json.dumps(transport.fabric(name, management_type)))


@pytest.mark.parametrize("existing_type", ("vxlanIbgp", "vxlan"))
def test_existing_name_stops_test_setup_without_a_write(controller, existing_type):
    """Protect exact-name collisions within and outside the planned category."""
    guard, transport = controller
    transport.fabrics["fixture"] = existing = transport.fabric("fixture", existing_type)

    with pytest.raises(ConnectionError):
        guard.fabric_test_begin({"fixture": "vxlanIbgp"})

    assert transport.writes == []
    assert transport.fabrics == {"fixture": existing}


def test_inventory_repetition_stops_test_setup_without_a_write(controller):
    """Repeated inventory pages cannot supply absence evidence."""
    guard, transport = controller
    transport.inventory_override = {
        "fabrics": [transport.fabric("preexisting")],
        "meta": {"counts": {"remaining": 1}},
    }

    with pytest.raises(ConnectionError):
        guard.fabric_test_begin({"fixture": "vxlanIbgp"})

    inventory_reads = [path for method, path in transport.requests if method == "GET" and path.startswith(FABRICS + "?")]
    assert len(inventory_reads) == 2
    assert transport.writes == []


def test_new_collision_after_setup_cannot_be_created_or_updated(controller):
    """Recheck the target after planning and guard against a same-name PUT."""
    guard, transport = controller
    guard.fabric_test_begin({"fixture": "vxlanIbgp"})
    transport.fabrics["fixture"] = existing = transport.fabric("fixture")

    with pytest.raises(ConnectionError):
        guard.send_request("PUT", FABRICS + "/fixture", json.dumps(existing))
    with pytest.raises(ConnectionError):
        create(guard, transport, "fixture")

    assert transport.writes == []
    assert transport.fabrics == {"fixture": existing}


@pytest.mark.parametrize("ambiguous_create", ("timeout", "accepted"))
def test_partial_create_owns_only_the_confirmed_resource(controller, ambiguous_create):
    """After a partial application, leave the uncertain POST out of cleanup."""
    guard, transport = controller
    token = guard.fabric_test_begin({"first": "vxlanIbgp", "uncertain": "vxlanIbgp", "later": "vxlanIbgp"})["run_token"]
    create(guard, transport, "first")
    if ambiguous_create == "timeout":
        transport.create_timeout.add("uncertain")
    else:
        transport.create_returns_accepted.add("uncertain")

    with pytest.raises(ConnectionError):
        create(guard, transport, "uncertain")
    if ambiguous_create == "accepted":
        transport.fabrics["uncertain"] = transport.fabric("uncertain")
    with pytest.raises(ConnectionError):
        create(guard, transport, "later")
    with pytest.raises(ConnectionError):
        guard.fabric_test_finish(token)

    assert transport.writes == [("POST", FABRICS), ("POST", FABRICS), ("DELETE", FABRICS + "/first")]
    assert transport.fabrics == {"uncertain": transport.fabric("uncertain")}


def test_conflicting_create_receipt_id_cannot_establish_ownership(controller):
    """Reject ownership when create and its independent GET report different IDs."""
    guard, transport = controller
    token = guard.fabric_test_begin({"fixture": "vxlanIbgp"})["run_token"]
    transport.create_receipt_ids["fixture"] = "created-id"
    payload = {**transport.fabric("fixture"), "id": "foreign-id"}

    with pytest.raises(ConnectionError):
        guard.send_request("POST", FABRICS, json.dumps(payload))
    with pytest.raises(ConnectionError):
        guard.fabric_test_finish(token)

    assert transport.writes == [("POST", FABRICS)]
    assert transport.fabrics == {"fixture": payload}


def test_cleanup_verifies_exact_and_inventory_absence_after_failure(controller):
    """Remove the fixture on a later failure and preserve unrelated fabrics."""
    guard, transport = controller
    transport.fabrics["preexisting"] = existing = transport.fabric("preexisting")
    token = guard.fabric_test_begin({"fixture": "vxlanIbgp"})["run_token"]
    create(guard, transport, "fixture")
    begin_cleanup = len(transport.requests)

    try:
        raise RuntimeError("controlled failure after create")
    except RuntimeError:
        assert guard.fabric_test_cleanup(token, "fixture")["changed"]

    cleanup = transport.requests[begin_cleanup:]
    delete_position = cleanup.index(("DELETE", FABRICS + "/fixture"))
    reads_after_delete = cleanup[delete_position + 1 :]
    assert ("GET", FABRICS + "/fixture") in reads_after_delete
    assert any(method == "GET" and path.startswith(FABRICS + "?") for method, path in reads_after_delete)
    assert transport.fabrics == {"preexisting": existing}

    assert not guard.fabric_test_cleanup(token, "fixture")["changed"]
    assert not guard.fabric_test_finish(token)["changed"]
    assert transport.writes == [("POST", FABRICS), ("DELETE", FABRICS + "/fixture")]
    assert transport.fabrics == {"preexisting": existing}


@pytest.mark.parametrize("mismatch", ("category", "id"))
def test_cleanup_refuses_an_identity_mismatch(controller, mismatch):
    """A different identity at the same name never receives a DELETE."""
    guard, transport = controller
    token = guard.fabric_test_begin({"fixture": "vxlan"})["run_token"]
    payload = {**transport.fabric("fixture", "vxlan"), "id": "first-identity"}
    guard.send_request("POST", FABRICS, json.dumps(payload))
    foreign = {**payload, "id": "foreign-identity"} if mismatch == "id" else transport.fabric("fixture", "vxlanIbgp")
    transport.fabrics["fixture"] = foreign

    with pytest.raises(ConnectionError):
        guard.fabric_test_finish(token)

    assert transport.writes == [("POST", FABRICS)]
    assert transport.fabrics == {"fixture": foreign}


def test_cleanup_failure_blocks_further_creates(controller):
    """An exact 404 cannot replace proof of absence in the inventory."""
    guard, transport = controller
    token = guard.fabric_test_begin({"fixture": "vxlan", "later": "vxlan"})["run_token"]
    create(guard, transport, "fixture", "vxlan")
    transport.stale_inventory["fixture"] = transport.fabric("fixture", "vxlan")

    with pytest.raises(ConnectionError):
        guard.fabric_test_cleanup(token, "fixture")
    with pytest.raises(ConnectionError):
        create(guard, transport, "later", "vxlan")

    assert transport.writes == [("POST", FABRICS), ("DELETE", FABRICS + "/fixture")]


def test_mutations_are_blocked_until_the_guard_is_armed_and_outside_the_fabric_path(controller):
    """Guard the transport before begin and deny mutation of any action or foreign name."""
    guard, transport = controller
    with pytest.raises(ConnectionError):
        create(guard, transport, "fixture")

    guard.fabric_test_begin({"fixture": "vxlanIbgp"})
    with pytest.raises(ConnectionError):
        guard.send_request("DELETE", FABRICS + "/unknown")
    with pytest.raises(ConnectionError):
        guard.send_request("POST", FABRICS + "/fixture/deploy", "{}")
    with pytest.raises(ConnectionError):
        create(guard, transport, "unknown")

    assert transport.writes == []


@pytest.mark.parametrize(
    "method, path",
    (
        ("GET", FABRICS + "?category=fabric&max=100&offset=0&sort=name"),
        ("POST", FABRICS),
        ("PUT", FABRICS + "/fixture"),
        ("DELETE", FABRICS + "/fixture"),
    ),
)
def test_sensitive_module_requests_reach_the_transport_marked_sensitive(controller, method, path):
    """Accept the module's sensitive_payload keyword and forward it only on the module's own request."""
    guard, transport = controller
    guard.fabric_test_begin({"fixture": "vxlanIbgp"})
    if method in ("PUT", "DELETE"):
        create(guard, transport, "fixture")
    payload = json.dumps(transport.fabric("fixture")) if method in ("POST", "PUT") else None

    guard.send_request(method, path, payload, sensitive_payload=True)

    assert transport.sensitive_requests == [(method, path)]
