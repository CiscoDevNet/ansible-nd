# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import json
import re
import secrets
import time
from urllib.parse import urlencode

from ansible.module_utils.connection import ConnectionError

from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi as NdHttpApi
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.collection_query import (
    ManageFabricCollectionQueryMixin,
)

DOCUMENTATION = """
name: nd_fabric_test_guard
short_description: Guard fabric mutations in integration tests
description:
- Uses the standard Nexus Dashboard HTTPAPI transport with run-scoped fixture ownership checks.
options:
  login_domain:
    description: Nexus Dashboard login domain.
    type: string
    env:
    - name: ANSIBLE_HTTPAPI_LOGIN_DOMAIN
    vars:
    - name: ansible_httpapi_login_domain
"""

COLLECTION = "/api/v1/manage/fabrics"
NAME = re.compile(r"[A-Za-z0-9_-]+")
FABRIC_TYPES = {
    "aimlVxlanEbgp": "fabric",
    "aimlVxlanIbgp": "fabric",
    "externalConnectivity": "fabric",
    "vxlanCampus": "fabric",
    "vxlanEbgp": "fabric",
    "vxlanIbgp": "fabric",
    "vxlan": "fabricGroup",
}
SUCCESS = {200, 201, 202, 204}
IDENTITY_FIELDS = ("id", "fabricId", "fabricUuid")
MAX_PAGES = 100
READ_ATTEMPTS = 4


class HttpApi(NdHttpApi):
    """Enforce fixture ownership at the wire boundary of the integration targets."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._run_token = None
        self._fixtures = {}
        self._owned = {}
        self._attempted_creates = set()
        self._pending_deletes = set()
        self._uncertain_creates = set()

    def _inventory(self, category):
        names = set()
        offset = 0
        page_size = ManageFabricCollectionQueryMixin.fabric_inventory_page_size
        for page_index in range(MAX_PAGES):
            query = urlencode({"category": category, "max": page_size, "offset": offset, "sort": "name"})
            response = super().send_request("GET", f"{COLLECTION}?{query}")
            body = response.get("body")
            page = body.get("fabrics") if isinstance(body, dict) else None
            if response.get("RETURN_CODE") != 200 or not isinstance(page, list) or len(page) > page_size:
                raise ConnectionError("Cannot establish bounded fabric inventory")
            page_names = {item.get("name") for item in page if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]}
            more = ManageFabricCollectionQueryMixin._inventory_has_next_page(body, len(page), offset)
            if len(page_names) != len(page) or names.intersection(page_names) or (more and not page_names):
                raise ConnectionError("Fabric inventory repeated entries or made no progress")
            names.update(page_names)
            if not more:
                return names
            offset += len(page)
        raise ConnectionError("Fabric inventory exceeded the page bound")

    def _get(self, name):
        response = super().send_request("GET", f"{COLLECTION}/{name}")
        if response.get("RETURN_CODE") == 404:
            return None
        body = response.get("body")
        if response.get("RETURN_CODE") != 200 or not isinstance(body, dict) or body.get("name") != name:
            raise ConnectionError(f"Cannot establish exact fabric identity for {name!r}")
        return body

    @staticmethod
    def _family(body):
        management = body.get("management")
        return body.get("category"), management.get("type") if isinstance(management, dict) else None

    @classmethod
    def _identity(cls, body):
        return (*cls._family(body), *(body.get(field) for field in IDENTITY_FIELDS))

    def _check_owner(self, name):
        if name not in self._owned:
            raise ConnectionError(f"Fabric {name!r} is outside current-run ownership")
        body = self._get(name)
        if body is not None and self._identity(body) != self._owned[name]:
            raise ConnectionError(f"Fabric identity changed for {name!r}")
        return body

    def _require_run(self, run_token):
        if not self._run_token or run_token != self._run_token:
            raise ConnectionError("Fabric guard run is unavailable on the current HTTPAPI socket")

    def fabric_test_begin(self, fabrics):
        if self._run_token is not None:
            raise ConnectionError("A fabric guard run is already active")
        if (
            not isinstance(fabrics, dict)
            or not fabrics
            or any(
                not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(family, str) or family not in FABRIC_TYPES
                for name, family in fabrics.items()
            )
        ):
            raise ConnectionError("Fabric guard requires exact fixture names and supported fabric types")

        categories = {FABRIC_TYPES[family] for family in fabrics.values()}
        inventory = set().union(*(self._inventory(category) for category in sorted(categories)))
        for name in fabrics:
            if name in inventory or self._get(name) is not None:
                raise ConnectionError(f"Fabric test name collision for {name!r}")

        self._fixtures = {name: (FABRIC_TYPES[family], family) for name, family in fabrics.items()}
        self._run_token = secrets.token_hex(16)
        return {"run_token": self._run_token}

    def _write_payload(self, data):
        try:
            body = data if isinstance(data, dict) else json.loads(data)
        except (TypeError, ValueError):
            raise ConnectionError("Invalid fabric test payload") from None
        if not isinstance(body, dict) or any(key in body for key in ("members", "switches", "fabricGroupMembers")):
            raise ConnectionError("Invalid fabric test payload")
        name = body.get("name")
        if not isinstance(name, str) or self._fixtures.get(name) != self._family(body):
            raise ConnectionError("Fabric test payload is outside the exact fixture names and types")
        return name

    def _create(self, name, data, *, sensitive_payload=False):
        if name in self._attempted_creates or self._uncertain_creates or self._pending_deletes:
            raise ConnectionError("Fabric create is blocked after a previous attempt or an unverified mutation")
        category = self._fixtures[name][0]
        if name in self._inventory(category) or self._get(name) is not None:
            raise ConnectionError(f"Fabric test name collision for {name!r}")

        self._attempted_creates.add(name)
        self._uncertain_creates.add(name)
        try:
            response = super().send_request("POST", COLLECTION, data, sensitive_payload=sensitive_payload)
            if response.get("RETURN_CODE") in SUCCESS:
                receipt = response.get("body")
                for attempt in range(READ_ATTEMPTS):
                    body = self._get(name)
                    if body is not None:
                        if self._family(body) != self._fixtures[name]:
                            break
                        if isinstance(receipt, dict) and "name" in receipt:
                            if receipt["name"] != name or any(
                                receipt.get(field) is not None and receipt[field] != body.get(field) for field in IDENTITY_FIELDS
                            ):
                                break
                        self._owned[name] = self._identity(body)
                        self._uncertain_creates.remove(name)
                        return response
                    if attempt + 1 < READ_ATTEMPTS:
                        time.sleep(0.5)
        except Exception:
            raise ConnectionError(f"Create outcome is uncertain for {name!r}") from None
        raise ConnectionError(f"Create outcome is uncertain for {name!r}")

    def _verify_absence(self, name):
        for attempt in range(READ_ATTEMPTS):
            body = self._check_owner(name)
            if body is None and name not in self._inventory(self._fixtures[name][0]):
                del self._owned[name]
                self._pending_deletes.discard(name)
                return
            if attempt + 1 < READ_ATTEMPTS:
                time.sleep(0.5)
        raise ConnectionError(f"Cleanup could not verify absence of {name!r}")

    def _delete(self, name, data=None, *, sensitive_payload=False):
        if self._check_owner(name) is None:
            self._verify_absence(name)
            return {"RETURN_CODE": 404, "status": 404, "body": {}, "DATA": {}}
        if name in self._pending_deletes:
            raise ConnectionError(f"Cleanup will not repeat the DELETE request for {name!r}")
        self._pending_deletes.add(name)
        try:
            response = super().send_request("DELETE", f"{COLLECTION}/{name}", data, sensitive_payload=sensitive_payload)
        except Exception:
            raise ConnectionError(f"DELETE outcome is uncertain for {name!r}") from None
        self._verify_absence(name)
        return response

    def fabric_test_cleanup(self, run_token, name):
        self._require_run(run_token)
        if not isinstance(name, str) or name not in self._fixtures:
            raise ConnectionError("Cleanup requires an exact configured fixture name")
        if name in self._uncertain_creates:
            raise ConnectionError(f"Cannot clean up {name!r} with uncertain create ownership")
        if name not in self._owned:
            return {"changed": False}
        response = self._delete(name)
        return {"changed": response.get("RETURN_CODE") in SUCCESS}

    def fabric_test_finish(self, run_token):
        self._require_run(run_token)
        changed = False
        for name in tuple(self._owned):
            try:
                result = self.fabric_test_cleanup(run_token, name)
                changed = result["changed"] or changed
            except Exception:
                # Try the other proven fixtures, then fail with the unresolved exact names.
                continue
        unresolved = sorted(self._owned)
        for name in sorted(self._uncertain_creates):
            # A read can report presence after an ambiguous POST. It cannot establish ownership.
            try:
                observed = "absent on exact GET" if self._get(name) is None else "present with uncertain ownership"
            except Exception:
                observed = "exact GET inconclusive"
            unresolved.append(f"{name} ({observed})")
        if unresolved:
            raise ConnectionError(f"Unverified fabric test cleanup: {', '.join(unresolved)}")
        self._run_token = None
        self._fixtures.clear()
        self._attempted_creates.clear()
        return {"changed": changed}

    def send_request(self, method, path, data=None, *, sensitive_payload=False):
        method = method.upper()
        if method == "GET":
            return super().send_request(method, path, data, sensitive_payload=sensitive_payload)
        self._require_run(self._run_token)
        if method == "POST" and path == COLLECTION:
            return self._create(self._write_payload(data), data, sensitive_payload=sensitive_payload)
        name = path.removeprefix(f"{COLLECTION}/")
        if not path.startswith(f"{COLLECTION}/") or not NAME.fullmatch(name):
            raise ConnectionError("Fabric integration guard blocked an out-of-scope request")
        if method == "DELETE":
            return self._delete(name, data, sensitive_payload=sensitive_payload)
        if method == "PUT":
            if self._uncertain_creates or self._pending_deletes:
                raise ConnectionError("Fabric update is blocked after an unverified mutation")
            if self._write_payload(data) == name and self._check_owner(name) is not None:
                return super().send_request(method, path, data, sensitive_payload=sensitive_payload)
        raise ConnectionError("Fabric integration guard blocked an out-of-scope request")

    def send_txt_request(self, method, path, txt=None):
        raise ConnectionError("Fabric integration guard blocked a text request")

    def send_file_request(self, method, path, file=None, data=None, remote_path=None, file_key=None):
        raise ConnectionError("Fabric integration guard blocked a file request")
