# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Route the real Ansible modules' persistent-connection RPCs to a synthetic ND."""

from __future__ import annotations

import json
import os
import sys
from importlib.abc import Loader, MetaPathFinder
from importlib.machinery import PathFinder
from pathlib import Path
from urllib.parse import urlsplit


class SyntheticNDConnection:
    """Model a full fabric PUT and reject any request outside the test contract."""

    def __init__(self, socket_path):
        if socket_path:
            raise ValueError("The fabric settings fixture requires Ansible's local connection")
        self.fixture_path = Path(os.environ["ND_SETTINGS_TEST_FIXTURE"])

    def set_params(self, _params):
        """The synthetic controller needs no connection parameters."""

    def get_option(self, option):
        if option != "persistent_log_messages":
            raise AssertionError("Unexpected connection option in the fabric settings integration target")
        return False

    def get_product_version(self, _platform="nd"):
        return self._load_fixture()["release"]["product_version"]

    def get_build_version(self, _platform="nd"):
        return self._load_fixture()["release"]["build_version"]

    def _load_fixture(self):
        return json.loads(self.fixture_path.read_text(encoding="utf-8"))

    def send_request(self, method, path, data=None, *, sensitive_payload=False):
        if not sensitive_payload:
            raise AssertionError("Fabric settings REST payloads must be marked sensitive")
        parsed = urlsplit(path)
        if parsed.path != "/api/v1/manage/fabrics/ndit-settings" or parsed.query:
            raise AssertionError("Unexpected fabric settings test endpoint")

        fixture = self._load_fixture()
        fabric = fixture["fabric"]
        if method == "PUT":
            proposed = json.loads(data)
            common = fabric.keys() & proposed.keys()
            changed_keys = (fabric.keys() ^ proposed.keys()) | {
                key for key in common if json.dumps(fabric[key], sort_keys=True) != json.dumps(proposed[key], sort_keys=True)
            }
            if changed_keys not in ({"telemetrySettings"}, {"externalStreamingSettings"}):
                raise AssertionError("Fabric settings test PUT failed to preserve the complete unrelated fabric configuration")

            fixture["fabric"] = proposed
            fixture["writes"].append(proposed)
            self.fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            fabric = proposed
        elif method == "GET":
            fabric["telemetrySettings"]["flowCollection"]["operatingMode"] = "flowTelemetry"
        else:
            raise AssertionError("Unexpected write method in the fabric settings integration target")

        return {"RETURN_CODE": 200, "REQUEST_PATH": path, "METHOD": method, "DATA": fabric, "MESSAGE": "OK"}


class ConnectionLoader(Loader):
    """Install the fake RPC after Ansible loads its bundled connection module."""

    def __init__(self, loader):
        self.loader = loader

    def create_module(self, spec):
        return self.loader.create_module(spec)

    def exec_module(self, module):
        self.loader.exec_module(module)
        module.Connection = SyntheticNDConnection


class ConnectionFinder(MetaPathFinder):
    """Delay the transport patch until the module bundle is on the import path."""

    def find_spec(self, fullname, path, target=None):
        if fullname != "ansible.module_utils.connection":
            return None
        spec = PathFinder.find_spec(fullname, path, target)
        if spec is not None and spec.loader is not None:
            spec.loader = ConnectionLoader(spec.loader)
        return spec


if os.environ.get("ND_SETTINGS_TEST_FIXTURE"):
    sys.meta_path.insert(0, ConnectionFinder())
