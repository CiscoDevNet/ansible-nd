# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""HTTPAPI diagnostic messages carry request metadata only; ND still receives the real request."""

import json
from io import StringIO
from types import SimpleNamespace

import pytest
from ansible.module_utils.connection import ConnectionError

from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi
from ansible_collections.cisco.nd.plugins.module_utils.nd import NDModule

# Dummy values that never reach a controller.
CANARY = "c0de359b"
TOKEN = "POC-TOKEN-CANARY-359"
VRF_PATH = "/api/v1/manage/fabrics/FAB/vrfs"
VRF_BODY = json.dumps({"vrfName": "BLUE", "fabricData": {"bgpPassword": CANARY, "bgpPasswordKeyType": "type7"}})


class _Response:
    def __init__(self, url):
        self.url = url
        self.msg = "OK"
        self.headers = {"Content-Length": "12"}

    def getcode(self):
        return 200

    def geturl(self):
        return self.url

    def info(self):
        return {}


class _Connection:
    """Persistent-connection stand-in: records queued diagnostics and what was sent to ND."""

    def __init__(self, send_error=None, response_body=None):
        self.messages = []
        self.sent = []
        self.send_error = send_error
        self.response_body = response_body or {"ok": True}
        self._connected = True
        self._auth = {"Authorization": "Bearer {0}".format(TOKEN), "Cookie": "AuthCookie={0}".format(TOKEN)}
        self.options = {"host": "https://nd.example", "session_key": None, "remote_user": "admin"}

    def get_option(self, name):
        return self.options.get(name)

    def set_option(self, name, value):
        self.options[name] = value

    def queue_message(self, level, message):
        self.messages.append((level, message))

    def pop_messages(self):
        messages, self.messages = self.messages, []
        return messages

    def send(self, path, data, method=None, headers=None):
        self.sent.append({"path": path, "data": data, "method": method, "headers": headers})
        if self.send_error is not None:
            raise self.send_error
        return _Response(self.options["host"] + path), StringIO(json.dumps(self.response_body))


def _httpapi(connection):
    httpapi = HttpApi(connection)
    httpapi.get_option = lambda name: "DefaultAuth"
    httpapi.params = {}
    return httpapi


def _diagnostics(connection):
    return "\n".join(message for _level, message in connection.messages)


def _assert_no_secrets(text):
    assert CANARY not in text
    assert TOKEN not in text


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_json_request_body_reaches_nd_but_not_the_diagnostics(method):
    connection = _Connection()

    _httpapi(connection).send_request(method, VRF_PATH, VRF_BODY)

    assert connection.sent[0]["data"] == VRF_BODY
    text = _diagnostics(connection)
    _assert_no_secrets(text)
    assert method in text
    assert VRF_PATH in text


def test_text_request_body_reaches_nd_but_not_the_diagnostics():
    connection = _Connection()
    cli = "router bgp 65001\n  neighbor 192.0.2.1 password 3 {0}".format(CANARY)

    _httpapi(connection).send_txt_request("POST", "/api/v1/manage/fabrics/FAB/configDeploy", cli)

    assert connection.sent[0]["data"] == cli
    _assert_no_secrets(_diagnostics(connection))


def test_failed_request_keeps_the_body_out_of_the_diagnostics():
    connection = _Connection(send_error=Exception(f"HTTP Error 400: rejected password {CANARY} with token {TOKEN}"))

    with pytest.raises(ConnectionError):
        _httpapi(connection).send_request("PUT", VRF_PATH, VRF_BODY)

    assert connection.sent[0]["data"] == VRF_BODY
    text = _diagnostics(connection)
    _assert_no_secrets(text)
    assert "HTTP Error 400" in text


def test_login_and_logout_diagnostics_keep_authentication_material_private():
    connection = _Connection(response_body={"jwttoken": TOKEN})
    connection.options["password"] = CANARY
    connection._auth = None
    httpapi = _httpapi(connection)
    httpapi.headers["Authorization"] = f"Bearer {TOKEN}"

    httpapi.login("admin", CANARY)
    assert connection._auth["Authorization"] == f"Bearer {TOKEN}"
    httpapi.logout()

    login_request, logout_request = connection.sent
    assert login_request["path"].endswith("/login")
    assert json.loads(login_request["data"])["userPasswd"] == CANARY
    assert logout_request["path"].endswith("/logout")
    assert logout_request["data"] == {}
    assert login_request["headers"]["Authorization"] == logout_request["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert connection._auth is None
    text = _diagnostics(connection)
    _assert_no_secrets(text)
    assert "Authorization" in text
    assert "login() - connection.send" in text
    assert "logout() - connection.send" in text


@pytest.mark.parametrize("action", ["login", "logout"])
def test_failed_authentication_does_not_queue_exception_text(action):
    connection = _Connection(send_error=Exception(f"HTTP Error 401: rejected password {CANARY} with token {TOKEN}"))
    httpapi = _httpapi(connection)

    with pytest.raises(ConnectionError):
        if action == "login":
            connection._auth = None
            connection.options["password"] = CANARY
            httpapi.login("admin", CANARY)
        else:
            httpapi.logout()

    text = _diagnostics(connection)
    _assert_no_secrets(text)
    assert f"{action}() - Generic Exception" in text
    assert "HTTP Error 401" in text


@pytest.mark.parametrize("file_key", ["importfile", "file"])
def test_file_upload_fields_reach_nd_but_not_the_diagnostics(tmp_path, file_key):
    pytest.importorskip("requests_toolbelt")
    upload = tmp_path / "backup.tar.gz"
    upload.write_bytes(b"archive")
    connection = _Connection()

    _httpapi(connection).send_file_request("POST", "/api/v1/backups/import", file=str(upload), data={"encryptionKey": CANARY}, file_key=file_key)

    sent = connection.sent[0]["data"]
    assert CANARY.encode() in sent
    text = _diagnostics(connection)
    _assert_no_secrets(text)
    assert "/api/v1/backups/import" in text
    assert "(body: {0} bytes,".format(len(sent)) in text


def test_nd_module_debug_output_keeps_the_body_out_of_httpapi_logs(monkeypatch):
    connection = _Connection()
    httpapi = _httpapi(connection)
    rpc = SimpleNamespace(
        set_params=lambda params: None,
        send_request=httpapi.send_request,
        pop_messages=connection.pop_messages,
    )
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.nd.Connection", lambda socket_path: rpc)
    module = SimpleNamespace(_socket_path="/tmp/ansible-connection", _debug=False, params={"output_level": "debug"})
    instance = NDModule(module)

    instance.request(VRF_PATH, method="POST", data=json.loads(VRF_BODY))

    assert json.loads(connection.sent[0]["data"]) == json.loads(VRF_BODY)
    assert instance.httpapi_logs
    logs = "\n".join(message for _level, message in instance.httpapi_logs)
    _assert_no_secrets(logs)
    assert VRF_PATH in logs
