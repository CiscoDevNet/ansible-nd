# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from http.client import HTTPMessage
import json
from unittest.mock import MagicMock

import pytest
from ansible.module_utils.connection import ConnectionError

from ansible.module_utils.connection import ConnectionError
from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler


@pytest.mark.parametrize("connected", [False, True])
def test_send_request_preserves_persistent_command_timeout(connected):
    connection = MagicMock()
    connection._connected = connected
    options = {
        "host": "https://nd.example",
        "persistent_command_timeout": 1000,
        "session_key": None,
        "remote_user": "admin",
    }
    connection.get_option.side_effect = options.get
    connection.set_option.side_effect = options.__setitem__
    connection.send.return_value = (None, '{"ok": true}')
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {"timeout": 30}

    httpapi.send_request("GET", "/api/v1/test")

    assert connection._connected is connected
    assert options["persistent_command_timeout"] == 1000
    assert not any(call.args and call.args[0] == "persistent_command_timeout" for call in connection.set_option.call_args_list)


def test_httpapi_masks_logged_request_but_sends_original():
    connection = MagicMock()
    connection._connected = True
    options = {"host": "https://nd.example", "session_key": None, "remote_user": "admin"}
    connection.get_option.side_effect = options.get
    connection.set_option.side_effect = options.__setitem__
    connection.send.return_value = (None, '{"ok": true}')
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {}
    payload = json.dumps(
        {
            "vrfTemplateConfig": json.dumps({"bgpPassword": "aabbccdd"}),
            "name": "BLUE",
            "extraConfig": "username alice password 7 cliSecret\nfeature bgp",
            "md5AuthenticationKey": "networkSecret",
        }
    )

    httpapi.send_request("POST", "/api/v1/test", payload)

    assert connection.send.call_args.args[1] == payload
    messages = " ".join(str(call) for call in connection.queue_message.call_args_list)
    assert "aabbccdd" not in messages
    assert "cliSecret" not in messages
    assert "networkSecret" not in messages
    assert "********" in messages
    assert "BLUE" in messages
    assert "feature bgp" in messages


def test_httpapi_masks_request_secret_in_connection_errors():
    connection = MagicMock()
    connection._connected = True
    options = {"host": "https://nd.example", "session_key": None, "remote_user": "admin"}
    connection.get_option.side_effect = options.get
    connection.set_option.side_effect = options.__setitem__
    connection.send.side_effect = ConnectionError("request failed for aabbccdd")
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {}

    with pytest.raises(ConnectionError) as error:
        httpapi.send_request("POST", "/api/v1/test", '{"bgpPassword":"aabbccdd"}')

    assert "aabbccdd" not in str(error.value)
    assert "aabbccdd" not in str(connection.queue_message.call_args_list)


def test_httpapi_masks_session_and_header_secrets_in_error_and_log():
    connection = MagicMock()
    connection._connected = True
    connection._auth = {"Authorization": "Bearer bearer-secret", "Cookie": "AuthCookie=bearer-secret"}
    options = {"host": "https://nd.example", "session_key": {"X-Nd-Apikey": "api-secret"}, "remote_user": "admin"}
    connection.get_option.side_effect = options.get
    connection.set_option.side_effect = options.__setitem__
    connection.send.side_effect = ConnectionError("api-secret bearer-secret")
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {}
    headers = {"Authorization": "Bearer bearer-secret", "X-Nd-Apikey": "api-secret"}

    with pytest.raises(ConnectionError) as error:
        httpapi._send_nd_request("GET", "/api/test", headers)

    assert "api-secret" not in str(error.value)
    assert "bearer-secret" not in str(error.value)
    assert "api-secret" not in str(connection.queue_message.call_args_list)
    assert "bearer-secret" not in str(connection.queue_message.call_args_list)
    assert connection.send.call_args.kwargs["headers"] == headers


def test_httpapi_masks_secret_in_preformatted_connection_error():
    connection = MagicMock()
    connection._connected = True
    connection._auth = None
    connection.get_option.side_effect = {"host": "https://nd.example", "remote_user": "admin"}.get
    connection.send.side_effect = ConnectionError("response {'token': 'returned-secret'}")
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {}

    with pytest.raises(ConnectionError) as error:
        httpapi.send_request("GET", "/api/test")

    assert "returned-secret" not in str(error.value)
    assert "returned-secret" not in str(connection.queue_message.call_args_list)


def test_httpapi_multipart_does_not_log_raw_fields(tmp_path, monkeypatch):
    from ansible_collections.cisco.nd.plugins.httpapi import nd as httpapi_module

    connection = MagicMock()
    connection._auth = None
    connection.get_option.side_effect = {"session_key": None}.get
    connection.send.return_value = (None, None)
    httpapi = HttpApi(connection)
    httpapi._verify_response = MagicMock(return_value={"status": 200})
    encoder = MagicMock()
    encoder.content_type = "multipart/form-data"
    encoder.to_string.return_value = b"original-body"
    encoder_class = MagicMock(return_value=encoder)
    monkeypatch.setattr(httpapi_module, "HAS_MULTIPART_ENCODER", True)
    monkeypatch.setattr(httpapi_module, "MultipartEncoder", encoder_class, raising=False)
    upload = tmp_path / "file.json"
    upload.write_text("test", encoding="utf-8")
    data = {"password": "multipart-secret", "name": "upload"}

    httpapi.send_file_request("POST", "/upload", str(upload), data=data, file_key="importfile")

    assert json.loads(encoder_class.call_args.kwargs["fields"]["spec"])["password"] == "multipart-secret"
    assert connection.send.call_args.args[1] == b"original-body"
    assert "multipart-secret" not in str(connection.queue_message.call_args_list)


def test_login_masks_password_in_fallback_and_failure_logs():
    connection = MagicMock()
    connection._auth = None
    options = {"host": "https://nd.example", "remote_user": "admin", "password": "loginSecret"}
    connection.get_option.side_effect = options.get
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")
    httpapi.params = {}
    httpapi._attempt_login = MagicMock(side_effect=RuntimeError("controller echoed loginSecret"))

    with pytest.raises(ConnectionError) as error:
        httpapi.login("admin", "loginSecret")

    assert "loginSecret" not in str(connection.queue_message.call_args_list)
    assert "loginSecret" not in str(error.value)
    assert "********" in str(connection.queue_message.call_args_list)


@pytest.mark.parametrize("response,expected", (({"body": {"buildVersion": "4.3.1.175"}}, "4.3.1.175"), ({"body": {}}, None)))

@pytest.mark.parametrize(
    ("response", "build_version", "product_version"),
    (
        ({"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175", "productVersion": "4.3.1a"}}, "4.3.1.175", "4.3.1a"),
        ({"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175"}}, "4.3.1.175", None),
        ({"RETURN_CODE": 200, "body": {}}, None, None),
    ),
)
def test_nd_versions_are_cached_independently_of_legacy_version(response, build_version, product_version, legacy_first):
    httpapi = HttpApi(MagicMock())
    httpapi._send_nd_request = MagicMock(return_value=response)

    if legacy_first:
        assert httpapi.get_version() == 12
        httpapi._send_nd_request.assert_not_called()

    assert httpapi.get_version("nd") == build_version
    assert httpapi.get_build_version("nd") == build_version
    assert httpapi.get_product_version("nd") == product_version
    assert httpapi.get_version("ndfc") == 12
    assert httpapi.get_version("nd") == build_version
    assert httpapi.get_product_version("nd") == product_version
    assert httpapi.get_version() == 12
    httpapi._send_nd_request.assert_called_once_with("GET", "/api/v1/infra/about", httpapi.headers)


def test_nd_version_lookup_retries_after_connection_error():
    httpapi = HttpApi(MagicMock())
    httpapi._send_nd_request = MagicMock(
        side_effect=[
            ConnectionError("about request failed"),
            {"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175", "productVersion": "4.3.1a"}},
        ],
    )

    with pytest.raises(ConnectionError, match="about request failed"):
        httpapi.get_product_version("nd")

    assert httpapi.get_version("nd") == "4.3.1.175"
    assert httpapi.get_product_version("nd") == "4.3.1a"
    assert httpapi._send_nd_request.call_count == 2


@pytest.mark.parametrize(
    "failed_response",
    [
        {"RETURN_CODE": 503, "body": {"productVersion": "unexpected"}},
        {"RETURN_CODE": 200, "body": None},
        {"RETURN_CODE": 200, "body": []},
        {"RETURN_CODE": 200},
    ],
)
def test_nd_version_lookup_retries_after_unsuccessful_response(failed_response):
    httpapi = HttpApi(MagicMock())
    httpapi._send_nd_request = MagicMock(
        side_effect=[failed_response, {"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175", "productVersion": "4.3.1a"}}],
    )

    assert httpapi.get_product_version() is None
    assert httpapi.get_product_version() == "4.3.1a"
    assert httpapi.get_build_version() == "4.3.1.175"
    assert httpapi._send_nd_request.call_count == 2


@pytest.mark.parametrize(("option", "value"), [("host", "https://next-nd.example"), ("port", 8443), ("use_ssl", False)])
@pytest.mark.parametrize("module_override", [False, True])
def test_nd_version_cache_reloads_for_effective_controller_changes(option, value, module_override):
    options = {"host": "https://nd.example", "port": 443, "use_ssl": True}
    connection = MagicMock()
    connection.get_option.side_effect = options.get
    httpapi = HttpApi(connection)
    httpapi._send_nd_request = MagicMock(
        side_effect=[
            {"RETURN_CODE": 200, "body": {"buildVersion": "4.2.1.10", "productVersion": "4.2.1"}},
            {"RETURN_CODE": 503, "body": {}},
            {"RETURN_CODE": 503, "body": {}},
            {"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175", "productVersion": "4.3.1a"}},
        ],
    )

    assert httpapi.get_product_version() == "4.2.1"
    assert httpapi.get_build_version() == "4.2.1.10"
    httpapi.set_params({**options, "fabric": "another_fabric"})
    assert httpapi.get_product_version() == "4.2.1"
    httpapi._send_nd_request.assert_called_once()

    if module_override:
        httpapi.set_params({option: value})
    else:
        httpapi.set_params({option: None})
        options[option] = value

    assert httpapi.get_product_version() is None
    assert httpapi.get_build_version() is None
    assert httpapi.get_version("nd") == "4.3.1.175"
    assert httpapi.get_product_version() == "4.3.1a"
    assert httpapi._send_nd_request.call_count == 4


@pytest.mark.parametrize(
    ("status", "header", "safe_modified", "changed"),
    [
        (200, " FaLsE ", "false", False),
        (204, " FaLsE ", "false", False),
        (200, " TrUe ", "true", True),
        (200, "example-sensitive-value", None, True),
        (200, None, None, True),
        (400, "true", None, False),
    ],
)
def test_sensitive_request_preserves_only_validated_modify_result(status, header, safe_modified, changed):
    connection = MagicMock()
    connection._connected = True
    connection.get_option.side_effect = {"host": "https://nd.example", "session_key": None}.get
    response = MagicMock()
    response.getcode.return_value = status
    response.headers = HTTPMessage()
    response.headers["Set-Cookie"] = "example-sensitive-cookie"
    if header is not None:
        response.headers["mOdIfIeD"] = header
    connection.send.return_value = (response, None)
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")

    result = httpapi.send_request("PUT", "/api/v1/test", "example-sensitive-payload", sensitive_payload=True)
    handler = ResponseHandler()
    handler.verb = HttpVerbEnum.PUT
    handler.response = result
    handler.sensitive_response = True
    handler.commit()

    assert result.get("modified") == safe_modified
    assert ("modified" in result) is (safe_modified is not None)
    assert handler.result["changed"] is changed
    assert "set-cookie" not in result
    assert "example-sensitive-" not in str(result)
    assert "example-sensitive-" not in str(connection.queue_message.call_args_list)


def test_sensitive_request_hides_body_and_headers_from_messages():
    """Successful GET data reaches the module only, with no raw body or headers in queued messages."""
    connection = MagicMock()
    connection._connected = True
    connection.get_option.side_effect = {"host": "https://nd.example", "session_key": None}.get
    response = MagicMock()
    response.getcode.return_value = 200
    response.headers = {"set-cookie": "example-sensitive-cookie"}
    connection.send.return_value = (response, '{"key":"example-sensitive-value"}')
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")

    result = httpapi.send_request("GET", "/api/v1/test", sensitive_payload=True)

    assert result["DATA"] == {"key": "example-sensitive-value"}
    assert "set-cookie" not in result
    messages = str(connection.queue_message.call_args_list)
    assert "GET /api/v1/test" in messages
    assert "HTTP 200" in messages
    assert "example-sensitive-" not in messages


@pytest.mark.parametrize("status", [200, 400])
def test_sensitive_request_hides_malformed_or_failed_responses(status):
    """Raw response content is suppressed for HTTP errors and malformed success responses."""
    connection = MagicMock()
    connection._connected = True
    connection.get_option.side_effect = {"host": "https://nd.example", "session_key": None}.get
    response = MagicMock()
    response.getcode.return_value = status
    connection.send.return_value = (response, "response echoed example-sensitive-value")
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")

    result = httpapi.send_request("PUT", "/api/v1/test", "example-sensitive-value", sensitive_payload=True)

    assert result["RETURN_CODE"] == status
    assert result["DATA"] is None
    assert "example-sensitive-value" not in str(result)
    assert "example-sensitive-value" not in str(connection.queue_message.call_args_list)


def test_sensitive_httpapi_exception_hides_transport_detail():
    """Transport errors avoid echoing their message or attaching a traceback that could contain request data."""
    connection = MagicMock()
    connection._connected = True
    connection.get_option.side_effect = {"host": "https://nd.example", "session_key": None}.get
    connection.send.side_effect = ConnectionError("request echoed example-sensitive-value")
    httpapi = HttpApi(connection)
    httpapi.get_option = MagicMock(return_value="DefaultAuth")

    with pytest.raises(ConnectionError, match="PUT /api/v1/test") as caught:
        httpapi.send_request("PUT", "/api/v1/test", "example-sensitive-value", sensitive_payload=True)

    assert "example-sensitive-value" not in str(caught.value)
    assert "example-sensitive-value" not in str(connection.queue_message.call_args_list)
    assert caught.value.__suppress_context__
