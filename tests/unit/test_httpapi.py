# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from http.client import HTTPMessage
from unittest.mock import MagicMock

import pytest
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


@pytest.mark.parametrize(
    ("response", "build_version", "product_version"),
    (
        ({"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175", "productVersion": "4.3.1a"}}, "4.3.1.175", "4.3.1a"),
        ({"RETURN_CODE": 200, "body": {"buildVersion": "4.3.1.175"}}, "4.3.1.175", None),
        ({"RETURN_CODE": 200, "body": {}}, None, None),
    ),
)
@pytest.mark.parametrize("legacy_first", [False, True])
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


def test_custom_file_key_sends_exactly_one_named_part(tmp_path):
    from email.parser import BytesParser
    from email.policy import default

    upload = tmp_path / "metadata.tar.gz"
    upload.write_bytes(b"bundle")
    connection = MagicMock()
    connection.send.return_value = (None, None)
    httpapi = HttpApi(connection)
    httpapi._verify_response = MagicMock(return_value={})
    httpapi.send_file_request("POST", "/upload", file=str(upload), file_key="inputFile")
    path, body = connection.send.call_args.args
    assert path == "/upload"
    content_type = connection.send.call_args.kwargs["headers"]["Content-Type"]
    parsed = BytesParser(policy=default).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    parts = list(parsed.iter_parts())
    assert [part.get_param("name", header="content-disposition") for part in parts] == ["inputFile"]
    assert parts[0].get_payload(decode=True) == b"bundle"


def test_custom_file_key_uses_optional_extension_and_content_type(tmp_path):
    from email.parser import BytesParser
    from email.policy import default

    upload = tmp_path / "metadata.tar.bin"
    upload.write_bytes(b"bundle")
    connection = MagicMock()
    connection.send.return_value = (None, None)
    httpapi = HttpApi(connection)
    httpapi._verify_response = MagicMock(return_value={})
    httpapi.send_file_request(
        "POST",
        "/upload",
        file=str(upload),
        file_key="inputFile",
        file_ext=".gz",
        file_content_type="application/x-gzip",
    )
    path, body = connection.send.call_args.args
    assert path == "/upload"
    content_type = connection.send.call_args.kwargs["headers"]["Content-Type"]
    parsed = BytesParser(policy=default).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    parts = list(parsed.iter_parts())
    assert len(parts) == 1
    assert parts[0].get_param("name", header="content-disposition") == "inputFile"
    assert parts[0].get_filename() == "metadata.tar.gz"
    assert parts[0].get_content_type() == "application/x-gzip"
    assert parts[0].get_payload(decode=True) == b"bundle"


@pytest.mark.parametrize("filename,expected_type", [("metadata.json", "application/json"), ("metadata.unknown-extension", "application/octet-stream")])
@pytest.mark.parametrize("file_key,remote_path,part_name", [("file", None, "file"), ("inputFile", None, "inputFile"), ("file", "/temp", "name")])
def test_upload_guesses_file_content_type(tmp_path, filename, expected_type, file_key, remote_path, part_name):
    from email.parser import BytesParser
    from email.policy import default

    upload = tmp_path / filename
    upload.write_bytes(b"bundle")
    connection = MagicMock()
    connection.send.return_value = (None, None)
    httpapi = HttpApi(connection)
    httpapi._verify_response = MagicMock(return_value={})

    httpapi.send_file_request("POST", "/upload", file=str(upload), file_key=file_key, remote_path=remote_path)

    content_type = connection.send.call_args.kwargs["headers"]["Content-Type"]
    body = connection.send.call_args.args[1]
    parsed = BytesParser(policy=default).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    parts = {part.get_param("name", header="content-disposition"): part for part in parsed.iter_parts()}
    assert parts[part_name].get_content_type() == expected_type
    assert parts[part_name].get_filename() == filename
    assert parts[part_name].get_payload(decode=True) == b"bundle"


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
