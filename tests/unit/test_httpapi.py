# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from unittest.mock import MagicMock

import pytest

from ansible_collections.cisco.nd.plugins.httpapi.nd import HttpApi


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


@pytest.mark.parametrize("response,expected", (({"body": {"buildVersion": "4.3.1.175"}}, "4.3.1.175"), ({"body": {}}, None)))
@pytest.mark.parametrize("legacy_first", [False, True])
def test_nd_version_lookup_is_cached_independently_of_legacy_version(response, expected, legacy_first):
    httpapi = HttpApi(MagicMock())
    httpapi._send_nd_request = MagicMock(return_value=response)

    if legacy_first:
        assert httpapi.get_version() == 12
        httpapi._send_nd_request.assert_not_called()

    assert httpapi.get_version("nd") == expected
    assert httpapi.get_version("ndfc") == 12
    assert httpapi.get_version("nd") == expected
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
