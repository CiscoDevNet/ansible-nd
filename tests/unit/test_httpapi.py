# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

import json
from unittest.mock import MagicMock

import pytest

from ansible.module_utils.connection import ConnectionError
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
