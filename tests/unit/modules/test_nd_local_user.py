# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Exercise the public local-user module with the Infra 4.2.1/4.3.1 REST shapes."""

from __future__ import annotations

from copy import deepcopy
import json
from urllib.parse import unquote

from ansible.module_utils import basic
import pytest

from ansible_collections.cisco.nd.plugins.module_utils.rest import rest_send, sender_nd
from ansible_collections.cisco.nd.plugins.modules import nd_local_user

LOCAL_USERS = "/api/v1/infra/aaa/localUsers"
ND_PASSWORD = "fixture-controller-password"
USER_PASSWORD = "fixture-local-user-password"


class LocalUserConnection:
    """Simulate the controller boundary on the Ansible persistent connection."""

    def __init__(self):
        self.users = {}
        self.requests = []
        self.inventory_response = None
        self.rejected_login = None
        self.rpc_failure = False

    def set_params(self, _params):
        pass

    def send_request(self, verb, path, payload=None):
        body = json.loads(payload) if payload else None
        self.requests.append((verb, path, body))
        if verb == "GET":
            assert path == LOCAL_USERS
            if self.inventory_response is not None:
                status, data = self.inventory_response
            else:
                status, data = 200, {"localusers": list(self.users.values())}
        else:
            if verb == "POST":
                assert path == LOCAL_USERS
                login_id = body["loginID"]
            else:
                assert path.startswith(f"{LOCAL_USERS}/")
                login_id = unquote(path[len(LOCAL_USERS) + 1 :])
            if self.rpc_failure:
                raise ValueError(f"test RPC error for {ND_PASSWORD} and {USER_PASSWORD}")
            if login_id == self.rejected_login:
                status, data = 400, {"code": 400, "message": f"test controller rejection for {ND_PASSWORD} and {USER_PASSWORD}"}
            elif verb == "DELETE":
                self.users.pop(login_id)
                status, data = 204, {}
            else:
                assert verb in {"POST", "PUT"}
                assert body["loginID"] == login_id
                self.users[login_id] = {key: val for key, val in body.items() if key != "password"}
                # A normal acknowledgement can omit fields or echo the submitted password.
                status, data = 200, {"loginID": login_id, "password": body.get("password")}
        return {"RETURN_CODE": status, "MESSAGE": "Test response", "DATA": deepcopy(data)}


@pytest.fixture
def local_user_module(monkeypatch, capsys):
    connection = LocalUserConnection()
    monkeypatch.setattr(sender_nd, "Connection", lambda _socket: connection)
    monkeypatch.setattr(rest_send, "sleep", lambda _seconds: None)

    def run(**params):
        args = {"password": ND_PASSWORD, "_ansible_verbosity": 3, **params}
        monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
        if hasattr(basic, "_ANSIBLE_PROFILE"):
            monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
            monkeypatch.setattr(basic, "_PARSED_MODULE_ARGS", None)
        with pytest.raises(SystemExit) as exit_info:
            nd_local_user.main()
        output = capsys.readouterr().out
        assert ND_PASSWORD not in output
        assert USER_PASSWORD not in output
        return exit_info.value.code, json.loads(output)

    return connection, run


@pytest.mark.parametrize("order", [("admin", "target"), ("target", "admin")])
def test_merge_preview_identifies_update_in_either_order(local_user_module, order):
    controller, run = local_user_module
    controller.users = {login_id: {"loginID": login_id} for login_id in order}
    status, result = run(state="merged", config=[{"login_id": "target", "email": "target@example.com"}], _ansible_check_mode=True)

    assert status == 0
    assert result["changed"]
    assert {row["login_id"]: row for row in result["after"]} == {
        "admin": {"login_id": "admin"},
        "target": {"login_id": "target", "email": "target@example.com"},
    }
    assert controller.requests == [("GET", LOCAL_USERS, None)]
    assert "email" not in controller.users["target"]


@pytest.mark.parametrize(
    ("status_code", "body"),
    [
        (200, {}),
        (200, {"localusers": None}),
        (200, {"localusers": {"loginID": "target"}}),
        (200, []),
        (200, {"localusers": ["not a user"]}),
        (200, {"localusers": [{"firstName": "Missing login ID"}]}),
        (200, {"localusers": [{"loginID": "same"}, {"loginID": "same"}]}),
        (201, {"localusers": []}),
        (204, {}),
        (206, {"localusers": [{"loginID": "target"}]}),
        (404, {}),
    ],
)
def test_unreliable_inventory_blocks_every_write(local_user_module, status_code, body):
    controller, run = local_user_module
    controller.inventory_response = status_code, body
    status, result = run(state="overridden", config=[{"login_id": "target", "email": "target@example.com"}])

    assert status == 1
    assert result["failed"]
    assert result["msg"].startswith("Module execution failed: Initialization failed:")
    assert controller.requests and all(request == ("GET", LOCAL_USERS, None) for request in controller.requests)


def test_valid_empty_inventory_allows_creation_and_masks_secrets(local_user_module):
    controller, run = local_user_module
    status, result = run(
        state="merged",
        output_level="info",
        config=[{"login_id": "target", "user_password": USER_PASSWORD, "security_domains": [{"name": "all", "roles": ["observer"]}]}],
    )

    assert status == 0
    assert result["changed"]
    assert result["after"][0]["login_id"] == "target"
    assert result["after"][0]["user_password"] != USER_PASSWORD
    assert result["proposed"][0]["user_password"] != USER_PASSWORD
    assert result["api_payload"][1]["password"] != USER_PASSWORD
    assert result["api_response"][1]["DATA"]["password"] != USER_PASSWORD
    assert controller.requests == [
        ("GET", LOCAL_USERS, None),
        ("POST", LOCAL_USERS, {"loginID": "target", "password": USER_PASSWORD, "rbac": {"domains": {"all": {"roles": ["observer"]}}}}),
    ]


def test_email_update_persists_and_repeat_sends_no_put(local_user_module):
    controller, run = local_user_module
    login_id = "team/a%#?"
    controller.users = {login_id: {"loginID": login_id, "email": "before@example.com", "firstName": "Existing"}}
    config = [{"login_id": login_id, "email": "after@example.com"}]

    status, result = run(state="merged", config=config)
    assert status == 0
    assert result["changed"]
    assert controller.requests[-1] == (
        "PUT",
        f"{LOCAL_USERS}/team%2Fa%25%23%3F",
        {"loginID": login_id, "email": "after@example.com", "firstName": "Existing"},
    )

    status, observed = run(state="gathered", config=[{"login_id": login_id}])
    assert status == 0
    assert not observed["changed"]
    assert observed["gathered"] == [{"login_id": login_id, "email": "after@example.com", "first_name": "Existing"}]

    status, result = run(state="merged", config=config)
    assert status == 0
    assert not result["changed"]
    assert [request[0] for request in controller.requests] == ["GET", "PUT", "GET", "GET"]


def test_replace_and_override_use_the_existing_collection_semantics(local_user_module):
    controller, run = local_user_module
    controller.users = {"untouched": {"loginID": "untouched"}, "target": {"loginID": "target", "email": "old@example.com"}}
    status, replaced = run(state="replaced", config=[{"login_id": "target", "first_name": "Desired"}])
    assert status == 0
    assert replaced["changed"]
    assert controller.users == {"untouched": {"loginID": "untouched"}, "target": {"loginID": "target", "firstName": "Desired"}}

    status, overridden = run(state="overridden", config=[{"login_id": "target", "first_name": "Desired"}])
    assert status == 0
    assert overridden["changed"]
    assert controller.users == {"target": {"loginID": "target", "firstName": "Desired"}}

    status, deleted = run(state="deleted", config=[{"login_id": "target"}])
    assert status == 0
    assert deleted["changed"]
    assert controller.users == {}
    status, repeated = run(state="deleted", config=[{"login_id": "target"}])
    assert status == 0
    assert not repeated["changed"]
    assert [request[0] for request in controller.requests] == ["GET", "PUT", "GET", "DELETE", "GET", "DELETE", "GET"]


def test_first_write_remains_reported_if_second_write_is_rejected(local_user_module):
    controller, run = local_user_module
    controller.users = {"first": {"loginID": "first"}, "second": {"loginID": "second"}}
    controller.rejected_login = "second"
    status, result = run(
        state="merged",
        output_level="debug",
        config=[{"login_id": login_id, "email": "new@example.com", "user_password": USER_PASSWORD} for login_id in controller.users],
    )

    assert status == 1
    assert result["failed"]
    assert result["changed"]
    assert "test controller rejection" in result["msg"]
    assert {row["login_id"]: row.get("email") for row in result["after"]} == {"first": "new@example.com", "second": None}
    assert [request[0] for request in controller.requests] == ["GET", "PUT", "PUT"]


def test_rpc_failure_masks_passwords_in_module_output(local_user_module):
    controller, run = local_user_module
    controller.rpc_failure = True
    status, result = run(
        state="merged", output_level="debug", config=[{"login_id": "target", "user_password": USER_PASSWORD, "security_domains": [{"name": "all"}]}]
    )

    assert status == 1
    assert result["failed"]
    assert not result["changed"]
    assert "test RPC error" in result["msg"]
    assert [request[0] for request in controller.requests] == ["GET", "POST"]


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ([{"reuse_limitation": 10}], "unsupported properties"),
        ([{}], "must contain at least one filtering criterion"),
    ],
)
def test_gather_filter_errors_keep_their_message_without_a_request(local_user_module, config, message):
    controller, run = local_user_module
    status, result = run(state="gathered", config=config)
    assert status == 1
    assert result["failed"]
    assert message in result["msg"]
    assert not controller.requests
