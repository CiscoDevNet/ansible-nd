# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Pagination failures through the ACL and Prefix List module entry points."""

from __future__ import annotations

import re
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import quote

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender
from ansible_collections.cisco.nd.plugins.modules import nd_manage_acl, nd_manage_prefix_list


class _ModuleFailed(Exception):
    """End the module run the same way fail_json would."""


@pytest.mark.parametrize(
    ("module", "collection", "sort", "identity", "entry"),
    [
        (nd_manage_acl, "accessControlLists", "name:asc", {"type": "ipv4"}, {"action": "permit", "protocol": "ip", "src": "any", "dst": "any"}),
        (nd_manage_prefix_list, "ipv4PrefixLists", "name:asc,tenantName:asc", {"ip_version": "ipv4"}, {"action": "permit", "prefix": "10.0.0.0/8"}),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True], ids=["apply", "check"])
@pytest.mark.parametrize(
    ("status", "message"),
    [(200, "lacks required .* wrapper"), (404, "HTTP 404 for the collection"), (403, "Request failed")],
)
def test_incomplete_collection_fails_before_any_write(
    monkeypatch: pytest.MonkeyPatch,
    module,
    collection: str,
    sort: str,
    identity: dict,
    entry: dict,
    check_mode: bool,
    status: int,
    message: str,
) -> None:
    """Neither controller writes nor check-mode simulations can use partial state."""
    fail_json = Mock(side_effect=_ModuleFailed)
    exit_json = Mock()
    stub = SimpleNamespace(
        params={
            "fabric_name": "SITE1",
            "state": "overridden",
            "config": [dict(identity, name="TARGET", entries=[dict(entry, sequence_number=10)])],
        },
        check_mode=check_mode,
        fail_json=fail_json,
        exit_json=exit_json,
    )
    monkeypatch.setattr(module, "AnsibleModule", lambda **_: stub)
    monkeypatch.setattr(module, "setup_logging", lambda _: None)

    attempted = []
    commit = RestSend.commit

    def track_request(rest_send: RestSend) -> None:
        attempted.append((rest_send.verb, rest_send.path))
        commit(rest_send)

    responses = iter(
        [
            {
                "RETURN_CODE": 200,
                "MESSAGE": "OK",
                "DATA": {collection: [{"name": "EXISTING"}], "meta": {"counts": {"total": 2}}},
            },
            {"RETURN_CODE": status, "MESSAGE": "Test response", "DATA": {}},
        ]
    )

    def send(sender: Sender) -> None:
        sender.response = next(responses)

    monkeypatch.setattr(RestSend, "commit", track_request)
    monkeypatch.setattr(Sender, "commit", send)

    with pytest.raises(_ModuleFailed):
        module.main()

    exit_json.assert_not_called()
    fail_json.assert_called_once()
    assert attempted == [
        (HttpVerbEnum.GET, f"/api/v1/manage/fabrics/SITE1/{collection}?max=100&offset={offset}&sort={quote(sort, safe='')}") for offset in (0, 1)
    ]
    assert re.search(message, fail_json.call_args.kwargs["msg"])
