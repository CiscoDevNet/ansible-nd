# Copyright: (c) 2026, Mike Wiebe (@mikewiebe)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Public Network attachment planning and scope regressions."""

from copy import deepcopy
import json
from urllib.parse import urlsplit

import pytest
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.modules import nd_manage_networks
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender


class ModuleFinished(BaseException):
    def __init__(self, result):
        self.result = result


class ArgumentModule(basic.AnsibleModule):
    def exit_json(self, **result):
        raise ModuleFinished(result)

    def fail_json(self, **result):
        raise ModuleFinished(dict(result, failed=True))


class Controller:
    def __init__(self, reject, reject_peer=False, *, missing_peer=False, adding_port=False, fabric_type="vxlanIbgp"):
        self.fabric_type = fabric_type
        self.reject = reject
        self.reject_peer = reject_peer
        self.calls = []
        self.missing_direction = None
        self.definitions = [
            {
                "fabricName": "MAIN",
                "networkName": name,
                "networkId": network_id,
                "networkMode": "layer2",
                "networkType": fabric_type,
                "vrfName": "NA",
                "vlanId": vlan,
                "networkStatus": "deployed",
                "displayName": name,
            }
            for name, network_id, vlan in (("BLUE", 20001, 101), ("SHARED", 20002, 102))
        ]
        self.attachments = [
            {
                "networkName": "BLUE",
                "switchId": "S1",
                "peerSwitchId": "S2",
                "attach": True,
                "vlanId": 101,
                "status": "inSync",
                "interfaces": [{"mode": "trunk", "interfaceRange": port} for port in ("Ethernet1/1", "Ethernet1/2")],
            },
            {
                "networkName": "BLUE",
                "switchId": "S2",
                "peerSwitchId": "S1",
                "attach": True,
                "vlanId": 101,
                "status": "inSync",
                "interfaces": [{"mode": "trunk", "interfaceRange": "Ethernet1/9"}],
            },
            {"networkName": "SHARED", "switchId": "S1", "attach": True, "vlanId": 102, "status": "inSync", "interfaces": []},
        ]
        if missing_peer:
            self.attachments.pop(1)
        if adding_port:
            self.attachments[0]["interfaces"] = []

    def dispatch(self, sender):
        method = sender.verb.value
        uri = urlsplit(sender.path).path
        body = deepcopy(sender.payload)
        self.calls.append({"method": method, "path": uri, "body": body})
        if method == "GET" and uri.endswith("/fabrics/MAIN"):
            data = {"name": "MAIN", "category": "fabric", "management": {"type": self.fabric_type}}
        elif method == "GET" and uri.endswith("/fabrics"):
            data = {"fabrics": []}
        elif method == "GET" and uri.endswith("/switches"):
            data = {"switches": [{"switchId": serial, "fabricManagementIp": ip} for serial, ip in (("S1", "192.0.2.1"), ("S2", "192.0.2.2"))]}
        elif method == "GET" and uri.endswith("/networks"):
            data = {"networks": deepcopy(self.definitions), "meta": {"counts": {"remaining": 0, "total": len(self.definitions)}}}
        elif method == "POST" and uri.endswith("/networks"):
            self.definitions.extend(deepcopy(body["networks"]))
            data = {"results": [{"networkName": row["networkName"], "status": "success"} for row in body["networks"]]}
        elif method == "POST" and uri.endswith("/networkAttachments/query"):
            rows = deepcopy([row for row in self.attachments if row["networkName"] in body.get("networkNames", ["BLUE", "SHARED"])])
            for row in rows:
                if row["switchId"] == self.missing_direction:
                    row.pop("peerSwitchId", None)
            data = {"attachments": rows, "meta": {"counts": {"remaining": 0, "total": len(rows)}}}
        elif method == "POST" and uri.endswith("/validateInterfaces"):
            if self.reject_peer and any(row["switchId"] == "S2" for row in body["attachments"]):
                sender.response = {
                    "RETURN_CODE": 400,
                    "METHOD": method,
                    "MESSAGE": "Bad Request",
                    "DATA": {"code": 400, "message": "Invalid interfaces on peer S2"},
                }
                return
            data = {
                "results": [
                    {
                        "networkName": row["networkName"],
                        "switchId": row["switchId"],
                        "status": "failed" if self.reject else "success",
                        "message": "Replacement port is not eligible" if self.reject else "Validated",
                    }
                    for row in body["attachments"]
                ]
            }
        elif method == "POST" and uri.endswith("/networkAttachments"):
            for row in body["attachments"]:
                existing = next((r for r in self.attachments if (r["networkName"], r["switchId"]) == (row["networkName"], row["switchId"])), None)
                if existing is None:
                    self.attachments.append(deepcopy(row))
                else:
                    if row.get("attach") is False and existing.get("peerSwitchId"):
                        peer = next(r for r in self.attachments if (r["networkName"], r["switchId"]) == (existing["networkName"], existing["peerSwitchId"]))
                        peer.update(attach=False, interfaces=[])
                        existing["interfaces"] = []
                    existing.update(deepcopy(row))
            data = {"results": [{"networkName": row["networkName"], "switchId": row["switchId"], "status": "success"} for row in body["attachments"]]}
        elif method == "POST" and uri.endswith("/networkActions/deploy"):
            data = {"status": "accepted"}
        elif method == "PUT" and "/networks/" in uri:
            data = {"results": [{"networkName": body["networkName"], "status": "success"}]}
        else:
            raise AssertionError(f"Unexpected controller request {method} {uri}")
        sender.response = {"RETURN_CODE": 200, "METHOD": method, "MESSAGE": "OK", "DATA": data}


def invoke(
    monkeypatch,
    state,
    *,
    reject=False,
    reject_peer=False,
    check=False,
    omit_shared=False,
    missing_peer=False,
    adding_port=False,
    with_new=False,
    missing_direction=None,
):
    controller = Controller(reject, reject_peer, missing_peer=missing_peer, adding_port=adding_port)
    controller.missing_direction = missing_direction
    config = [
        {
            "network_name": "BLUE",
            "network_mode": "layer2",
            "network_id": 20001,
            "vlan_id": 101,
            "deploy": False,
            "attach": [
                {"ip_address": "192.0.2.1", "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/2"}]},
            ],
        }
    ]
    if not omit_shared:
        config.append(
            {
                "network_name": "SHARED",
                "network_mode": "layer2",
                "network_id": 20002,
                "vlan_id": 102,
                "deploy": False,
                "attach": [{"ip_address": "192.0.2.1", "interfaces": []}],
            }
        )
    if with_new:
        config.append(
            {
                "network_name": "NEW",
                "network_mode": "layer2",
                "network_id": 20003,
                "vlan_id": 103,
                "deploy": False,
                "attach": [{"ip_address": "192.0.2.1", "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/3"}]}],
            }
        )
    return controller, run_module(monkeypatch, controller, state, config, check=check)


def run_module(monkeypatch, controller, state, config, *, check=False, **options):
    args = {
        "host": "offline.invalid",
        "username": "fixture",
        "password": "fixture",
        "fabric_name": "MAIN",
        "state": state,
        "config": config,
        "_ansible_check_mode": check,
        **options,
    }
    monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    if hasattr(basic, "_ANSIBLE_PROFILE"):
        monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
    monkeypatch.setattr(nd_manage_networks, "AnsibleModule", ArgumentModule)

    def commit(sender):
        return controller.dispatch(sender)

    monkeypatch.setattr(Sender, "commit", commit)
    monkeypatch.setattr(Sender, "get_version", lambda _self: "4.3.1.175")
    if hasattr(nd_manage_networks, "setup_logging"):
        monkeypatch.setattr(nd_manage_networks, "setup_logging", lambda *_args, **_kwargs: None)
    with pytest.raises(ModuleFinished) as finished:
        nd_manage_networks.main()
    return finished.value.result


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("peer", ["unlisted", "omitted_vlan", "different_vlan"])
def test_vpc_vlan_change_requires_matching_explicit_intent_before_any_write(monkeypatch, state, check, peer):
    controller = Controller(False)
    baseline = deepcopy((controller.definitions, controller.attachments))
    attach = [{"ip_address": "192.0.2.1", "vlan_id": 200, "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/1"}]}]
    if peer != "unlisted":
        attach.append({"ip_address": "192.0.2.2"})
        if peer == "different_vlan":
            attach[-1]["vlan_id"] = 101
    config = [{"network_name": "BLUE", "vlan_name": "BLUE_UPDATED", "attach": attach}]

    result = run_module(monkeypatch, controller, state, config, check=check, config_actions={"deploy": False, "type": "resource"})

    assert result.get("failed") is True
    assert "Network 'BLUE'" in result["msg"]
    assert "list both vPC members 'S1' and 'S2' with vlan_id=200" in result["msg"]
    assert all(call["method"] == "GET" or call["path"].endswith("/networkAttachments/query") for call in controller.calls)
    assert (controller.definitions, controller.attachments) == baseline


@pytest.mark.parametrize("readback", ["no_source_vlan", "only_peer_attached"])
def test_existing_peer_vlan_still_requires_matching_intent_with_partial_readback(monkeypatch, readback):
    controller = Controller(False)
    source = controller.attachments[0]
    source.pop("vlanId")
    if readback == "only_peer_attached":
        source.update(attach=False, status="notApplicable")
    config = [{"network_name": "BLUE", "attach": [{"ip_address": "192.0.2.1", "vlan_id": 200}]}]

    result = run_module(monkeypatch, controller, "merged", config)

    assert result.get("failed") is True
    assert "list both vPC members 'S1' and 'S2' with vlan_id=200" in result["msg"]
    _assert_staging_writes(controller, set())


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("missing_direction", [None, "S1", "S2"])
def test_reapplying_saved_vpc_vlan_on_only_one_member_is_unchanged(monkeypatch, state, missing_direction):
    controller = Controller(False)
    controller.missing_direction = missing_direction
    ports = [{"mode": "trunk", "interface_range": port["interfaceRange"]} for port in controller.attachments[0]["interfaces"]]
    config = [
        {"network_name": "BLUE", "attach": [{"ip_address": "192.0.2.1", "vlan_id": 101, "interfaces": ports}]},
        {"network_name": "SHARED", "attach": [{"ip_address": "192.0.2.1"}]},
    ]

    result = run_module(monkeypatch, controller, state, config, config_actions={"deploy": False, "type": "resource"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    _assert_staging_writes(controller, set())


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_matching_vpc_vlan_change_updates_both_members_and_repeats_unchanged(monkeypatch, state):
    controller = Controller(False)
    baseline = deepcopy((controller.definitions, controller.attachments))
    attach = [
        {
            "ip_address": ip,
            "vlan_id": 200,
            "interfaces": [{"mode": "trunk", "interface_range": port["interfaceRange"]} for port in row["interfaces"]],
        }
        for ip, row in zip(("192.0.2.1", "192.0.2.2"), controller.attachments[:2])
    ]
    config = [
        {"network_name": "BLUE", "attach": attach},
        {"network_name": "SHARED", "attach": [{"ip_address": "192.0.2.1"}]},
    ]
    actions = {"deploy": False, "type": "resource"}

    preview = run_module(monkeypatch, controller, state, config, check=True, config_actions=actions)
    assert not preview.get("failed"), preview.get("msg")
    assert preview["changed"] is True
    assert {(row["switchId"], row["vlanId"], row["attach"]) for row in preview["check_mode_attachment_payloads"]} == {
        ("S1", 200, True),
        ("S2", 200, True),
    }
    _assert_staging_writes(controller, set())
    assert (controller.definitions, controller.attachments) == baseline
    controller.calls.clear()

    result = run_module(monkeypatch, controller, state, config, config_actions=actions)
    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    _assert_staging_writes(controller, {("BLUE", "S1", True), ("BLUE", "S2", True)})
    assert [row["vlanId"] for row in controller.attachments] == [200, 200, 102]
    assert controller.attachments[2] == baseline[1][2]
    assert controller.definitions == baseline[0]
    controller.calls.clear()

    repeat = run_module(monkeypatch, controller, state, config, config_actions=actions)
    assert not repeat.get("failed"), repeat.get("msg")
    assert repeat["changed"] is False
    _assert_staging_writes(controller, set())


@pytest.mark.parametrize("state", ["staged", "replaced", "overridden"])
@pytest.mark.parametrize("check", [False, True])
def test_rejected_replacement_preserves_original_and_peer_before_any_write(monkeypatch, state, check):
    controller, result = invoke(monkeypatch, state, reject=True, check=check, omit_shared=True)
    assert result.get("failed") is True
    assert "Replacement port is not eligible" in result.get("msg", "")
    mutations = [call for call in controller.calls if call["method"] != "GET" and not call["path"].endswith(("/query", "/validateInterfaces"))]
    assert mutations == []
    assert all(row["attach"] is True for row in controller.attachments)
    assert [row["interfaceRange"] for row in controller.attachments[0]["interfaces"]] == ["Ethernet1/1", "Ethernet1/2"]


@pytest.mark.parametrize("state", ["staged", "replaced", "overridden"])
@pytest.mark.parametrize("check", [False, True])
def test_rejected_vpc_peer_restore_blocks_all_writes_before_detach(monkeypatch, state, check):
    controller, result = invoke(monkeypatch, state, reject_peer=True, check=check, omit_shared=True)

    assert result.get("failed") is True
    assert "Invalid interfaces on peer S2" in result.get("msg", "")
    posts = [call for call in controller.calls if call["method"] != "GET" and not call["path"].endswith("/query")]
    (validation,) = posts
    assert validation["path"].endswith("/validateInterfaces")
    rows = validation["body"]["attachments"]
    assert [(row["switchId"], row["vlanId"], row["interfaces"][0]["interfaceRange"]) for row in rows] == [
        ("S1", 101, "Ethernet1/2"),
        ("S2", 101, "Ethernet1/9"),
    ]
    assert controller.attachments == Controller(False).attachments


@pytest.mark.parametrize("state", ["staged", "replaced", "overridden"])
@pytest.mark.parametrize("missing_direction", [None, "S1", "S2"])
def test_valid_replacement_is_validated_once_before_detach(monkeypatch, state, missing_direction):
    controller, result = invoke(monkeypatch, state, missing_direction=missing_direction)
    assert not result.get("failed"), result.get("msg")
    paths = [call["path"].rsplit("/", 1)[-1] for call in controller.calls]
    validations = [i for i, path in enumerate(paths) if path == "validateInterfaces"]
    writes = [i for i, path in enumerate(paths) if path == "networkAttachments"]
    assert len(validations) == 1
    assert len(writes) == 2
    assert validations[0] < writes[0] < writes[1]
    detach, reattach = (controller.calls[index]["body"]["attachments"] for index in writes)
    assert [(row["networkName"], row["switchId"], row["attach"]) for row in detach] == [("BLUE", "S1", False)]
    assert [(row["networkName"], row["switchId"], row["attach"]) for row in reattach] == [("BLUE", "S1", True), ("BLUE", "S2", True)]
    validated = controller.calls[validations[0]]["body"]["attachments"]
    assert [(row["switchId"], row["vlanId"], row["interfaces"]) for row in validated] == [
        (row["switchId"], row["vlanId"], row["interfaces"]) for row in reattach
    ]
    deploys = [call["body"] for call in controller.calls if call["path"].endswith("/networkActions/deploy")]
    assert deploys == ([] if state == "staged" else [{"networkNames": ["BLUE"], "switchIds": ["S1", "S2"]}])
    if deploys:
        assert writes[1] < paths.index("deploy")
    assert controller.attachments[0]["interfaces"] == [{"mode": "trunk", "interfaceRange": "Ethernet1/2", "nativeVlan": False}]
    assert [row["interfaceRange"] for row in controller.attachments[1]["interfaces"]] == ["Ethernet1/9"]
    assert all(row["attach"] is True for row in controller.attachments)


@pytest.mark.parametrize("check", [False, True])
def test_conflicting_vpc_peer_metadata_fails_before_omitted_network_cleanup(monkeypatch, check):
    controller = Controller(False)
    controller.attachments[1]["peerSwitchId"] = "OTHER"
    baseline = deepcopy((controller.definitions, controller.attachments))
    config = [{"network_name": "BLUE", "attach": [{"ip_address": "192.0.2.1"}]}]

    result = run_module(monkeypatch, controller, "overridden", config, check=check)

    assert result.get("failed") is True
    assert "conflicting vPC peer metadata" in result["msg"]
    _assert_staging_writes(controller, set())
    assert (controller.definitions, controller.attachments) == baseline


@pytest.mark.parametrize("state", ["staged", "overridden"])
@pytest.mark.parametrize("check", [False, True])
def test_missing_vpc_peer_blocks_omitted_network_cleanup(monkeypatch, state, check):
    controller, result = invoke(monkeypatch, state, missing_peer=True, omit_shared=True, check=check)

    assert result.get("failed") is True
    assert "state of inferred vPC peer 'S2' is unknown" in result["msg"]
    assert all(call["method"] == "GET" or call["path"].endswith("/query") for call in controller.calls)
    assert controller.attachments == Controller(False, missing_peer=True).attachments


@pytest.mark.parametrize("check", [False, True])
def test_rejected_port_addition_blocks_omitted_network_cleanup(monkeypatch, check):
    controller, result = invoke(monkeypatch, "overridden", reject=True, adding_port=True, omit_shared=True, check=check)

    assert result.get("failed") is True
    assert "Replacement port is not eligible" in result["msg"]
    assert all(call["method"] == "GET" or call["path"].endswith(("/query", "/validateInterfaces")) for call in controller.calls)
    assert controller.attachments == Controller(False, adding_port=True).attachments


def test_existing_and_new_network_plans_share_one_attach_post(monkeypatch):
    controller, result = invoke(monkeypatch, "staged", with_new=True)

    assert not result.get("failed"), result.get("msg")
    posts = [(call["path"].rsplit("/", 1)[-1], call["body"]) for call in controller.calls if call["method"] == "POST" and not call["path"].endswith("/query")]
    assert [endpoint for endpoint, _body in posts] == ["validateInterfaces", "networkAttachments", "networks", "validateInterfaces", "networkAttachments"]
    assert {row["networkName"] for row in posts[0][1]["attachments"]} == {"BLUE"}
    assert {row["networkName"] for row in posts[3][1]["attachments"]} == {"NEW"}
    assert {(row["networkName"], row["switchId"], row["attach"]) for row in posts[4][1]["attachments"]} == {
        ("BLUE", "S1", True),
        ("BLUE", "S2", True),
        ("NEW", "S1", True),
    }


@pytest.fixture
def external_controller():
    controller = Controller(False, fabric_type="externalConnectivity")
    for row in controller.attachments:
        row.pop("peerSwitchId", None)
        row["interfaces"] = []
    controller.attachments[-1]["switchId"] = "S2"
    return controller


def _assert_staging_writes(controller, expected):
    writes = [call for call in controller.calls if call["method"] != "GET" and not call["path"].endswith(("/query", "/validateInterfaces"))]
    assert all(call["method"] == "POST" and call["path"].endswith("/networkAttachments") for call in writes)
    assert {(row["networkName"], row["switchId"], row["attach"]) for call in writes for row in call["body"]["attachments"]} == expected


def test_listed_staging_detaches_one_switch_and_preserves_unlisted_network(monkeypatch, external_controller):
    controller = external_controller
    config = [{"network_name": "BLUE", "attach": [{"ip_address": "192.0.2.1"}]}]
    baseline = deepcopy(controller.attachments)
    definitions = deepcopy(controller.definitions)

    preview = run_module(monkeypatch, controller, "staged", config, check=True, staged_attachment_scope="listed")
    assert not preview.get("failed"), preview
    assert preview["changed"]
    _assert_staging_writes(controller, set())
    assert controller.attachments == baseline
    controller.calls.clear()

    result = run_module(monkeypatch, controller, "staged", config, staged_attachment_scope="listed")
    assert not result.get("failed"), result
    assert result["changed"]
    _assert_staging_writes(controller, {("BLUE", "S2", False)})
    assert [row["attach"] for row in controller.attachments] == [True, False, True]
    assert controller.attachments[2] == baseline[2]
    assert controller.definitions == definitions
    assert all(call["body"]["networkNames"] == ["BLUE"] for call in controller.calls if call["path"].endswith("/networkAttachments/query"))
    assert result["network_staging_effects"]["complete"] is False
    assert result["network_staging_effects"]["observed_scope"] == "listed_staged_attachments"

    controller.calls.clear()
    repeat = run_module(monkeypatch, controller, "staged", config, staged_attachment_scope="listed")
    assert not repeat.get("failed"), repeat
    assert repeat["changed"] is False
    _assert_staging_writes(controller, set())
    assert controller.attachments[2] == baseline[2]


@pytest.mark.parametrize(
    "scope,config,expected",
    [
        (None, [], {("BLUE", "S1", False), ("BLUE", "S2", False), ("SHARED", "S2", False)}),
        ("fabric", [], {("BLUE", "S1", False), ("BLUE", "S2", False), ("SHARED", "S2", False)}),
        ("listed", [], set()),
        ("listed", [{"network_name": "BLUE"}], {("BLUE", "S1", False), ("BLUE", "S2", False)}),
        ("listed", [{"network_name": "BLUE", "attach": []}], {("BLUE", "S1", False), ("BLUE", "S2", False)}),
    ],
)
def test_staged_empty_config_and_empty_attachment_scope(monkeypatch, external_controller, scope, config, expected):
    options = {} if scope is None else {"staged_attachment_scope": scope}
    result = run_module(monkeypatch, external_controller, "staged", config, **options)
    assert not result.get("failed"), result
    assert result["changed"] is bool(expected)
    _assert_staging_writes(external_controller, expected)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "deleted", "gathered"])
def test_listed_scope_requires_staged_before_any_controller_call(monkeypatch, external_controller, state):
    result = run_module(monkeypatch, external_controller, state, [], staged_attachment_scope="listed")
    assert result["failed"] is True
    assert "staged_attachment_scope=listed requires state=staged" in result["msg"]
    assert external_controller.calls == []
