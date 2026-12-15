# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Regression coverage for confirmed and uncertain writes through module entry points."""

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible.module_utils.connection import ConnectionError as AnsibleConnectionError
from ansible_collections.cisco.nd.plugins.module_utils.rest import rest_send, sender_nd
from ansible_collections.cisco.nd.plugins.modules import nd_fabric_update_group, nd_interface_loopback, nd_local_user
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule


class _ModuleExit(SystemExit):
    def __init__(self, failed, output):
        super().__init__(1 if failed else 0)
        self.failed = failed
        self.output = output


class _CapturingModule(MockAnsibleModule):
    _socket_path = "/unused/fake-ansible-socket"
    _verbosity = 0

    def __init__(self, config, ignore_errors, *, state="merged", check_mode=False, deploy=False):
        super().__init__()
        self.check_mode = check_mode
        self.params = {
            "state": state,
            "config": config,
            "output_level": "normal",
            "ignore_errors": ignore_errors,
            "fabric_name": "fabric_1",
            "config_actions": {"deploy": deploy},
        }

    def exit_json(self, **output):
        raise _ModuleExit(False, output)

    def fail_json(self, msg, **output):
        raise _ModuleExit(True, {"msg": msg, **output})


def _run_module(monkeypatch, module, config, ignore_errors, send, *, state="merged", check_mode=False, deploy=False):
    """Run the real module, sender, response handler and state machine without a controller."""

    class _SimulatedConnection:
        def __init__(self, _socket_path):
            pass

        def set_params(self, _params):
            pass

        def get_version(self, _product):
            return "4.3.1.175"

        def send_request(self, verb, path, payload=None):
            return send(verb, path, json.loads(payload) if payload is not None else None)

    monkeypatch.setattr(module, "AnsibleModule", lambda **_kwargs: _CapturingModule(config, ignore_errors, state=state, check_mode=check_mode, deploy=deploy))
    monkeypatch.setattr(sender_nd, "Connection", _SimulatedConnection)
    with pytest.raises(_ModuleExit) as result:
        module.main()
    return result.value


def _response(code, message, data):
    return {"RETURN_CODE": code, "MESSAGE": message, "DATA": data}


@pytest.fixture
def loopback_inventory(monkeypatch):
    switch_ids = {"192.0.2.1": "FDO1", "192.0.2.2": "FDO2"}
    context = SimpleNamespace(
        fabric_name="fabric_1",
        switch_map=switch_ids,
        get_switch_id=switch_ids.__getitem__,
        get_platform_type=lambda _ip: None,
        validate_for_mutation=lambda: None,
    )
    orchestrator = nd_interface_loopback.LoopbackInterfaceOrchestrator
    monkeypatch.setattr(orchestrator, "fabric_context", property(lambda _self: context))
    monkeypatch.setattr(orchestrator, "validate_switches_capable", lambda _self, _items: None)
    monkeypatch.setattr(nd_interface_loopback, "setup_logging", lambda _module: None)

    def inventory_response(path):
        switch_id, collection = path.split("?", 1)[0].rsplit("/", 2)[-2:]
        assert collection == "interfaces"
        row = {
            "switchId": switch_id,
            "interfaceName": "loopback201",
            "interfaceType": "loopback",
            "configData": {
                "mode": "managed",
                "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "loopback", "description": "before", "ip": "10.1.1.1/32"}},
            },
        }
        return _response(200, "OK", {"interfaces": [row]})

    return inventory_response


def _loopback_config(*switch_ips, description=None):
    config = [{"switch_ip": switch_ip, "interface_name": "loopback201"} for switch_ip in switch_ips]
    if description is not None:
        for entry in config:
            entry["config_data"] = {"network_os": {"network_os_type": "nx-os", "policy": {"policy_type": "loopback", "description": description}}}
    return config


def _interface_ack(interface, status="success"):
    return {"interfaceName": interface["interfaceName"], "switchId": interface["switchId"], "status": status}


@pytest.mark.parametrize("second_ack", ["failed", None], ids=["known-rejection", "missing-acknowledgement"])
def test_loopback_bulk_update_reports_only_exact_outcomes(loopback_inventory, monkeypatch, second_ack):
    writes = []

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        writes.append((verb, path.rsplit("/", 1)[-1]))
        first, second = payload["interfaces"]
        assert [entry["switchId"] for entry in (first, second)] == ["FDO1", "FDO2"]
        rows = [{"name": f"{first['switchId']}~{first['interfaceName']}", "status": "success"}]
        if second_ack:
            rows.append({"name": f"{second['switchId']}:{second['interfaceName']}", "status": second_ack})
        return _response(207, "Multi-Status", {"results": rows})

    config = _loopback_config("192.0.2.1", "192.0.2.2", description="after")
    result = _run_module(monkeypatch, nd_interface_loopback, config, False, send)
    output = result.output

    assert writes == [("POST", "modify")], output.get("msg")
    assert result.failed and output["changed"]
    assert [action["outcome"] for action in output["action_results"]] == ["succeeded", second_ack or "unknown"]
    if second_ack is None:
        assert output["unknown_identifiers"] == [("192.0.2.2", "loopback201")]
        assert "after" not in output and "diff" not in output
    else:
        assert output["after_status"] == "confirmed"
        assert [row["config_data"]["network_os"]["policy"]["description"] for row in output["after"]] == ["after", "before"]


@pytest.mark.parametrize("lose_receipt", [False, True], ids=["acknowledged", "response-lost"])
def test_loopback_single_update_falls_back_to_put(loopback_inventory, monkeypatch, lose_receipt):
    writes = []

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        writes.append((verb, path.rsplit("/", 1)[-1]))
        assert payload["switchId"] == "FDO1"
        if lose_receipt:
            raise AnsibleConnectionError("response lost after PUT")
        return _response(200, "OK", {})

    result = _run_module(monkeypatch, nd_interface_loopback, _loopback_config("192.0.2.1", description="after"), False, send)
    output = result.output

    assert writes == [("PUT", "loopback201")], output.get("msg")
    assert result.failed is lose_receipt
    assert output["changed"] is not lose_receipt
    (action,) = output["action_results"]
    assert action["outcome"] == ("unknown" if lose_receipt else "succeeded")
    assert output["after_status"] == ("unknown" if lose_receipt else "confirmed")


@pytest.mark.parametrize("remove_second", ["failed", None], ids=["explicit-rejection", "missing-acknowledgement"])
def test_loopback_removal_failure_deploys_only_confirmed_removal(loopback_inventory, monkeypatch, remove_second):
    writes = []

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        action = path.rsplit("/", 1)[-1]
        interfaces = payload["interfaces"]
        writes.append((action, [row["switchId"] for row in interfaces]))
        rows = [_interface_ack(interfaces[0])]
        if action == "remove" and remove_second:
            rows.append(_interface_ack(interfaces[1], remove_second))
        return _response(207, "Multi-Status", {"results": rows})

    config = _loopback_config("192.0.2.1", "192.0.2.2")
    result = _run_module(monkeypatch, nd_interface_loopback, config, False, send, state="deleted", deploy=True)
    output = result.output

    assert writes == [("remove", ["FDO1", "FDO2"]), ("deploy", ["FDO1"])], output.get("msg")
    assert result.failed and output["changed"]
    remove_a, remove_b, deploy_a = output["action_results"]
    assert (remove_a["operation"], remove_a["outcome"]) == ("delete", "succeeded")
    assert (remove_b["operation"], remove_b["outcome"]) == ("delete", remove_second or "unknown")
    assert (deploy_a["operation"], deploy_a["outcome"]) == ("deploy", "succeeded")
    if remove_second:
        assert output["after_status"] == "confirmed"
        assert [row["switch_ip"] for row in output["after"]] == ["192.0.2.2"]
    else:
        assert output["after_status"] == "unknown"
        assert "after" not in output and "diff" not in output


@pytest.mark.parametrize("check_mode,deploy", [(False, False), (False, True), (True, True)], ids=["staged", "deploy-response-lost", "check-mode"])
def test_loopback_delete_distinguishes_removal_from_deploy(loopback_inventory, monkeypatch, check_mode, deploy):
    writes = []

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        action = path.rsplit("/", 1)[-1]
        writes.append(action)
        if action == "deploy":
            raise AnsibleConnectionError("response lost after deploy")
        (interface,) = payload["interfaces"]
        return _response(207, "Multi-Status", {"results": [_interface_ack(interface)]})

    result = _run_module(monkeypatch, nd_interface_loopback, _loopback_config("192.0.2.1"), False, send, state="deleted", check_mode=check_mode, deploy=deploy)
    output = result.output

    assert output["changed"] and output["after"] == []
    if check_mode:
        assert not result.failed and not writes and "action_results" not in output
        return
    assert writes == (["remove", "deploy"] if deploy else ["remove"]), output.get("msg")
    assert result.failed is deploy
    assert output["after_status"] == "confirmed"
    assert [(row["operation"], row["outcome"]) for row in output["action_results"]] == (
        [("delete", "succeeded"), ("deploy", "unknown")] if deploy else [("delete", "succeeded")]
    )


def test_loopback_canonical_ios_xe_removal_reconciles_model_identity(loopback_inventory, monkeypatch):
    def send(verb, path, payload):
        if verb == "GET":
            response = loopback_inventory(path)
            (interface,) = response["DATA"]["interfaces"]
            interface["interfaceName"] = "Loopback201"
            interface["configData"]["networkOS"] = {"networkOSType": "ios-xe", "policy": {"policyType": "iosXeLoopback"}}
            interface["operData"] = {"operationalStatus": "up"}
            return response
        assert path.endswith("/remove")
        (interface,) = payload["interfaces"]
        assert interface["interfaceName"] == "Loopback201"
        return _response(207, "Multi-Status", {"results": [_interface_ack(interface)]})

    result = _run_module(monkeypatch, nd_interface_loopback, _loopback_config("192.0.2.1"), False, send, state="deleted")

    assert not result.failed, result.output.get("msg")
    assert result.output["after"] == []
    (removal,) = result.output["action_results"]
    assert removal["identifier"] == ("192.0.2.1", "loopback201")


@pytest.mark.parametrize("deploy_outcome", ["changed", "no-op", "lost-response"])
def test_loopback_no_diff_replay_journals_deploy_but_not_preview(loopback_inventory, monkeypatch, deploy_outcome):
    requests = []

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        action = path.rsplit("/", 1)[-1]
        requests.append(action)
        (interface,) = payload["interfaces"]
        row = _interface_ack(interface)
        if action == "preview":
            row["combinedConfigs"] = [{"configType": "pending", "lines": 1, "config": "description before"}]
            return _response(207, "Multi-Status", {"configurationDiffs": [row]})
        if deploy_outcome == "lost-response":
            raise AnsibleConnectionError("response lost after replay deploy")
        response = _response(207, "Multi-Status", {"results": [row]})
        if deploy_outcome == "no-op":
            response["modified"] = "false"
        return response

    result = _run_module(monkeypatch, nd_interface_loopback, _loopback_config("192.0.2.1"), False, send, deploy=True)
    output = result.output

    assert requests == ["preview", "deploy"], output.get("msg")
    assert result.failed is (deploy_outcome == "lost-response")
    assert output["changed"] is (deploy_outcome == "changed")
    assert output["after"] == output["before"]
    (action,) = output["action_results"]
    assert (action["operation"], action["outcome"]) == ("deploy", "unknown" if result.failed else "succeeded")


@pytest.mark.parametrize(
    "first_modified,changed,uncertain",
    [(None, False, True), ("true", True, False), ("false", False, False)],
    ids=["unconfirmed", "confirmed-change", "confirmed-no-change"],
)
def test_loopback_deploy_retry_no_op_preserves_earlier_attempt_evidence(loopback_inventory, monkeypatch, first_modified, changed, uncertain):
    requests = []
    sleeps = []
    monkeypatch.setattr(rest_send, "sleep", sleeps.append)

    def send(verb, path, payload):
        if verb == "GET":
            return loopback_inventory(path)
        action = path.rsplit("/", 1)[-1]
        requests.append(action)
        (interface,) = payload["interfaces"]
        row = _interface_ack(interface)
        if action == "preview":
            row["combinedConfigs"] = [{"configType": "pending", "lines": 1, "config": "description before"}]
            return _response(207, "Multi-Status", {"configurationDiffs": [row]})
        assert action == "deploy"
        if requests.count("deploy") == 1:
            response = _response(503, "Service Unavailable", {})
            if first_modified is not None:
                response["modified"] = first_modified
            return response
        return {**_response(207, "Multi-Status", {"results": [row]}), "modified": "false"}

    result = _run_module(monkeypatch, nd_interface_loopback, _loopback_config("192.0.2.1"), False, send, deploy=True)
    output = result.output

    assert not result.failed, output.get("msg")
    assert requests == ["preview", "deploy", "deploy"]
    assert sleeps == [5]
    assert output["changed"] is changed
    assert output["may_have_changed"] is uncertain
    assert output["after"] == output["before"]
    (action,) = output["action_results"]
    assert (action["operation"], action["outcome"]) == ("deploy", "succeeded")


@pytest.fixture
def fabric_context(monkeypatch):
    ip_to_id = {"192.0.2.1": "FDO1", "192.0.2.2": "FDO2"}
    context = SimpleNamespace(get_switch_id=ip_to_id.__getitem__, switch_map_by_id={serial: ip for ip, serial in ip_to_id.items()})
    monkeypatch.setattr(nd_fabric_update_group.FabricUpdateGroupOrchestrator, "fabric_context", property(lambda _self: context))
    monkeypatch.setattr(nd_fabric_update_group, "setup_logging", lambda _module: None)


@pytest.mark.parametrize(
    "ignore_errors,settings_requested,existing_membership",
    [
        (False, False, False),
        (True, False, False),
        (False, True, False),
        (True, True, False),
        pytest.param(False, False, True, id="accepted-attach-moves-an-existing-member"),
    ],
)
def test_fabric_update_group_reconciles_mixed_attach_outcomes(fabric_context, monkeypatch, ignore_errors, settings_requested, existing_membership):
    groups = {"group-before": {"updateGroupName": "group-before", "updateGroupSwitches": ["FDO1"]}} if existing_membership else {}
    requests = []

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if verb == "GET" and operation == "updateGroups":
            return _response(200, "OK", {"updateGroups": list(deepcopy(groups).values())})

        assert (verb, operation) == ("POST", "attachGroup")
        attached, rejected = payload["attachUpdateGroups"]
        assert attached["updateGroupName"] == "group-a"
        assert rejected["updateGroupName"] == "group-b"
        if existing_membership:
            assert groups.pop("group-before")["updateGroupSwitches"] == attached["switchIds"]
        groups["group-a"] = {
            "updateGroupName": "group-a",
            "updateGroupSwitches": attached["switchIds"],
            "execution": "parallel",
        }
        return _response(
            207,
            "Multi-Status",
            {
                "attachUpdateGroups": [
                    {"updateGroupName": "group-a", "status": "success"},
                    {"updateGroupName": "group-b", "status": "failed", "warningMessage": "simulated rejection"},
                ]
            },
        )

    config = [
        {"update_group_name": "group-a", "update_group_switches": ["192.0.2.1"]},
        {"update_group_name": "group-b", "update_group_switches": ["192.0.2.2"]},
    ]
    if settings_requested:
        config[0]["execution"] = "serial"
    result = _run_module(monkeypatch, nd_fabric_update_group, config, ignore_errors, send)
    output = result.output

    assert requests == [("GET", "updateGroups"), ("POST", "attachGroup")], output.get("msg")
    assert list(groups) == ["group-a"]
    assert groups["group-a"]["execution"] == "parallel"
    assert result.failed is (not ignore_errors)
    assert output["changed"] is True
    outcomes = {record["identifier"]: record for record in output["action_results"]}
    assert outcomes["group-a"]["outcome"] == "succeeded"
    assert outcomes["group-a"]["effect_confirmed"] is True
    assert outcomes["group-a"]["statuses"] == ["success"]
    assert outcomes["group-b"]["outcome"] == "failed"
    assert outcomes["group-b"]["effect_confirmed"] is False
    if not ignore_errors:
        assert "group-b: failed - simulated rejection" in output["msg"]
    if existing_membership:
        assert [(group["update_group_name"], group["update_group_switches"]) for group in output["before"]] == [("group-before", ["192.0.2.1"])]
    if settings_requested or existing_membership:
        assert outcomes["group-a"]["after_known"] is False
        assert output["after_status"] == "unknown"
        assert output["unknown_identifiers"] == ["group-a"]
        assert "after" not in output
        assert "diff" not in output
    else:
        assert output["after_status"] == "confirmed"
        assert output["unknown_identifiers"] == []
        assert [(group["update_group_name"], group["update_group_switches"]) for group in output["after"]] == [("group-a", ["192.0.2.1"])]


@pytest.mark.parametrize("modified", [None, "true"], ids=["no-change-evidence", "change-acknowledged"])
def test_fabric_update_group_retry_warning_keeps_final_state_unknown(fabric_context, monkeypatch, modified):
    groups = {}
    requests = []
    sleeps = []
    monkeypatch.setattr(rest_send, "sleep", sleeps.append)

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if (verb, operation) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": list(deepcopy(groups).values())})

        assert (verb, operation) == ("POST", "attachGroup")
        (entry,) = payload["attachUpdateGroups"]
        assert entry["updateGroupName"] == "group-a"
        if not groups:
            groups["group-a"] = {"updateGroupName": "group-a", "updateGroupSwitches": entry["switchIds"]}
            response = _response(503, "Service Unavailable", {})
            if modified is not None:
                response["modified"] = modified
            return response
        return _response(
            207,
            "Multi-Status",
            {"attachUpdateGroups": [{"updateGroupName": "group-a", "status": "warning", "warningMessage": "simulated attach warning"}]},
        )

    config = [{"update_group_name": "group-a", "update_group_switches": ["192.0.2.1"]}]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send)
    output = result.output

    assert requests == [("GET", "updateGroups"), ("POST", "attachGroup"), ("POST", "attachGroup")], output.get("msg")
    assert sleeps == [5]
    assert list(groups) == ["group-a"]
    assert result.failed
    assert "group-a: warning - simulated attach warning" in output["msg"]
    assert output["changed"] is (modified == "true")
    assert output["may_have_changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == ["group-a"]
    assert "after" not in output
    assert "diff" not in output
    (attachment,) = output["action_results"]
    assert attachment["outcome"] == "unknown"
    assert attachment["statuses"] == ["warning"]


def test_fabric_update_group_reports_attach_when_following_settings_write_fails(fabric_context, monkeypatch):
    groups = {}
    requests = []

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if (verb, operation) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": list(deepcopy(groups).values())})
        if (verb, operation) == ("POST", "attachGroup"):
            (attached,) = payload["attachUpdateGroups"]
            groups["group-a"] = {
                "updateGroupName": "group-a",
                "updateGroupSwitches": attached["switchIds"],
                "execution": "parallel",
                "contingency": "continue",
                "analysis": "noAnalysis",
                "isMaintenance": False,
                "isDisruptiveUpdate": False,
            }
            return _response(207, "Multi-Status", {"attachUpdateGroups": [{"updateGroupName": "group-a", "status": "success"}]})
        if (verb, operation) == ("GET", "group-a"):
            return _response(200, "OK", deepcopy(groups["group-a"]))
        assert (verb, operation) == ("PUT", "group-a")
        assert payload["execution"] == "serial"
        return _response(400, "Bad Request", {"message": "simulated settings rejection"})

    config = [{"update_group_name": "group-a", "update_group_switches": ["192.0.2.1"], "execution": "serial"}]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send)
    output = result.output

    assert requests == [("GET", "updateGroups"), ("POST", "attachGroup"), ("GET", "group-a"), ("PUT", "group-a")], output.get("msg")
    assert groups["group-a"]["execution"] == "parallel"
    assert result.failed
    assert output["changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == ["group-a"]
    assert "after" not in output
    assert "diff" not in output
    (attachment,) = output["action_results"]
    assert attachment["outcome"] == "succeeded"
    assert attachment["effect_confirmed"] is True
    assert attachment["after_known"] is False


def _fabric_group_record(name, switch_ids):
    return {
        "updateGroupName": name,
        "updateGroupSwitches": switch_ids,
        "execution": "parallel",
        "contingency": "continue",
        "analysis": "noAnalysis",
        "isMaintenance": False,
        "isDisruptiveUpdate": False,
    }


@pytest.mark.parametrize(
    "membership_action,membership_changed",
    [("attachGroup", True), ("detachGroup", True), ("attachGroup", False)],
    ids=["attach", "detach", "all-noop"],
)
def test_fabric_update_group_settings_noop_preserves_confirmed_membership(fabric_context, monkeypatch, membership_action, membership_changed):
    adding = membership_action == "attachGroup"
    group = _fabric_group_record("group-a", ["FDO1"] if adding else ["FDO1", "FDO2"])
    requests = []

    def send(verb, path, payload):
        target = path.rsplit("/", 1)[-1]
        requests.append((verb, target))
        if (verb, target) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": [deepcopy(group)]})
        if (verb, target) == ("GET", "group-a"):
            return _response(200, "OK", deepcopy(group))
        if (verb, target) == ("POST", membership_action):
            key = "attachUpdateGroups" if adding else "detachUpdateGroups"
            assert payload[key][0]["switchIds"] == ["FDO2"]
            response = _response(207, "Multi-Status", {key: [{"updateGroupName": "group-a", "status": "success"}]})
            if not membership_changed:
                return {**response, "modified": "false"}
            if adding:
                group["updateGroupSwitches"].append("FDO2")
            else:
                group["updateGroupSwitches"].remove("FDO2")
            return response
        assert (verb, target) == ("PUT", "group-a")
        assert payload["execution"] == "serial"
        return {**_response(200, "OK", {}), "modified": "false"}

    switches = ["192.0.2.1", "192.0.2.2"] if adding else ["192.0.2.1"]
    config = [{"update_group_name": "group-a", "update_group_switches": switches, "execution": "serial"}]
    state = "merged" if adding else "replaced"
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send, state=state)

    assert requests == [("GET", "updateGroups"), ("GET", "group-a"), ("POST", membership_action), ("PUT", "group-a")]
    assert not result.failed, result.output.get("msg")
    assert result.output["changed"] is membership_changed
    assert result.output["after_status"] == "confirmed"
    assert result.output["may_have_changed"] is False
    (after,) = result.output["after"]
    assert after["update_group_switches"] == (switches if membership_changed else ["192.0.2.1"])
    assert after["execution"] == "parallel"
    assert result.output["action_results"][0]["effect_confirmed"] is membership_changed


@pytest.mark.parametrize("retry_settings", [False, True], ids=["noop", "unconfirmed-retry"])
def test_fabric_update_group_bulk_create_keeps_acks_across_later_settings_noop(fabric_context, monkeypatch, retry_settings):
    groups = {}
    requests = []
    sleeps = []
    monkeypatch.setattr(rest_send, "sleep", sleeps.append)

    def send(verb, path, payload):
        target = path.rsplit("/", 1)[-1]
        requests.append((verb, target))
        if (verb, target) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": []})
        if (verb, target) == ("POST", "attachGroup"):
            for item in payload["attachUpdateGroups"]:
                name = item["updateGroupName"]
                groups[name] = _fabric_group_record(name, item["switchIds"])
            return _response(207, "Multi-Status", {"attachUpdateGroups": [{"updateGroupName": name, "status": "success"} for name in groups]})
        if verb == "GET":
            return _response(200, "OK", deepcopy(groups[target]))
        assert target in groups and verb == "PUT"
        assert payload["execution"] == "serial"
        if target == "group-a":
            groups[target]["execution"] = "serial"
            return _response(200, "OK", {})
        if retry_settings and requests.count(("PUT", "group-b")) == 1:
            return _response(503, "Service Unavailable", {})
        return {**_response(200, "OK", {}), "modified": "false"}

    config = [
        {"update_group_name": "group-a", "update_group_switches": ["192.0.2.1"], "execution": "serial"},
        {"update_group_name": "group-b", "update_group_switches": ["192.0.2.2"], "execution": "serial"},
    ]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send)

    assert requests == [
        ("GET", "updateGroups"),
        ("POST", "attachGroup"),
        ("GET", "group-a"),
        ("PUT", "group-a"),
        ("GET", "group-b"),
        ("PUT", "group-b"),
        *([("PUT", "group-b")] if retry_settings else []),
    ]
    assert sleeps == ([5] if retry_settings else [])
    assert not result.failed, result.output.get("msg")
    assert result.output["changed"] is True
    assert all(item["effect_confirmed"] for item in result.output["action_results"])
    if retry_settings:
        assert result.output["after_status"] == "unknown"
        assert result.output["may_have_changed"] is True
        assert result.output["unknown_identifiers"] == ["group-b"]
        assert "after" not in result.output
        return
    assert result.output["after_status"] == "confirmed"
    assert result.output["may_have_changed"] is False
    after = {item["update_group_name"]: item for item in result.output["after"]}
    assert [(item["update_group_switches"], item["execution"]) for item in after.values()] == [
        (["192.0.2.1"], "serial"),
        (["192.0.2.2"], "parallel"),
    ]


@pytest.mark.parametrize("state,first_action", [("merged", "attachGroup"), ("deleted", "detachGroup")])
@pytest.mark.parametrize("acknowledgement", ["empty", "foreign", "duplicate", "rejected"])
def test_fabric_update_group_requires_exact_membership_receipt(fabric_context, monkeypatch, state, first_action, acknowledgement):
    groups = {
        "group-a": _fabric_group_record("group-a", ["FDO1"]),
        **({"group-next": _fabric_group_record("group-next", ["FDO2"])} if state == "deleted" else {}),
    }
    requests = []
    response_keys = {"attachGroup": "attachUpdateGroups", "detachGroup": "detachUpdateGroups"}

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if (verb, operation) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": list(deepcopy(groups).values())})
        if verb == "GET":
            return _response(200, "OK", deepcopy(groups[operation]))
        if verb == "PUT":
            groups[operation] = payload
            return _response(200, "OK", {})

        assert verb == "POST" and operation in response_keys
        key = response_keys[operation]
        (entry,) = payload[key]
        name = entry["updateGroupName"]
        first = operation == first_action and name == "group-a"
        if first and acknowledgement == "rejected":
            message_key = "warningMessage" if operation == "attachGroup" else "message"
            return _response(207, "Multi-Status", {key: [{"updateGroupName": name, "status": "failed", message_key: "simulated membership rejection"}]})

        if operation == "attachGroup":
            groups[name]["updateGroupSwitches"].extend(entry["switchIds"])
        else:
            remaining = [switch_id for switch_id in groups[name]["updateGroupSwitches"] if switch_id not in entry["switchIds"]]
            if remaining:
                groups[name]["updateGroupSwitches"] = remaining
            else:
                del groups[name]
        rows = [{"updateGroupName": name, "status": "success"}]
        if first and acknowledgement == "empty":
            rows = []
        elif first and acknowledgement == "foreign":
            rows = [{"updateGroupName": "foreign-group", "status": "success"}]
        elif first and acknowledgement == "duplicate":
            rows = rows * 2
        return _response(207, "Multi-Status", {key: rows})

    config = [{"update_group_name": "group-a", "update_group_switches": ["192.0.2.2"], "execution": "serial"}]
    if state == "deleted":
        config = [{"update_group_name": name} for name in groups]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send, state=state)
    output = result.output

    assert requests == [("GET", "updateGroups"), ("GET", "group-a"), ("POST", first_action)], output.get("msg")
    assert result.failed
    assert output["changed"] is False
    if acknowledgement == "rejected":
        assert "simulated membership rejection" in output["msg"]
        assert groups["group-a"]["updateGroupSwitches"] == ["FDO1"]
        assert output["after"] == output["before"]
        assert not output.get("may_have_changed")
    else:
        if state == "deleted":
            assert set(groups) == {"group-next"}
        else:
            assert set(groups["group-a"]["updateGroupSwitches"]) == {"FDO1", "FDO2"}
            assert groups["group-a"]["execution"] == "parallel"
        assert output["may_have_changed"] is True
        assert output["after_status"] == "unknown"
        assert "group-a" in output["unknown_identifiers"]
        assert "after" not in output and "diff" not in output


@pytest.mark.parametrize("moves_existing_member", [False, True], ids=["unassigned-member", "cross-group-move"])
def test_fabric_update_group_reconciles_confirmed_membership_update(fabric_context, monkeypatch, moves_existing_member):
    groups = {"group-b": _fabric_group_record("group-b", ["FDO2"])}
    if moves_existing_member:
        groups["group-a"] = _fabric_group_record("group-a", ["FDO1"])
    requests = []

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if (verb, operation) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": list(deepcopy(groups).values())})
        if (verb, operation) == ("GET", "group-b"):
            return _response(200, "OK", deepcopy(groups["group-b"]))
        if (verb, operation) == ("PUT", "group-b"):
            assert set(payload["updateGroupSwitches"]) == {"FDO1", "FDO2"}
            groups["group-b"] = deepcopy(payload)
            return _response(200, "OK", {})

        assert (verb, operation) == ("POST", "attachGroup")
        (entry,) = payload["attachUpdateGroups"]
        assert entry["updateGroupName"] == "group-b"
        assert entry["switchIds"] == ["FDO1"]
        if moves_existing_member:
            del groups["group-a"]
        groups["group-b"]["updateGroupSwitches"].extend(entry["switchIds"])
        return _response(207, "Multi-Status", {"attachUpdateGroups": [{"updateGroupName": "group-b", "status": "success"}]})

    config = [{"update_group_name": "group-b", "update_group_switches": ["192.0.2.1", "192.0.2.2"]}]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send)
    output = result.output

    assert requests == [("GET", "updateGroups"), ("GET", "group-b"), ("POST", "attachGroup"), ("PUT", "group-b")], output.get("msg")
    assert not result.failed
    assert output["changed"] is True
    assert set(groups["group-b"]["updateGroupSwitches"]) == {"FDO1", "FDO2"}
    if moves_existing_member:
        assert "group-a" not in groups
        assert output["after_status"] == "unknown"
        assert "group-b" in output["unknown_identifiers"]
        assert "after" not in output and "diff" not in output
        (attachment,) = output["action_results"]
        assert attachment["correlation"][0]["possible_source_groups"] == ["group-a"]
    else:
        assert output["after_status"] == "confirmed"
        (group,) = output["after"]
        assert group["update_group_name"] == "group-b"
        assert set(group["update_group_switches"]) == {"192.0.2.1", "192.0.2.2"}


def test_fabric_update_group_retains_attach_success_when_detach_unconfirmed(fabric_context, monkeypatch):
    group = _fabric_group_record("group-a", ["FDO1"])
    requests = []

    def send(verb, path, payload):
        operation = path.rsplit("/", 1)[-1]
        requests.append((verb, operation))
        if (verb, operation) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": [deepcopy(group)]})
        if (verb, operation) == ("GET", "group-a"):
            return _response(200, "OK", deepcopy(group))
        if (verb, operation) == ("POST", "attachGroup"):
            (entry,) = payload["attachUpdateGroups"]
            assert entry["updateGroupName"] == "group-a"
            assert entry["switchIds"] == ["FDO2"]
            group["updateGroupSwitches"].extend(entry["switchIds"])
            return _response(207, "Multi-Status", {"attachUpdateGroups": [{"updateGroupName": "group-a", "status": "success"}]})

        assert (verb, operation) == ("POST", "detachGroup")
        (entry,) = payload["detachUpdateGroups"]
        assert entry["updateGroupName"] == "group-a"
        assert entry["switchIds"] == ["FDO1"]
        group["updateGroupSwitches"].remove("FDO1")
        return _response(207, "Multi-Status", {"detachUpdateGroups": []})

    config = [{"update_group_name": "group-a", "update_group_switches": ["192.0.2.2"], "execution": "serial"}]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send, state="replaced")
    output = result.output

    assert requests == [("GET", "updateGroups"), ("GET", "group-a"), ("POST", "attachGroup"), ("POST", "detachGroup")], output.get("msg")
    assert result.failed
    assert "Incomplete detachUpdateGroups response" in output["msg"]
    assert group["updateGroupSwitches"] == ["FDO2"]
    assert group["execution"] == "parallel"
    assert output["changed"] is True
    assert output["after_status"] == "unknown"
    assert "after" not in output and "diff" not in output
    (attachment,) = output["action_results"]
    assert attachment["effect_confirmed"] is True
    assert attachment["correlation"][0]["source"] == "attachGroup"


@pytest.mark.parametrize("ignore_errors", [False, True])
@pytest.mark.parametrize("confirmed_before_loss", [False, True])
def test_local_user_lost_update_response_keeps_final_state_unknown(monkeypatch, ignore_errors, confirmed_before_loss):
    users = {"uncertain": {"loginID": "uncertain", "firstName": "Before"}}
    config = [{"login_id": "uncertain", "first_name": "After"}]
    if confirmed_before_loss:
        users["confirmed"] = {"loginID": "confirmed", "firstName": "Before"}
        users["later"] = {"loginID": "later", "firstName": "Before"}
        config.insert(0, {"login_id": "confirmed", "first_name": "After"})
        config.append({"login_id": "later", "first_name": "After"})
    requests = []

    def send(verb, path, payload):
        identifier = path.rsplit("/", 1)[-1]
        requests.append((verb, identifier))
        if verb == "GET":
            return _response(200, "OK", {"localusers": list(deepcopy(users).values())})

        assert verb == "PUT"
        users[identifier].update(payload)
        if identifier == "uncertain":
            raise AnsibleConnectionError("server response lost after update")
        return _response(200, "OK", {})

    result = _run_module(monkeypatch, nd_local_user, config, ignore_errors, send)
    output = result.output

    expected_requests = [("GET", "localUsers"), ("PUT", "uncertain")]
    if confirmed_before_loss:
        expected_requests.insert(1, ("PUT", "confirmed"))
        if ignore_errors:
            expected_requests.append(("PUT", "later"))
    assert requests == expected_requests, output.get("msg")
    assert users["uncertain"]["firstName"] == "After"
    assert result.failed is (not ignore_errors)
    assert output["changed"] is confirmed_before_loss
    assert output["may_have_changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == ["uncertain"]
    assert "after" not in output
    assert "diff" not in output


def test_local_user_definite_rejection_preserves_known_snapshot(monkeypatch):
    previous = {"loginID": "definite", "firstName": "Before"}
    requests = []

    def send(verb, path, _payload):
        requests.append((verb, path.rsplit("/", 1)[-1]))
        if verb == "GET":
            return _response(200, "OK", {"localusers": [previous]})
        assert verb == "PUT"
        return _response(400, "Bad Request", {"message": "simulated rejection"})

    config = [{"login_id": "definite", "first_name": "After"}]
    result = _run_module(monkeypatch, nd_local_user, config, False, send)
    output = result.output

    assert requests == [("GET", "localUsers"), ("PUT", "definite")], output.get("msg")
    assert result.failed
    assert output["changed"] is False
    assert not output.get("may_have_changed")
    assert output["after"] == output["before"]
    assert output["after"][0]["first_name"] == "Before"


@pytest.mark.parametrize("terminal_rejection", [True, False])
def test_local_user_retry_keeps_earlier_write_outcome_unknown(monkeypatch, terminal_rejection):
    monkeypatch.setattr(rest_send, "sleep", lambda _interval: None)
    user = {"loginID": "uncertain", "firstName": "Before"}
    requests = []

    def send(verb, path, payload):
        requests.append((verb, path.rsplit("/", 1)[-1]))
        if verb == "GET":
            return _response(200, "OK", {"localusers": [deepcopy(user)]})
        assert verb == "PUT"
        if user["firstName"] == "Before":
            user.update(payload)
            return _response(503, "Service Unavailable", {})
        if terminal_rejection:
            return _response(400, "Bad Request", {"message": "simulated terminal rejection"})
        return {**_response(200, "OK", {}), "modified": "false"}

    config = [{"login_id": "uncertain", "first_name": "After"}]
    result = _run_module(monkeypatch, nd_local_user, config, False, send)
    output = result.output

    assert requests == [("GET", "localUsers"), ("PUT", "uncertain"), ("PUT", "uncertain")], output.get("msg")
    assert user["firstName"] == "After"
    assert result.failed is terminal_rejection
    assert output["changed"] is False
    assert output["may_have_changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == ["uncertain"]
    assert "after" not in output
    assert "diff" not in output


@pytest.mark.parametrize("terminal_rejection", [True, False], ids=["terminal-rejection", "lost-retry-response"])
def test_local_user_retry_preserves_acknowledged_change(monkeypatch, terminal_rejection):
    sleeps = []
    monkeypatch.setattr(rest_send, "sleep", sleeps.append)
    user = {"loginID": "uncertain", "firstName": "Before"}
    requests = []

    def send(verb, path, payload):
        requests.append((verb, path.rsplit("/", 1)[-1]))
        if verb == "GET":
            return _response(200, "OK", {"localusers": [deepcopy(user)]})
        assert verb == "PUT"
        if user["firstName"] == "Before":
            user.update(payload)
            return {**_response(503, "Service Unavailable", {}), "modified": "true"}
        if terminal_rejection:
            return _response(400, "Bad Request", {"code": "INVALID_REQUEST", "message": "simulated terminal rejection"})
        raise AnsibleConnectionError("simulated lost retry response")

    config = [{"login_id": "uncertain", "first_name": "After"}]
    result = _run_module(monkeypatch, nd_local_user, config, False, send)
    output = result.output

    assert requests == [("GET", "localUsers"), ("PUT", "uncertain"), ("PUT", "uncertain")], output.get("msg")
    assert sleeps == [5]
    assert user["firstName"] == "After"
    assert result.failed
    if terminal_rejection:
        assert "(400)" in output["msg"]
        assert "simulated terminal rejection" in output["msg"]
    else:
        assert "simulated lost retry response" in output["msg"]
    assert output["changed"] is True
    assert output["may_have_changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == ["uncertain"]
    assert "after" not in output
    assert "diff" not in output


def test_local_user_respects_unchanged_write_receipt(monkeypatch):
    requests = []

    def send(verb, path, _payload):
        requests.append((verb, path.rsplit("/", 1)[-1]))
        if verb == "GET":
            return _response(200, "OK", {"localusers": [{"loginID": "user", "firstName": "Before"}]})
        assert verb == "PUT"
        return {**_response(200, "OK", {}), "modified": "false"}

    config = [{"login_id": "user", "first_name": "After"}]
    result = _run_module(monkeypatch, nd_local_user, config, False, send)

    assert requests == [("GET", "localUsers"), ("PUT", "user")], result.output.get("msg")
    assert not result.failed
    assert result.output["changed"] is False
    assert result.output["after_status"] == "confirmed"
    assert [entry["first_name"] for entry in result.output["after"]] == ["Before"]
    assert result.output["action_results"][0]["effect_confirmed"] is False


def test_fabric_update_group_read_before_noop_write_keeps_original_settings(fabric_context, monkeypatch):
    original = {"updateGroupName": "group-a", "updateGroupSwitches": ["FDO1"], "execution": "parallel"}
    requests = []

    def send(verb, path, _payload):
        target = path.rsplit("/", 1)[-1]
        requests.append((verb, target))
        if (verb, target) == ("GET", "updateGroups"):
            return _response(200, "OK", {"updateGroups": [deepcopy(original)]})
        if (verb, target) == ("GET", "group-a"):
            return _response(200, "OK", deepcopy(original))
        assert (verb, target) == ("PUT", "group-a")
        return {**_response(200, "OK", {}), "modified": "false"}

    config = [{"update_group_name": "group-a", "update_group_switches": ["192.0.2.1"], "execution": "serial"}]
    result = _run_module(monkeypatch, nd_fabric_update_group, config, False, send)

    assert requests == [("GET", "updateGroups"), ("GET", "group-a"), ("PUT", "group-a")]
    assert not result.failed
    assert result.output["changed"] is False
    assert [entry["execution"] for entry in result.output["after"]] == ["parallel"]
    assert result.output["action_results"][0]["effect_confirmed"] is False
