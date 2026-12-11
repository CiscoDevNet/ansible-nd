# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Module entry point, state contract and config action integration."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.module_utils.models.smart_switches_ha_pair.pairing import SmartSwitchHaPairModel
from ansible_collections.cisco.nd.plugins.modules import nd_manage_smart_switches_ha_pair as ha_module
from ansible_collections.cisco.nd.tests.unit.module_utils.smart_switch_ha_pair_helpers import (
    ControllerResponse,
    RecordingHaSender,
    action_response,
    controller_response,
    ha_switch_row,
    inventory_responses,
    pair_config,
    posted_action_payloads,
    recommendations_response,
)

# Module invocation


@pytest.fixture
def module_warnings(monkeypatch) -> list[str]:
    """Capture warnings before Ansible routes or serializes them."""
    messages: list[str] = []

    def record_warning(_module: basic.AnsibleModule, warning: str) -> None:
        messages.append(warning)

    monkeypatch.setattr(ha_module.AnsibleModule, "warn", record_warning)
    return messages


def invoke_ha_module(monkeypatch, capsys, responses=(), **module_args):
    """Run the Ansible entry point and record every scripted controller call."""
    params = {"fabric_name": "HA/Fabric", "cluster_name": "remote & west", **module_args}
    monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": params}).encode())
    monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy", raising=False)
    sender = RecordingHaSender(responses)
    monkeypatch.setattr(ha_module, "Sender", lambda: sender)
    with pytest.raises(SystemExit) as module_exit:
        ha_module.main()
    result = json.loads(capsys.readouterr().out)
    assert module_exit.value.code == int(result.get("failed", False))
    assert len(sender.calls) == len(responses), f"Expected {len(responses)} controller requests, observed {sender.calls!r}"
    return result, sender.calls


# Module arguments and documentation


def test_documentation_matches_public_argspec_and_covers_each_state():
    doc = yaml.safe_load(ha_module.DOCUMENTATION)
    spec = SmartSwitchHaPairModel.get_argument_spec()
    assert doc["options"]["state"]["choices"] == spec["state"]["choices"]
    assert set(doc["options"]["config"]["suboptions"]) == set(spec["config"]["options"])
    examples = yaml.safe_load(ha_module.EXAMPLES)
    assert set(spec["state"]["choices"]) <= {task["cisco.nd.nd_manage_smart_switches_ha_pair"]["state"] for task in examples}
    returns = yaml.safe_load(ha_module.RETURN)
    assert {"gathered", "config_actions_result", "action_results", "after_status", "unknown_identifiers"} <= returns.keys()


@pytest.mark.parametrize(
    "args, message",
    [
        ({"state": "overridden"}, "config"),
        ({"state": "deleted"}, "config"),
        ({"state": "replaced"}, "config"),
        ({"state": "overridden", "config": None}, "config"),
        ({"state": "gathered", "config": [pair_config("A", "B")]}, "gather-all"),
        ({"state": "gathered", "config_actions": {"save": True}}, "not allowed"),
        ({"state": "gathered", "config_actions": {"save": True, "deploy": True}}, "not allowed"),
        ({"state": "gathered", "config_actions": {}}, "cannot be empty"),
        ({"state": "replaced", "config": [], "config_actions": {"deploy": True}}, "requires"),
        ({"state": "replaced", "config": [], "config_actions": {"type": "resource"}}, "must be one of"),
        ({"state": "deleted", "config": [dict(pair_config("A", "B"), deploy=True)]}, "deploy"),
        ({"state": "replaced", "config": [pair_config("A", "A")]}, "distinct"),
        ({"state": "replaced", "config": [pair_config("A", "B"), pair_config("B", "A")]}, "multiple"),
        ({"state": "deleted", "config": [pair_config("A", "B"), pair_config("C", "A")]}, "multiple"),
        pytest.param({"state": "gathered", "cluster_name": ""}, "cluster_name", id="empty-cluster-name"),
    ],
)
def test_invalid_arguments_fail_before_controller_access(monkeypatch, capsys, args, message):
    result, calls = invoke_ha_module(monkeypatch, capsys, **args)
    assert result["failed"] is True
    assert message in result["msg"]
    assert not calls


# Gathered state and staged changes


@pytest.mark.parametrize("check_mode", [False, True], ids=["normal", "check-mode"])
@pytest.mark.parametrize(
    "gather_args",
    [pytest.param({}, id="omitted-config"), pytest.param({"config": [], "config_actions": {"save": False, "deploy": False}}, id="empty-config")],
)
def test_gathered_round_trip_preserves_intent_and_sends_no_writes(monkeypatch, capsys, check_mode, gather_args):
    pending = ha_switch_row("B", "A", "pairPending")
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        inventory_responses(pending),
        state="gathered",
        _ansible_check_mode=check_mode,
        **gather_args,
    )
    assert result["gathered"] == [pair_config("A", "B")]
    assert result["changed"] is False
    assert "config_actions_result" not in result
    assert not posted_action_payloads(calls)
    replay, calls = invoke_ha_module(monkeypatch, capsys, inventory_responses(pending), state="replaced", config=result["gathered"])
    assert replay["changed"] is False
    assert not posted_action_payloads(calls)


@pytest.mark.parametrize("state", ["replaced", "deleted"])
def test_default_staging_performs_only_the_pair_action(monkeypatch, capsys, state):
    creating = state == "replaced"
    rows = [ha_switch_row("A"), ha_switch_row("B")] if creating else [ha_switch_row("A", "B", "paired")]
    responses = [*inventory_responses(*rows), *([recommendations_response(ha_switch_row("B"))] if creating else []), action_response(["A-B"])]
    result, calls = invoke_ha_module(monkeypatch, capsys, responses, state=state, config=[pair_config("A", "B")])
    assert result["changed"] is True
    assert result["after"] == ([pair_config("A", "B")] if creating else [])
    assert [step for step, _payload in posted_action_payloads(calls)] == ["haPair" if creating else "haUnpair"]


# Configuration save and deployment


@pytest.mark.parametrize(
    "last_peer_result",
    [
        pytest.param({"switchId": "D", "status": "success"}, id="all-peers-deployed"),
        pytest.param({"switchId": "D", "status": "notExecuted", "message": "No Commands to execute"}, id="one-peer-already-in-sync"),
    ],
)
def test_override_and_routed_switch_deploy_covers_both_peers_of_changed_pairs(monkeypatch, capsys, last_peer_result):
    kept = ha_switch_row("E", "F", "paired")
    removed = ha_switch_row("A", "B", "paired", topology="vpc")
    switch_deploy_results = [{"switchId": serial, "status": "success"} for serial in "ABC"]
    switch_deploy_results.append(last_peer_result)
    responses = [
        *inventory_responses(kept, removed, ha_switch_row("C"), ha_switch_row("D")),
        recommendations_response(ha_switch_row("D")),
        action_response(["C-D"]),
        action_response(["A-B"]),
        controller_response({"status": "saved"}),
        controller_response({"switchIds": switch_deploy_results}, 207),
    ]
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        responses,
        state="overridden",
        config=[pair_config("C", "D"), pair_config("E", "F")],
        config_actions={"save": True, "deploy": True},
    )
    assert result["changed"] is True
    config_actions_result = result["config_actions_result"]
    assert config_actions_result["status"] == "completed"
    assert config_actions_result["targets"]["switches"] == list("ABCD")
    assert config_actions_result["actions"][-1]["response"]["switchIds"] == switch_deploy_results
    assert result["after"] == [pair_config("E", "F"), pair_config("C", "D")]
    posted_actions = posted_action_payloads(calls)
    assert [step for step, _payload in posted_actions] == ["haPair", "haUnpair", "configSave", "deploy"]
    assert posted_actions[-1] == ("deploy", {"switchIds": list("ABCD")})
    request_urls = [urlsplit(path) for _verb, path, _payload in calls]
    assert request_urls[-1].path.endswith("/switchActions/deploy")
    assert all(parse_qs(url.query)["clusterName"] == ["remote & west"] and not url.path.endswith("/switches") for url in request_urls)


@pytest.mark.parametrize("deploy", [False, True])
def test_save_only_and_explicit_global_scope(monkeypatch, capsys, deploy):
    current = [ha_switch_row("A", "B", "paired")]
    responses = [*inventory_responses(*current), action_response(["A-B"]), controller_response({"status": "saved"})]
    if deploy:
        responses.append(controller_response({"status": "deployed"}))
    result, calls = invoke_ha_module(
        monkeypatch, capsys, responses, state="deleted", config=[pair_config("A", "B")], config_actions={"save": True, "deploy": deploy, "type": "global"}
    )
    assert result["config_actions_result"]["status"] == "completed"
    assert [step for step, _payload in posted_action_payloads(calls)] == (["haUnpair", "configSave", "deploy"] if deploy else ["haUnpair", "configSave"])
    if deploy:
        assert "/actions/deploy?" in calls[-1][1]
        assert not calls[-1][2]


def test_check_mode_includes_config_action_preview(monkeypatch, capsys):
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        inventory_responses(ha_switch_row("A", "B", "paired")),
        state="deleted",
        config=[pair_config("B", "A")],
        config_actions={"save": True, "deploy": True},
        _ansible_check_mode=True,
    )
    assert result["after_status"] == "planned"
    config_actions_result = result["config_actions_result"]
    assert config_actions_result["status"] == "planned"
    assert config_actions_result["targets"]["switches"] == ["A", "B"]
    assert [step["action"] for step in config_actions_result["actions"]] == ["save", "deploy"]
    assert not posted_action_payloads(calls)


@pytest.mark.parametrize(
    "state, config, rows",
    [
        pytest.param("replaced", [pair_config("B", "A")], [ha_switch_row("A", "B", "paired")], id="converged-pair"),
        pytest.param("deleted", [pair_config("B", "A")], [ha_switch_row("A"), ha_switch_row("B")], id="converged-unpair"),
        pytest.param("replaced", [], [ha_switch_row("A", "B", "pairPending")], id="empty-replace"),
        pytest.param("deleted", [], [ha_switch_row("A", "B", "unpairPending", topology="vpc")], id="empty-delete"),
    ],
)
def test_noop_skips_even_explicit_config_actions(monkeypatch, capsys, state, config, rows):
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        inventory_responses(*rows),
        state=state,
        config=config,
        config_actions={"save": True, "deploy": True},
    )
    assert result["changed"] is False
    assert "config_actions_result" not in result
    assert not posted_action_payloads(calls)


# Recovery of pending HA intent


def successful_switch_deploy(*switch_ids: str) -> ControllerResponse:
    return controller_response({"switchIds": [{"switchId": switch_id, "status": "success"} for switch_id in switch_ids]}, 207)


@pytest.mark.parametrize("check_mode", [False, True], ids=["apply", "check-mode"])
@pytest.mark.parametrize(
    "state, inventory, deploy, scope",
    [
        pytest.param("replaced", [ha_switch_row("B", "A", "pairPending")], False, "switch", id="save-pending-pair"),
        pytest.param("replaced", [ha_switch_row("B", "A", "pairPending")], True, "global", id="deploy-pending-pair-globally"),
        pytest.param("deleted", [ha_switch_row("B", "A", "unpairPending", topology="vpc")], True, "switch", id="deploy-pending-vpc-unpair"),
        pytest.param(
            "deleted",
            [ha_switch_row("A", status="unpairPending"), ha_switch_row("B", status="unpairPending")],
            True,
            "switch",
            id="deploy-pending-standalone-unpair",
        ),
    ],
)
def test_pending_ha_intent_resumes_config_actions(monkeypatch, capsys, state, inventory, deploy, scope, check_mode):
    responses = inventory_responses(*inventory, ha_switch_row("C", "D", "pairPending"))
    if not check_mode:
        responses.append(controller_response({"status": "saved"}))
        if deploy:
            responses.append(successful_switch_deploy("A", "B") if scope == "switch" else controller_response({"status": "deployed"}))

    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        responses,
        state=state,
        config=[pair_config("B", "A")],
        config_actions={"save": True, "deploy": deploy, "type": scope},
        _ansible_check_mode=check_mode,
    )
    assert result["changed"] is True
    assert result["after"] == result["before"]
    assert result["diff"] == []
    assert result["action_results"] == result["planned_operations"] == []
    actions = result["config_actions_result"]
    assert actions["status"] == ("planned" if check_mode else "completed")
    assert actions["targets"]["switches"] == ["A", "B"]
    assert [step["action"] for step in actions["actions"]] == (["save", "deploy"] if deploy else ["save"])
    posts = posted_action_payloads(calls)
    assert [action for action, _payload in posts] == ([] if check_mode else ["configSave", "deploy"] if deploy else ["configSave"])
    if deploy and not check_mode:
        assert posts[-1][1] == ({"switchIds": ["A", "B"]} if scope == "switch" else None)
        assert urlsplit(calls[-1][1]).path.endswith("/switchActions/deploy" if scope == "switch" else "/actions/deploy")
    assert all(parse_qs(urlsplit(path).query)["clusterName"] == ["remote & west"] for _verb, path, _payload in calls)


@pytest.mark.parametrize("keep_pending_pair", [True, False], ids=["keep-pending-pair", "empty-override"])
def test_override_resumes_pending_creates_and_omitted_unpairs(monkeypatch, capsys, module_warnings, keep_pending_pair):
    rows = [
        ha_switch_row("C", "D", "unpairPending", topology="vpc"),
        ha_switch_row("E", status="unpairPending"),
        ha_switch_row("F", status="unpairPending"),
        ha_switch_row("G", "H", "unpaired", topology="vpc"),
        ha_switch_row("I", status="unpairPending", topology="vpc"),
    ]
    if keep_pending_pair:
        rows.append(ha_switch_row("A", "B", "pairPending"))
    targets = list("ABCDEF" if keep_pending_pair else "CDEF")
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [*inventory_responses(*rows), controller_response({"status": "saved"}), successful_switch_deploy(*targets)],
        state="overridden",
        config=[pair_config("A", "B")] if keep_pending_pair else [],
        config_actions={"save": True, "deploy": True},
    )
    assert result["changed"] is True
    assert result["action_results"] == result["diff"] == []
    assert posted_action_payloads(calls) == [("configSave", None), ("deploy", {"switchIds": targets})]
    assert any("pending HA unpair" in warning for warning in module_warnings)


@pytest.mark.parametrize(
    "rows",
    [
        pytest.param([ha_switch_row("A", status="unpairPending"), ha_switch_row("B")], id="only-one-peer-pending"),
        pytest.param([ha_switch_row("A", "C", "unpairPending"), ha_switch_row("B", status="unpairPending")], id="different-reported-peer"),
        pytest.param([ha_switch_row("A", status="unpairPending", topology="vpc"), ha_switch_row("B", status="unpairPending")], id="unidentified-vpc-peer"),
    ],
)
def test_deleted_warns_when_pending_unpair_scope_cannot_be_confirmed(monkeypatch, capsys, module_warnings, rows):
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        inventory_responses(*rows),
        state="deleted",
        config=[pair_config("A", "B")],
        config_actions={"save": True, "deploy": True},
    )
    assert result["changed"] is False
    assert "config_actions_result" not in result
    assert any("pending HA unpair" in warning and "('A', 'B')" in warning for warning in module_warnings)
    assert not posted_action_payloads(calls)


# Failure handling


@pytest.mark.parametrize(
    "failed_response, failure_step, error_fragment",
    [
        pytest.param(controller_response({"error": "save failed"}, 500), "save", "save failed", id="save-http-error"),
        pytest.param(
            controller_response({"switchIds": [{"switchId": "A", "status": "success"}, {"switchId": "B", "status": "failed"}]}, 207),
            "deploy",
            "failed",
            id="failed-peer",
        ),
        pytest.param(
            controller_response({"switchIds": [{"switchId": "A", "status": "success"}]}, 207),
            "deploy",
            "does not cover every requested HA peer",
            id="missing-peer",
        ),
        pytest.param(
            controller_response({"switchIds": [{"switchId": "A", "status": "success"}, {"switchId": "C", "status": "success"}]}, 207),
            "deploy",
            "does not cover every requested HA peer",
            id="unexpected-peer",
        ),
        pytest.param(controller_response({}, 207), "deploy", "Expected HTTP 207 with per-switch deployment results", id="missing-results"),
        pytest.param(
            controller_response({"switchIds": [{"switchId": "A", "status": "success"}, {"switchId": "B", "status": "success"}]}, 200),
            "deploy",
            "Expected HTTP 207 with per-switch deployment results",
            id="wrong-status-code",
        ),
    ],
)
def test_config_action_failure_keeps_accepted_intent_and_is_not_retried(monkeypatch, capsys, failed_response, failure_step, error_fragment):
    responses = [*inventory_responses(ha_switch_row("A", "B", "paired")), action_response(["A-B"])]
    expected_post_actions = ["haUnpair", "configSave"]
    if failure_step == "deploy":
        responses.append(controller_response({"status": "saved"}))
        expected_post_actions.append("deploy")
    responses.append(failed_response)
    result, calls = invoke_ha_module(
        monkeypatch, capsys, responses, state="deleted", config=[pair_config("A", "B")], config_actions={"save": True, "deploy": True}
    )
    assert result["failed"] is True
    assert result["changed"] is True
    assert result["after"] == []
    assert result["action_results"][0]["outcome"] == "succeeded"
    failed_action = result["config_actions_result"]["actions"][-1]
    assert failed_action["action"] == failure_step
    assert failed_action["status"] == "failed"
    assert error_fragment in failed_action["error"]
    assert [name for name, _payload in posted_action_payloads(calls)] == expected_post_actions

    pending_rows = [ha_switch_row(switch_id, status="unpairPending") for switch_id in ("A", "B")]
    retry, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [*inventory_responses(*pending_rows), controller_response({"status": "saved"}), successful_switch_deploy("A", "B")],
        state="deleted",
        config=[pair_config("A", "B")],
        config_actions={"save": True, "deploy": True},
    )
    assert retry["changed"] is True
    assert retry["config_actions_result"]["status"] == "completed"
    assert retry["action_results"] == retry["after"] == []
    assert posted_action_payloads(calls) == [("configSave", None), ("deploy", {"switchIds": ["A", "B"]})]


@pytest.mark.parametrize(
    "second_result, second_outcome",
    [
        pytest.param(action_response(failure=["C-D"]), "failed", id="rejected"),
        pytest.param(controller_response({"error": "request failed"}, 500), "unknown", id="unconfirmed"),
    ],
)
@pytest.mark.parametrize(
    "actions, expected_steps",
    [
        pytest.param({"save": True, "deploy": True}, ["configSave", "deploy"], id="switch-deploy"),
        pytest.param({"save": True, "type": "global"}, ["configSave"], id="save-only"),
        pytest.param({"save": True, "deploy": True, "type": "global"}, [], id="defer-global-deploy"),
        pytest.param({"save": False, "deploy": False}, [], id="actions-disabled"),
    ],
)
def test_partial_create_finalizes_only_confirmed_pairs(monkeypatch, capsys, module_warnings, actions, expected_steps, second_result, second_outcome):
    responses = [
        *inventory_responses(*(ha_switch_row(switch_id) for switch_id in "ABCDEF"), ha_switch_row("G", "H", "pairPending")),
        *(recommendations_response(ha_switch_row(peer)) for peer in "BDF"),
        action_response(["A-B"]),
        second_result,
    ]
    if "configSave" in expected_steps:
        responses.append(controller_response({"status": "saved"}))
    if "deploy" in expected_steps:
        responses.append(successful_switch_deploy("A", "B"))
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        responses,
        config=[pair_config("A", "B"), pair_config("C", "D"), pair_config("E", "F"), pair_config("G", "H")],
        config_actions=actions,
    )
    assert result["failed"] is True
    assert result["changed"] is True
    assert "create failed" in result["msg"]
    assert [operation["outcome"] for operation in result["planned_operations"]] == ["succeeded", second_outcome, "not_attempted"]
    if second_outcome == "failed":
        assert result["after"] == [pair_config("G", "H"), pair_config("A", "B")]
    else:
        assert result["after_status"] == "unknown"
        assert result["unknown_identifiers"] == [["C", "D"]]
    assert [action for action, _payload in posted_action_payloads(calls)] == ["haPair", "haPair", *expected_steps]
    if expected_steps:
        assert result["config_actions_result"]["status"] == "completed"
        assert result["config_actions_result"]["targets"]["switches"] == ["A", "B"]
    else:
        assert "config_actions_result" not in result
    if actions.get("deploy") and actions.get("type") == "global":
        assert any("Fabric-wide save and deployment were deferred" in warning for warning in module_warnings)


def test_partial_unpair_reports_failed_save_without_hiding_mutation_failure(monkeypatch, capsys):
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [
            *inventory_responses(ha_switch_row("A", "B", "paired"), ha_switch_row("C", "D", "paired")),
            action_response(["A-B"], failure=["C-D"]),
            controller_response({"error": "save failed"}, 500),
        ],
        state="deleted",
        config=[pair_config("B", "A"), pair_config("C", "D")],
        config_actions={"save": True, "deploy": True},
    )
    assert result["failed"] is True
    assert result["changed"] is True
    assert "delete failed" in result["msg"]
    assert result["after"] == [pair_config("C", "D")]
    assert result["config_actions_result"]["status"] == "failed"
    assert result["config_actions_result"]["targets"]["switches"] == ["A", "B"]
    steps = result["config_actions_result"]["actions"]
    assert len(steps) == 1 and steps[0]["action"] == "save"
    assert "save failed" in steps[0]["error"]
    assert [name for name, _payload in posted_action_payloads(calls)] == ["haUnpair", "configSave"]


def test_retry_combines_pending_and_newly_accepted_pairs(monkeypatch, capsys):
    args = {"config": [pair_config("A", "B"), pair_config("C", "D")], "config_actions": {"save": True, "deploy": True}}
    first, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [
            *inventory_responses(*(ha_switch_row(switch_id) for switch_id in "ABCD")),
            recommendations_response(ha_switch_row("B")),
            recommendations_response(ha_switch_row("D")),
            action_response(["A-B"]),
            action_response(failure=["C-D"]),
            controller_response({"error": "save failed"}, 500),
        ],
        **args,
    )
    assert first["failed"] is True
    assert first["after"] == [pair_config("A", "B")]
    assert first["config_actions_result"]["status"] == "failed"
    assert [name for name, _payload in posted_action_payloads(calls)] == ["haPair", "haPair", "configSave"]

    retry, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [
            *inventory_responses(ha_switch_row("A", "B", "pairPending"), ha_switch_row("C"), ha_switch_row("D"), ha_switch_row("E", "F", "pairPending")),
            recommendations_response(ha_switch_row("D")),
            action_response(["C-D"]),
            controller_response({"status": "saved"}),
            successful_switch_deploy(*"ABCD"),
        ],
        **args,
    )
    assert retry["changed"] is True
    assert [record["identifier"] for record in retry["action_results"]] == [["C", "D"]]
    assert retry["config_actions_result"]["targets"]["switches"] == list("ABCD")
    assert [name for name, _payload in posted_action_payloads(calls)] == ["haPair", "configSave", "deploy"]
    assert posted_action_payloads(calls)[-1][1] == {"switchIds": list("ABCD")}


def test_failed_create_stops_override_and_config_actions(monkeypatch, capsys):
    requested_config = [pair_config("D", "C")]
    responses = [
        *inventory_responses(ha_switch_row("A", "B", "paired"), ha_switch_row("C"), ha_switch_row("D")),
        recommendations_response(ha_switch_row("D")),
        action_response(failure=["C-D"]),
    ]
    result, calls = invoke_ha_module(
        monkeypatch, capsys, responses, state="overridden", config=requested_config, config_actions={"save": True, "deploy": True}
    )
    assert result["failed"] is True
    assert result["changed"] is False
    assert result["after"] == [pair_config("A", "B")]
    assert [op["outcome"] for op in result["planned_operations"]] == ["failed", "not_attempted"]
    assert [name for name, _payload in posted_action_payloads(calls)] == ["haPair"]
    assert result["invocation"]["module_args"]["config"] == requested_config


@pytest.mark.parametrize("check_mode", [False, True], ids=["apply", "check-mode"])
def test_failed_preflight_leaves_pending_config_actions_unattempted(monkeypatch, capsys, check_mode):
    result, calls = invoke_ha_module(
        monkeypatch,
        capsys,
        [
            *inventory_responses(ha_switch_row("A", "B", "pairPending"), ha_switch_row("C"), ha_switch_row("D")),
            recommendations_response(),
        ],
        config=[pair_config("A", "B"), pair_config("C", "D")],
        config_actions={"save": True, "deploy": True},
        _ansible_check_mode=check_mode,
    )
    assert result["failed"] is True
    assert result["changed"] is False
    assert "not an eligible HA peer" in result["msg"]
    assert "config_actions_result" not in result
    assert not posted_action_payloads(calls)
