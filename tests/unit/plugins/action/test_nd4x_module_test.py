# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest
from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

PLUGIN_PATH = Path(__file__).resolve().parents[4] / "tests" / "integration" / "targets" / "nd4x_test_helpers" / "action_plugins" / "nd4x_module_test.py"
SPEC = importlib.util.spec_from_file_location("nd4x_module_test_role", PLUGIN_PATH)
nd4x_module_test = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = nd4x_module_test
SPEC.loader.exec_module(nd4x_module_test)
ActionModule = nd4x_module_test.ActionModule


def base_args():
    return {
        "module": "cisco.nd.nd_interface_ethernet_access",
        "state": "merged",
        "common_args": {
            "fabric_name": "unit_test_fabric",
        },
        "config": [
            {
                "switch_ip": "192.0.2.10",
                "interface_names": ["Ethernet1/41"],
            }
        ],
        "expected": {
            "check_mode": {
                "changed": True,
                "failed": False,
            },
            "apply": {
                "changed": True,
                "failed": False,
            },
            "idempotency": {
                "changed": False,
                "failed": False,
            },
        },
    }


@pytest.fixture
def action_plugin():
    plugin = ActionModule.__new__(ActionModule)

    plugin._task = SimpleNamespace(
        args=base_args(),
        check_mode=False,
    )
    plugin._play_context = SimpleNamespace(
        check_mode=False,
    )
    plugin._templar = SimpleNamespace(
        template=lambda value: value,
    )
    plugin._execute_module = Mock()

    return plugin


def run_plugin(plugin):
    with patch.object(ActionBase, "run", return_value={}):
        return plugin.run(task_vars={})


def check_mode_query(unordered_paths=None, ignore_keys=None):
    query = {
        "name": "Snapshot managed interfaces",
        "path": ("/api/v1/manage/fabrics/unit_test_fabric/" "switches/SWITCH123/interfaces"),
        "expected_status": 200,
        "unordered_paths": unordered_paths or [],
    }

    if ignore_keys is not None:
        query["ignore_keys"] = ignore_keys

    return query


def snapshot_response(current, status=200, failed=False, msg=None):
    result = {
        "changed": False,
        "failed": failed,
        "status": status,
        "current": current,
    }

    if msg is not None:
        result["msg"] = msg

    return result


@pytest.mark.parametrize(
    "value",
    [True, "true", "TRUE", "yes", "on", "1", 1],
)
def test_parse_bool_true(action_plugin, value):
    assert action_plugin._parse_bool(value, "test") is True


@pytest.mark.parametrize(
    "value",
    [False, "false", "FALSE", "no", "off", "0", 0],
)
def test_parse_bool_false(action_plugin, value):
    assert action_plugin._parse_bool(value, "test") is False


@pytest.mark.parametrize(
    "value",
    ["invalid", 2, None, [], {}],
)
def test_parse_bool_invalid(action_plugin, value):
    with pytest.raises(
        AnsibleActionFail,
        match="must be a boolean",
    ):
        action_plugin._parse_bool(value, "test")


@pytest.mark.parametrize(
    "value",
    ["invalid", None, [], {}],
)
def test_parse_int_invalid(action_plugin, value):
    with pytest.raises(
        AnsibleActionFail,
        match="must be an integer",
    ):
        action_plugin._parse_int(value, "test")


def test_unknown_top_level_argument_rejected(action_plugin):
    arguments = base_args()
    arguments["idempotency_retrise"] = 1

    with pytest.raises(
        AnsibleActionFail,
        match="Unsupported keys",
    ):
        action_plugin._validate_arguments(arguments)


def test_state_is_optional(action_plugin):
    arguments = base_args()
    arguments.pop("state")

    action_plugin._validate_arguments(arguments)


def test_empty_state_is_rejected_when_provided(action_plugin):
    arguments = base_args()
    arguments["state"] = ""

    with pytest.raises(
        AnsibleActionFail,
        match="state must be a non-empty string",
    ):
        action_plugin._validate_arguments(arguments)


def test_unknown_expected_phase_rejected(action_plugin):
    expected = {
        "wrong_phase": {
            "changed": False,
        }
    }

    with pytest.raises(
        AnsibleActionFail,
        match="Unsupported keys in expected",
    ):
        action_plugin._normalize_expected(expected)


def test_unknown_phase_expectation_rejected(action_plugin):
    expected = {
        "apply": {
            "change": True,
        }
    }

    with pytest.raises(
        AnsibleActionFail,
        match="Unsupported keys in expected.apply",
    ):
        action_plugin._normalize_expected(expected)


def test_unknown_nd_query_argument_rejected(action_plugin):
    queries = [
        {
            "path": "/api/v1/test",
            "expected_stats": 200,
        }
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="Unsupported keys",
    ):
        action_plugin._validate_nd_queries(queries)


def test_check_mode_queries_must_be_list(action_plugin):
    arguments = base_args()
    arguments["check_mode_queries"] = {
        "path": "/api/v1/test",
    }

    with pytest.raises(
        AnsibleActionFail,
        match="check_mode_queries must be a list",
    ):
        action_plugin._validate_arguments(arguments)


def test_check_mode_query_must_be_dictionary(action_plugin):
    with pytest.raises(
        AnsibleActionFail,
        match=r"check_mode_queries\[0\] must be a dictionary",
    ):
        action_plugin._validate_check_mode_queries(["not-a-dictionary"])


def test_unknown_check_mode_query_argument_rejected(
    action_plugin,
):
    queries = [
        {
            "path": "/api/v1/test",
            "unsupported": True,
        }
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="Unsupported keys",
    ):
        action_plugin._validate_check_mode_queries(queries)


@pytest.mark.parametrize("method", [None, "", "put", 1])
def test_check_mode_query_method_must_be_read_only_get_or_post(action_plugin, method):
    with pytest.raises(AnsibleActionFail, match="method must be get or post"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "method": method}])


@pytest.mark.parametrize("content", [[], "payload", 1])
def test_check_mode_query_content_must_be_dictionary(action_plugin, content):
    with pytest.raises(AnsibleActionFail, match="content must be a dictionary"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "content": content}])


@pytest.mark.parametrize("path", [None, "", "   ", [], {}])
def test_invalid_check_mode_query_path_rejected(
    action_plugin,
    path,
):
    with pytest.raises(
        AnsibleActionFail,
        match="path must be a non-empty string",
    ):
        action_plugin._validate_check_mode_queries([{"path": path}])


def test_invalid_check_mode_query_status_rejected(
    action_plugin,
):
    with pytest.raises(
        AnsibleActionFail,
        match="must be an integer",
    ):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "expected_status": "invalid",
                }
            ]
        )


@pytest.mark.parametrize("value", [[], [200, "invalid"], {}])
def test_invalid_check_mode_query_status_list_rejected(action_plugin, value):
    with pytest.raises(AnsibleActionFail):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "expected_status": value,
                }
            ]
        )


def test_check_mode_query_pagination_must_be_valid(action_plugin):
    with pytest.raises(AnsibleActionFail, match="pagination must be a dictionary"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "pagination": "yes"}])

    with pytest.raises(AnsibleActionFail, match="page_size must be greater than zero"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "pagination": {"page_size": 0, "collection_key": "items"}}])

    with pytest.raises(AnsibleActionFail, match="collection_key must be a non-empty string"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "pagination": {"page_size": 10, "collection_key": " "}}])

    with pytest.raises(AnsibleActionFail, match="Unsupported keys"):
        action_plugin._validate_check_mode_queries([{"path": "/api/v1/test", "pagination": {"page_size": 10, "collection_key": "items", "limit": 2}}])


@pytest.mark.parametrize("unordered_paths", [None, "", {}, 1])
def test_invalid_check_mode_query_unordered_paths_must_be_list(action_plugin, unordered_paths):
    with pytest.raises(AnsibleActionFail, match="unordered_paths must be a list"):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "unordered_paths": unordered_paths,
                }
            ]
        )


@pytest.mark.parametrize(
    "unordered_path",
    [None, 1, {}, "interfaces", "/foo/~2bar", "/foo/~"],
)
def test_invalid_check_mode_query_unordered_path_rejected(
    action_plugin,
    unordered_path,
):
    with pytest.raises(AnsibleActionFail):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "unordered_paths": [unordered_path],
                }
            ]
        )


@pytest.mark.parametrize(
    "ignore_keys",
    [None, "operData", {}, 1],
)
def test_check_mode_query_ignore_keys_must_be_list(
    action_plugin,
    ignore_keys,
):
    with pytest.raises(
        AnsibleActionFail,
        match="ignore_keys must be a list",
    ):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "ignore_keys": ignore_keys,
                }
            ]
        )


@pytest.mark.parametrize("ignore_key", [None, "", "   ", [], {}])
def test_check_mode_query_ignore_keys_must_be_strings(
    action_plugin,
    ignore_key,
):
    with pytest.raises(
        AnsibleActionFail,
        match="ignore_keys\\[0\\] must be a non-empty string",
    ):
        action_plugin._validate_check_mode_queries(
            [
                {
                    "path": "/api/v1/test",
                    "ignore_keys": [ignore_key],
                }
            ]
        )


def test_prepare_check_mode_queries_applies_defaults(
    action_plugin,
):
    prepared = action_plugin._prepare_check_mode_queries(
        [
            {
                "name": "Snapshot",
                "path": "/api/v1/test",
            }
        ]
    )

    assert prepared == [
        {
            "name": "Snapshot",
            "path": "/api/v1/test",
            "method": "get",
            "content": None,
            "expected_status": 200,
            "unordered_paths": [],
            "ignore_keys": [],
            "pagination": None,
        }
    ]


def test_post_check_mode_query_passes_method_and_content_to_rest(action_plugin):
    query = {
        "name": "Snapshot VRF attachments",
        "path": "/api/v1/manage/fabrics/FAB/vrfAttachments/query",
        "method": "post",
        "content": {"vrfNames": []},
        "expected_status": 200,
        "unordered_paths": ["/attachments"],
        "ignore_keys": [],
        "pagination": None,
    }
    action_plugin._execute_module.return_value = snapshot_response({"attachments": []})

    action_plugin._capture_check_mode_snapshots([query], task_vars={})

    module_args = action_plugin._execute_module.call_args.kwargs["module_args"]
    assert module_args["method"] == "post"
    assert module_args["content"] == {"vrfNames": []}


def test_prepare_check_mode_queries_prepares_pagination(action_plugin):
    prepared = action_plugin._prepare_check_mode_queries(
        [
            {
                "path": "/api/v1/test?clusterName=CLUSTER",
                "pagination": {"page_size": 100, "collection_key": "routeMaps"},
            }
        ]
    )

    assert prepared[0]["pagination"] == {"page_size": 100, "collection_key": "routeMaps", "max_pages": 10000}
    assert action_plugin._pagination_path(prepared[0]["path"], 100, 200) == "/api/v1/test?clusterName=CLUSTER&max=100&offset=200"


def test_unpaginated_snapshot_rejects_response_with_remaining_records(action_plugin):
    query = check_mode_query(unordered_paths=["/interfaces"])
    interface_page = [{"interfaceName": "Ethernet1/%s" % index} for index in range(500)]
    action_plugin._execute_module.return_value = snapshot_response(
        {
            "interfaces": interface_page,
            "meta": {"counts": {"total": 501, "remaining": 1}},
        }
    )

    with pytest.raises(
        AnsibleActionFail,
        match="reports 1 remaining records but pagination is not configured",
    ):
        action_plugin._capture_check_mode_snapshots([query], task_vars={})

    action_plugin._execute_module.assert_called_once()


def test_paginated_snapshot_aggregates_all_pages(action_plugin):
    query = {
        "name": "Snapshot route maps",
        "path": "/api/v1/manage/fabrics/FAB/routeMaps",
        "expected_status": 200,
        "unordered_paths": ["/routeMaps"],
        "ignore_keys": [],
        "pagination": {"page_size": 2, "collection_key": "routeMaps", "max_pages": 3},
    }
    action_plugin._execute_module.side_effect = [
        snapshot_response({"routeMaps": [{"name": "RM1"}, {"name": "RM2"}]}),
        snapshot_response({"routeMaps": [{"name": "RM3"}]}),
    ]

    snapshots = action_plugin._capture_check_mode_snapshots([query], task_vars={})

    assert [call.kwargs["module_args"]["path"] for call in action_plugin._execute_module.call_args_list] == [
        "/api/v1/manage/fabrics/FAB/routeMaps?max=2&offset=0",
        "/api/v1/manage/fabrics/FAB/routeMaps?max=2&offset=2",
    ]
    assert snapshots[0]["snapshot"] == {"routeMaps": [{"name": "RM1"}, {"name": "RM2"}, {"name": "RM3"}]}


def test_paginated_check_mode_snapshot_detects_change_on_second_page(action_plugin):
    query = check_mode_query(unordered_paths=["/interfaces"])
    query["pagination"] = {
        "page_size": 500,
        "collection_key": "interfaces",
        "max_pages": 2,
    }
    first_page = [{"interfaceName": "Ethernet1/%s" % index, "description": "unchanged"} for index in range(1, 501)]
    second_page_before = [{"interfaceName": "Ethernet1/501", "description": "before"}]
    second_page_after = [{"interfaceName": "Ethernet1/501", "description": "after"}]

    def interface_page(rows, remaining):
        return snapshot_response(
            {
                "interfaces": rows,
                "meta": {"counts": {"total": 501, "remaining": remaining}},
            }
        )

    action_plugin._task.args["check_mode_queries"] = [query]
    action_plugin._execute_module.side_effect = [
        interface_page(first_page, 1),
        interface_page(second_page_before, 0),
        {"changed": True, "failed": False},
        interface_page(first_page, 1),
        interface_page(second_page_after, 0),
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="Controller state changed during predictive check mode",
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 5


def test_paginated_snapshot_fetches_empty_sentinel_after_full_page(action_plugin):
    query = {
        "name": "Snapshot route maps",
        "path": "/api/v1/manage/fabrics/FAB/routeMaps?clusterName=C1",
        "expected_status": 200,
        "unordered_paths": ["/routeMaps"],
        "ignore_keys": [],
        "pagination": {"page_size": 2, "collection_key": "routeMaps", "max_pages": 3},
    }
    action_plugin._execute_module.side_effect = [
        snapshot_response({"routeMaps": [{"name": "RM1"}, {"name": "RM2"}]}),
        snapshot_response({"routeMaps": []}),
    ]

    snapshots = action_plugin._capture_check_mode_snapshots([query], task_vars={})

    assert len(action_plugin._execute_module.call_args_list) == 2
    assert action_plugin._execute_module.call_args_list[1].kwargs["module_args"]["path"].endswith("clusterName=C1&max=2&offset=2")
    assert len(snapshots[0]["snapshot"]["routeMaps"]) == 2


def test_paginated_snapshot_accepts_explicit_empty_collection_404(action_plugin):
    query = {
        "name": "Snapshot L3Outs",
        "path": "/api/v1/manage/l3Outs?fabricName=FAB",
        "expected_status": [200, 404],
        "unordered_paths": ["/l3Outs"],
        "ignore_keys": [],
        "pagination": {"page_size": 100, "collection_key": "l3Outs", "max_pages": 3},
    }
    empty_response = snapshot_response({}, status=404, failed=True, msg="not found")
    empty_response.pop("current")
    action_plugin._execute_module.return_value = empty_response

    snapshots = action_plugin._capture_check_mode_snapshots([query], task_vars={})

    assert snapshots[0]["status"] == 404
    assert snapshots[0]["snapshot"] == {"l3Outs": []}


def test_paginated_snapshot_fails_closed_on_page_error(action_plugin):
    query = {
        "name": "Snapshot route maps",
        "path": "/api/v1/manage/fabrics/FAB/routeMaps",
        "expected_status": 200,
        "unordered_paths": ["/routeMaps"],
        "ignore_keys": [],
        "pagination": {"page_size": 1, "collection_key": "routeMaps", "max_pages": 2},
    }
    action_plugin._execute_module.side_effect = [
        snapshot_response({"routeMaps": [{"name": "RM1"}]}),
        snapshot_response({}, status=500, failed=True, msg="page failed"),
    ]

    with pytest.raises(AnsibleActionFail, match="page failed"):
        action_plugin._capture_check_mode_snapshots([query], task_vars={})


def test_paginated_snapshot_fails_if_collection_key_is_missing(action_plugin):
    query = {
        "name": "Snapshot route maps",
        "path": "/api/v1/manage/fabrics/FAB/routeMaps",
        "expected_status": 200,
        "unordered_paths": ["/routeMaps"],
        "ignore_keys": [],
        "pagination": {"page_size": 1, "collection_key": "routeMaps", "max_pages": 2},
    }
    action_plugin._execute_module.return_value = snapshot_response({"other": []})

    with pytest.raises(AnsibleActionFail, match="expected current.routeMaps to be a list"):
        action_plugin._capture_check_mode_snapshots([query], task_vars={})


def test_paginated_snapshot_fails_if_page_limit_does_not_prove_completion(action_plugin):
    query = {
        "name": "Snapshot route maps",
        "path": "/api/v1/manage/fabrics/FAB/routeMaps",
        "expected_status": 200,
        "unordered_paths": ["/routeMaps"],
        "ignore_keys": [],
        "pagination": {"page_size": 1, "collection_key": "routeMaps", "max_pages": 1},
    }
    action_plugin._execute_module.return_value = snapshot_response({"routeMaps": [{"name": "RM1"}]})

    with pytest.raises(AnsibleActionFail, match="reached pagination.max_pages=1"):
        action_plugin._capture_check_mode_snapshots([query], task_vars={})


def test_prepare_check_mode_queries_renders_path(action_plugin):
    action_plugin._templar.template = Mock(return_value="/api/v1/rendered")

    prepared = action_plugin._prepare_check_mode_queries([{"path": "/api/v1/{{ value }}"}])

    assert prepared[0]["path"] == "/api/v1/rendered"
    action_plugin._templar.template.assert_called_once_with("/api/v1/{{ value }}")


def test_prepare_check_mode_queries_preserves_acceptable_status_list(action_plugin):
    prepared = action_plugin._prepare_check_mode_queries(
        [
            {
                "path": "/api/v1/test",
                "expected_status": [200, "400"],
            }
        ]
    )

    assert prepared[0]["expected_status"] == [200, 400]


@pytest.mark.parametrize(
    ("argument_name", "argument_value", "message"),
    [
        (
            "idempotency_retries",
            "invalid",
            "must be an integer",
        ),
        (
            "idempotency_delay",
            "invalid",
            "must be an integer",
        ),
        (
            "idempotency_retries",
            0,
            "must be at least 1",
        ),
        (
            "idempotency_delay",
            -1,
            "must be at least 0",
        ),
    ],
)
def test_invalid_idempotency_controls_rejected(
    action_plugin,
    argument_name,
    argument_value,
    message,
):
    action_plugin._task.args[argument_name] = argument_value

    with pytest.raises(AnsibleActionFail, match=message):
        run_plugin(action_plugin)

    action_plugin._execute_module.assert_not_called()


def test_normal_execution_runs_each_phase_once(action_plugin):
    responses = iter(
        [
            {"changed": True, "failed": False},
            {"changed": True, "failed": False},
            {"changed": False, "failed": False},
        ]
    )
    observed_check_modes = []

    def execute_module(**kwargs):
        del kwargs
        observed_check_modes.append(action_plugin._task.check_mode)
        return next(responses)

    action_plugin._execute_module = Mock(side_effect=execute_module)

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3
    assert observed_check_modes == [True, False, False]
    assert result["changed"] is True
    assert result["check_mode_query_results"] == []
    assert result["idempotency_attempts"] == 1
    assert result["second_run_result"]["changed"] is False
    assert action_plugin._task.check_mode is False


def test_check_mode_only_skips_apply_and_idempotency(action_plugin):
    action_plugin._task.args["check_mode_only"] = True
    action_plugin._task.args["expected"] = {
        "check_mode": {
            "changed": False,
            "failed": True,
        }
    }
    action_plugin._execute_module.return_value = {
        "changed": False,
        "failed": True,
        "msg": "predictive validation failed",
    }

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 1
    assert action_plugin._execute_module.call_args.kwargs["module_name"] == "cisco.nd.nd_interface_ethernet_access"
    assert action_plugin._task.check_mode is False
    assert result["check_mode_result"]["failed"] is True
    assert result["first_run_result"] is None
    assert result["second_run_result"] is None
    assert result["idempotency_attempts"] == 0


def test_omitted_state_is_not_injected_into_target_module_args(action_plugin):
    action_plugin._task.args.pop("state")
    action_plugin._task.args["idempotency"] = False
    action_plugin._task.args["expected"] = {
        "check_mode": {"changed": True, "failed": False},
        "apply": {"changed": False, "failed": False},
    }
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": False, "failed": False},
    ]

    run_plugin(action_plugin)

    target_calls = [
        invocation
        for invocation in action_plugin._execute_module.call_args_list
        if invocation.kwargs["module_name"] == "cisco.nd.nd_interface_ethernet_access"
    ]
    assert target_calls
    assert all("state" not in invocation.kwargs["module_args"] for invocation in target_calls)


def test_null_state_is_treated_as_omitted_and_not_injected(action_plugin):
    action_plugin._task.args["state"] = None
    action_plugin._task.args["idempotency"] = False
    action_plugin._task.args["expected"] = {
        "check_mode": {"changed": True, "failed": False},
        "apply": {"changed": False, "failed": False},
    }
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": False, "failed": False},
    ]

    run_plugin(action_plugin)

    target_calls = [
        invocation
        for invocation in action_plugin._execute_module.call_args_list
        if invocation.kwargs["module_name"] == "cisco.nd.nd_interface_ethernet_access"
    ]
    assert target_calls
    assert all("state" not in invocation.kwargs["module_args"] for invocation in target_calls)


def test_idempotency_retries_until_expected_result(action_plugin):
    action_plugin._task.args["idempotency_retries"] = 3
    action_plugin._task.args["idempotency_delay"] = 10
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": False, "failed": False},
    ]

    with patch.object(nd4x_module_test.time, "sleep") as sleep:
        result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 5
    assert result["idempotency_attempts"] == 3
    assert [item["changed"] for item in result["idempotency_results"]] == [True, True, False]
    assert result["second_run_result"]["changed"] is False
    assert sleep.call_args_list == [call(10), call(10)]


def test_idempotency_stops_after_first_success(action_plugin):
    action_plugin._task.args["idempotency_retries"] = 6
    action_plugin._task.args["idempotency_delay"] = 10
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": False, "failed": False},
    ]

    with patch.object(nd4x_module_test.time, "sleep") as sleep:
        result = run_plugin(action_plugin)

    assert result["idempotency_attempts"] == 1
    assert len(result["idempotency_results"]) == 1
    sleep.assert_not_called()


def test_idempotency_failure_after_retries_is_reported(action_plugin):
    action_plugin._task.args["idempotency_retries"] = 2
    action_plugin._task.args["idempotency_delay"] = 10
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": True, "failed": True, "msg": "still converging"},
        {"changed": True, "failed": True, "msg": "still failing"},
    ]

    with patch.object(nd4x_module_test.time, "sleep") as sleep:
        with pytest.raises(
            AnsibleActionFail,
            match=r"Expected idempotency failed=False but got failed=True",
        ):
            run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 4
    sleep.assert_called_once_with(10)


def test_global_check_mode_runs_only_check_phase(action_plugin):
    action_plugin._play_context.check_mode = True
    action_plugin._task.args["nd_queries"] = [
        {
            "path": "/api/v1/test",
            "method": "get",
            "expected_status": 200,
        }
    ]

    action_plugin._execute_module.return_value = {
        "changed": True,
        "failed": False,
    }

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 1
    assert result["changed"] is True
    assert result["check_mode_result"] is not None
    assert result["first_run_result"] is None
    assert result["second_run_result"] is None
    assert result["idempotency_attempts"] == 0
    assert result["check_mode_query_results"] == []
    assert result["nd_query_results"] == []
    assert action_plugin._task.check_mode is False


def test_changed_idempotency_result_fails_once(action_plugin):
    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="idempotency changed=False",
    ):
        run_plugin(action_plugin)

    # Check, apply, and exactly one idempotency run.
    assert action_plugin._execute_module.call_count == 3
    assert action_plugin._task.check_mode is False


def test_idempotency_is_required_automatically(action_plugin):
    del action_plugin._task.args["expected"]["idempotency"]

    action_plugin._execute_module.side_effect = [
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
        {"changed": True, "failed": False},
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="idempotency changed=False",
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3


def test_check_mode_restored_after_execution_error(
    action_plugin,
):
    action_plugin._task.check_mode = False
    action_plugin._execute_module.side_effect = RuntimeError("simulated execution error")

    with pytest.raises(
        RuntimeError,
        match="simulated execution error",
    ):
        run_plugin(action_plugin)

    assert action_plugin._task.check_mode is False


def test_check_mode_query_wraps_predictive_execution(
    action_plugin,
):
    query = check_mode_query(unordered_paths=[""])
    action_plugin._task.args["check_mode_queries"] = [query]

    before_state = [
        {
            "interfaceName": "Ethernet1/41",
            "configData": {
                "networkOS": {
                    "policy": {
                        "accessVlan": 100,
                    }
                }
            },
        },
        {
            "interfaceName": "Ethernet1/42",
            "configData": {
                "networkOS": {
                    "policy": {
                        "accessVlan": 200,
                    }
                }
            },
        },
    ]
    after_state = list(reversed(before_state))

    responses = iter(
        [
            snapshot_response(before_state),
            {"changed": True, "failed": False},
            snapshot_response(after_state),
            {"changed": True, "failed": False},
            {"changed": False, "failed": False},
        ]
    )
    observed_calls = []

    def execute_module(**kwargs):
        observed_calls.append(
            {
                "module_name": kwargs["module_name"],
                "module_args": kwargs["module_args"],
                "check_mode": action_plugin._task.check_mode,
            }
        )
        return next(responses)

    action_plugin._execute_module = Mock(side_effect=execute_module)

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 5
    assert [call["module_name"] for call in observed_calls] == [
        "cisco.nd.nd_rest",
        "cisco.nd.nd_interface_ethernet_access",
        "cisco.nd.nd_rest",
        "cisco.nd.nd_interface_ethernet_access",
        "cisco.nd.nd_interface_ethernet_access",
    ]
    assert [call["check_mode"] for call in observed_calls] == [
        False,
        True,
        False,
        False,
        False,
    ]
    assert observed_calls[0]["module_args"] == {
        "path": query["path"],
        "method": "get",
    }
    assert observed_calls[2]["module_args"] == {
        "path": query["path"],
        "method": "get",
    }
    assert result["check_mode_query_results"] == [
        {
            "name": "Snapshot managed interfaces",
            "path": query["path"],
            "before_status": 200,
            "after_status": 200,
            "unchanged": True,
        }
    ]
    assert result["changed"] is True
    assert result["idempotency_attempts"] == 1
    assert action_plugin._task.check_mode is False


def test_check_mode_mutation_fails_before_apply(action_plugin):
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]

    before_state = [
        {
            "interfaceName": "Ethernet1/41",
            "configData": {
                "networkOS": {
                    "policy": {
                        "accessVlan": 100,
                    }
                }
            },
        }
    ]
    after_state = [
        {
            "interfaceName": "Ethernet1/41",
            "configData": {
                "networkOS": {
                    "policy": {
                        "accessVlan": 999,
                    }
                }
            },
        }
    ]

    action_plugin._execute_module.side_effect = [
        snapshot_response(before_state),
        {"changed": True, "failed": False},
        snapshot_response(after_state),
    ]

    with pytest.raises(
        AnsibleActionFail,
        match=("Controller state changed during predictive.*" "accessVlan.*before=100, after=999"),
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3
    assert action_plugin._task.check_mode is False


def test_unordered_snapshot_lists_compare_equal(action_plugin):
    before = action_plugin._normalize_snapshot(
        [
            {"interfaceName": "Ethernet1/41"},
            {"interfaceName": "Ethernet1/42"},
        ],
        unordered_paths=[""],
    )
    after = action_plugin._normalize_snapshot(
        [
            {"interfaceName": "Ethernet1/42"},
            {"interfaceName": "Ethernet1/41"},
        ],
        unordered_paths=[""],
    )

    assert before == after


def test_ordered_snapshot_lists_preserve_order(action_plugin):
    before = action_plugin._normalize_snapshot(
        ["one", "two"],
        unordered_paths=[],
    )
    after = action_plugin._normalize_snapshot(
        ["two", "one"],
        unordered_paths=[],
    )

    assert before != after


def test_unordered_collection_does_not_hide_nested_list_reordering(action_plugin):
    before = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "secondaryIps": ["192.0.2.1", "192.0.2.2"],
                },
                {"interfaceName": "Ethernet1/42", "secondaryIps": []},
            ]
        },
        unordered_paths=["/interfaces"],
    )
    after = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/42",
                    "secondaryIps": [],
                },
                {
                    "interfaceName": "Ethernet1/41",
                    "secondaryIps": ["192.0.2.2", "192.0.2.1"],
                },
            ]
        },
        unordered_paths=["/interfaces"],
    )

    assert before != after


def test_explicit_wildcard_path_makes_nested_list_unordered(action_plugin):
    before = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "secondaryIps": ["192.0.2.1", "192.0.2.2"],
                }
            ]
        },
        unordered_paths=["/interfaces", "/interfaces/*/secondaryIps"],
    )
    after = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "secondaryIps": ["192.0.2.2", "192.0.2.1"],
                }
            ]
        },
        unordered_paths=["/interfaces", "/interfaces/*/secondaryIps"],
    )

    assert before == after


def test_snapshot_ignores_configured_volatile_keys(
    action_plugin,
):
    before = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "configData": {"accessVlan": 100},
                    "operData": {"lastUpdated": 1},
                }
            ]
        },
        unordered_paths=["/interfaces"],
        ignore_keys=["operData"],
    )
    after = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "configData": {"accessVlan": 100},
                    "operData": {"lastUpdated": 2},
                }
            ]
        },
        unordered_paths=["/interfaces"],
        ignore_keys=["operData"],
    )

    assert before == after


def test_snapshot_still_compares_managed_config_when_ignoring_keys(
    action_plugin,
):
    before = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "configData": {"accessVlan": 100},
                    "operData": {"lastUpdated": 1},
                }
            ]
        },
        unordered_paths=["/interfaces"],
        ignore_keys=["operData"],
    )
    after = action_plugin._normalize_snapshot(
        {
            "interfaces": [
                {
                    "interfaceName": "Ethernet1/41",
                    "configData": {"accessVlan": 999},
                    "operData": {"lastUpdated": 2},
                }
            ]
        },
        unordered_paths=["/interfaces"],
        ignore_keys=["operData"],
    )

    assert before != after


def test_volatile_snapshot_change_does_not_block_apply(
    action_plugin,
):
    action_plugin._task.args["check_mode_queries"] = [check_mode_query(ignore_keys=["operData"])]
    before_state = {
        "interfaces": [
            {
                "interfaceName": "Ethernet1/41",
                "configData": {"accessVlan": 100},
                "operData": {"lastUpdated": 1},
            }
        ]
    }
    after_state = {
        "interfaces": [
            {
                "interfaceName": "Ethernet1/41",
                "configData": {"accessVlan": 100},
                "operData": {"lastUpdated": 2},
            }
        ]
    }
    action_plugin._execute_module.side_effect = [
        snapshot_response(before_state),
        {"changed": True, "failed": False},
        snapshot_response(after_state),
        {"changed": True, "failed": False},
        {"changed": False, "failed": False},
    ]

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 5
    assert result["check_mode_query_results"][0]["unchanged"] is True
    assert result["first_run_result"]["changed"] is True


def test_global_check_mode_runs_snapshot_queries_only(
    action_plugin,
):
    action_plugin._play_context.check_mode = True
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]

    state = [{"interfaceName": "Ethernet1/41"}]
    responses = iter(
        [
            snapshot_response(state),
            {"changed": True, "failed": False},
            snapshot_response(state),
        ]
    )
    observed_check_modes = []

    def execute_module(**kwargs):
        del kwargs
        observed_check_modes.append(action_plugin._task.check_mode)
        return next(responses)

    action_plugin._execute_module = Mock(side_effect=execute_module)

    result = run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3
    assert observed_check_modes == [False, True, False]
    assert result["first_run_result"] is None
    assert result["second_run_result"] is None
    assert result["idempotency_attempts"] == 0
    assert result["nd_query_results"] == []
    assert result["check_mode_query_results"][0]["unchanged"] is True
    assert action_plugin._task.check_mode is False


def test_snapshot_queries_require_check_mode(action_plugin):
    action_plugin._task.args["check_mode"] = False
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]

    with pytest.raises(
        AnsibleActionFail,
        match="requires check_mode=true",
    ):
        run_plugin(action_plugin)

    action_plugin._execute_module.assert_not_called()


def test_after_snapshot_runs_before_check_expectation_failure(
    action_plugin,
):
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]
    state = [{"interfaceName": "Ethernet1/41"}]

    action_plugin._execute_module.side_effect = [
        snapshot_response(state),
        {"changed": False, "failed": False},
        snapshot_response(state),
    ]

    with pytest.raises(
        AnsibleActionFail,
        match="Expected check_mode changed=True",
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3
    assert action_plugin._task.check_mode is False


def test_snapshot_runs_after_check_mode_execution_error(
    action_plugin,
):
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]
    state = [{"interfaceName": "Ethernet1/41"}]

    action_plugin._execute_module.side_effect = [
        snapshot_response(state),
        RuntimeError("simulated predictive error"),
        snapshot_response(state),
    ]

    with pytest.raises(
        RuntimeError,
        match="simulated predictive error",
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 3
    assert action_plugin._task.check_mode is False


def test_snapshot_query_failure_stops_before_target(
    action_plugin,
):
    action_plugin._task.args["check_mode_queries"] = [check_mode_query()]
    action_plugin._execute_module.return_value = snapshot_response(
        {},
        status=500,
        failed=True,
        msg="simulated query failure",
    )

    with pytest.raises(
        AnsibleActionFail,
        match="simulated query failure",
    ):
        run_plugin(action_plugin)

    assert action_plugin._execute_module.call_count == 1
    assert action_plugin._task.check_mode is False


def test_jsonpath_values_support_extended_filters(action_plugin):
    controller_state = {
        "current": {
            "interfaces": [
                {
                    "interfaceName": "loopback100",
                    "configData": {
                        "networkOS": {
                            "policy": {
                                "policyType": "loopback",
                            }
                        }
                    },
                },
                {
                    "interfaceName": "loopback101",
                    "configData": {
                        "networkOS": {
                            "policy": {},
                        }
                    },
                },
            ]
        }
    }

    managed_loopback100 = "$.current.interfaces[?(@.interfaceName == 'loopback100' & @.configData.networkOS.policy.policyType == 'loopback')]"
    managed_loopback101 = "$.current.interfaces[?(@.interfaceName == 'loopback101' & @.configData.networkOS.policy.policyType == 'loopback')]"

    assert (
        len(
            action_plugin._jsonpath_values(
                controller_state,
                managed_loopback100,
            )
        )
        == 1
    )
    assert (
        action_plugin._jsonpath_values(
            controller_state,
            managed_loopback101,
        )
        == []
    )


@pytest.mark.parametrize(
    "network_item",
    [
        {
            "network_name": "harness-nd-network-replaced",
            "network_id": 9110002,
            "vlan_id": 3902,
            "layer": "layer2",
            "l2_data": {
                "vlan_name": "harness_nd_network_replaced_vlan",
                "rt_auto": False,
                "fabric_data": {"enable_ir": False},
            },
        },
        {
            "networkName": "harness-nd-network-replaced",
            "networkId": 9110002,
            "vlanId": 3902,
            "layer": "layer2",
            "l2Data": {
                "vlanName": "harness_nd_network_replaced_vlan",
                "rtAuto": False,
                "fabricData": {"enableIr": False},
            },
        },
    ],
)
def test_summarize_network_config_item(action_plugin, network_item):
    assert action_plugin._summarize_config_item(network_item) == {
        "network_name": "harness-nd-network-replaced",
        "network_id": 9110002,
        "vlan_id": 3902,
        "vlan_name": "harness_nd_network_replaced_vlan",
        "is_l2only": None,
        "layer": "layer2",
        "enable_ir": False,
        "rt_auto": False,
        "deploy": None,
        "deploy_type": None,
    }


def test_summarize_gathered_module_result(action_plugin):
    module_result = {
        "changed": False,
        "before": [],
        "after": [],
        "gathered": [
            {
                "network_name": "harness-nd-network-gathered",
                "network_id": 9110003,
                "vlan_id": 3903,
            }
        ],
    }

    assert action_plugin._summarize_module_result(module_result) == {
        "changed": False,
        "failed": False,
        "before_count": 0,
        "before_items": [],
        "after_count": 0,
        "after_items": [],
        "gathered_count": 1,
        "gathered_items": [
            {
                "network_name": "harness-nd-network-gathered",
                "network_id": 9110003,
                "vlan_id": 3903,
                "vlan_name": None,
                "is_l2only": None,
                "layer": None,
                "enable_ir": None,
                "rt_auto": None,
                "deploy": None,
                "deploy_type": None,
            }
        ],
    }


def test_config_diff_paths_reports_nested_changes_without_values(action_plugin):
    before = [
        {
            "network_name": "harness-nd-network-replaced",
            "l2_data": {"rt_auto": True, "fabric_data": {"enable_ir": False}},
        }
    ]
    proposed = [
        {
            "network_name": "harness-nd-network-replaced",
            "l2_data": {"rt_auto": False, "fabric_data": {"enable_ir": False}},
        }
    ]

    assert action_plugin._config_diff_paths(before, proposed) == ["/0/l2_data/rt_auto"]


@pytest.mark.parametrize("phase_name", ["check_mode", "apply"])
def test_phase_changed_infers_change_from_before_after(
    action_plugin,
    phase_name,
):
    action_plugin._harness_state = "merged"
    module_result = {
        "changed": False,
        "failed": False,
        "before": [{"interface_name": "loopback207"}],
        "after": [],
    }

    assert action_plugin._phase_changed(phase_name, module_result) is True


def test_inferred_apply_change_is_reported_by_harness(action_plugin):
    action_plugin._task.args["idempotency"] = False
    action_plugin._task.args["expected"] = {
        "check_mode": {"changed": True, "failed": False},
        "apply": {"changed": True, "failed": False},
    }
    predicted_change = {
        "changed": False,
        "failed": False,
        "before": [{"interface_name": "loopback207"}],
        "after": [],
    }
    action_plugin._execute_module.side_effect = [predicted_change, predicted_change]

    result = run_plugin(action_plugin)

    assert result["changed"] is True
    assert result["check_mode_result"]["changed"] is False
    assert result["first_run_result"]["changed"] is True


def test_proposed_item_counts_only_for_merged_check_mode(action_plugin):
    action_plugin._harness_state = "merged"
    module_result = {
        "changed": False,
        "failed": False,
        "before": [],
        "after": [],
        "proposed": [{"interface_name": "loopback207"}],
    }

    assert action_plugin._phase_changed("check_mode", module_result) is True
    assert action_plugin._phase_changed("apply", module_result) is False

    action_plugin._harness_state = "deleted"
    assert action_plugin._phase_changed("check_mode", module_result) is False


def test_phase_changed_leaves_identical_before_after_unchanged(action_plugin):
    action_plugin._harness_state = "merged"
    module_result = {
        "changed": False,
        "failed": False,
        "before": [{"interface_name": "loopback207"}],
        "after": [{"interface_name": "loopback207"}],
    }

    assert action_plugin._phase_changed("apply", module_result) is False


def test_phase_changed_does_not_reclassify_failed_result(action_plugin):
    action_plugin._harness_state = "merged"
    module_result = {
        "changed": False,
        "failed": True,
        "before": [{"interface_name": "loopback207"}],
        "after": [],
        "proposed": [{"interface_name": "loopback207"}],
    }

    assert action_plugin._phase_changed("check_mode", module_result) is False
