# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for plugins/modules/nd_manage_vrfs.py.
"""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import json
from copy import deepcopy
from unittest.mock import patch

import pytest
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.modules import nd_manage_vrfs
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.argument_spec import config_actions_spec
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import RESOURCE_CONFIG_ACTIONS

TEMPLATE_CANARY = "POC-TMPL-CANARY-359"
CUSTOM_CANARY = "zz-custom-359"


def _template_task(state):
    return {
        "fabric_name": "fab1",
        "state": state,
        "config": [
            {
                "vrf_name": "BLUE",
                "vrf_template_name": "CustomTemplate1",
                "vrf_template_config": {"nveId": "1", "bgpPassword": TEMPLATE_CANARY, "customKnob": CUSTOM_CANARY},
            },
            {"vrf_name": "RED", "vrf_template_name": "CustomTemplate1", "vrf_template_config": {"vrfVlanId": "2310"}},
        ],
    }


def _run_main(monkeypatch, args):
    """Run the module wrapper with real argument handling; return the logged invocation, JSON output and coordinator params."""
    monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    if hasattr(basic, "_ANSIBLE_PROFILE"):
        monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
    logged = []
    received = []
    monkeypatch.setattr(basic.AnsibleModule, "log", lambda self, msg, log_args=None: logged.append(msg))

    class FakeCoordinator:
        def __init__(self, module):
            received.append(deepcopy(module.params))

        def run(self):
            return {"changed": False}

    with patch.object(nd_manage_vrfs, "VrfWorkflowCoordinator", FakeCoordinator), pytest.raises(SystemExit):
        nd_manage_vrfs.main()
    return "\n".join(logged), received


def test_nd_manage_vrfs_requires_pydantic_immediately_after_module_creation():
    """
    Verify the module wrapper checks for Pydantic before fabric resolution or
    orchestrator construction.
    """
    events = []

    class FakeAnsibleModule:
        def __init__(self, **kwargs):
            self.params = {
                "fabric_name": "fab1",
                "state": "gathered",
                "config": [],
            }
            self.kwargs = kwargs
            events.append(("AnsibleModule", self))

        def exit_json(self, **kwargs):
            events.append(("exit_json", kwargs))

        def fail_json(self, **kwargs):
            raise AssertionError(f"fail_json called unexpectedly: {kwargs}")

    class FakeCoordinator:
        def __init__(self, module):
            events.append(("VrfWorkflowCoordinator", module))

        def run(self):
            events.append(("run",))
            return {"changed": False}

    def fake_require_pydantic(module):
        events.append(("require_pydantic", module))

    with (
        patch.object(nd_manage_vrfs, "AnsibleModule", FakeAnsibleModule),
        patch.object(nd_manage_vrfs, "_load_params", return_value=None),
        patch.object(nd_manage_vrfs, "require_pydantic", fake_require_pydantic),
        patch.object(nd_manage_vrfs, "VrfWorkflowCoordinator", FakeCoordinator),
    ):
        nd_manage_vrfs.main()

    assert [event[0] for event in events] == [
        "AnsibleModule",
        "require_pydantic",
        "VrfWorkflowCoordinator",
        "run",
        "exit_json",
    ]
    assert events[1][1] is events[2][1]
    assert events[0][1].kwargs["supports_check_mode"] is True
    assert events[0][1].kwargs["argument_spec"]["config_actions"] == config_actions_spec(RESOURCE_CONFIG_ACTIONS)["config_actions"]
    assert "deploy_type" not in events[0][1].kwargs["argument_spec"]["config"]["options"]


def test_template_credentials_are_masked_in_invocation_and_output_but_reach_the_coordinator(monkeypatch, capsys):
    logged, received = _run_main(monkeypatch, _template_task("merged"))
    output = capsys.readouterr().out

    for text in (logged, output):
        assert TEMPLATE_CANARY not in text
        assert CUSTOM_CANARY not in text
    invocation = json.loads(output)["invocation"]["module_args"]["config"]
    assert invocation[0]["vrf_template_config"]["nveId"] == "1"
    assert invocation[1]["vrf_template_config"] == {"vrfVlanId": "2310"}
    assert received[0]["config"][0]["vrf_template_config"] == {"nveId": "1", "bgpPassword": TEMPLATE_CANARY, "customKnob": CUSTOM_CANARY}
    assert received[0]["config"][1]["vrf_template_config"] == {"vrfVlanId": "2310"}


def test_template_credentials_are_masked_when_argument_validation_fails(monkeypatch, capsys):
    logged, received = _run_main(monkeypatch, _template_task("merge"))
    output = capsys.readouterr().out

    result = json.loads(output)
    assert result["failed"] is True
    assert "merge" in result["msg"]
    assert not received
    for text in (logged, output):
        assert TEMPLATE_CANARY not in text
        assert CUSTOM_CANARY not in text
    assert result["invocation"]["module_args"]["config"][0]["vrf_template_config"]["nveId"] == "1"
