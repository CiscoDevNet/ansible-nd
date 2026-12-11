# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for plugins/modules/nd_manage_vrfs.py.
"""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import json
from unittest.mock import patch

import pytest
from ansible.module_utils import basic as ansible_basic
from ansible_collections.cisco.nd.plugins.modules import nd_manage_vrfs
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.argument_spec import config_actions_spec
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import RESOURCE_CONFIG_ACTIONS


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


def test_vrf_output_masks_controller_secrets_without_modifying_result(monkeypatch, capsys):
    result = {
        "changed": True,
        "gathered": [{"bgp_password": "aabbccdd"}],
        "response": [{"fabricData": {"bgpPassword": 11223344}}],
        "payload": {"vrfTemplateConfig": json.dumps({"bgpPassword": "fedcba98"})},
        "message": "Controller returned password aabbccdd",
    }
    class FakeCoordinator:
        def __init__(self, module):
            pass

        def run(self):
            return result

    args = {"fabric_name": "fab1", "state": "gathered", "config": []}
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    with (
        patch.object(nd_manage_vrfs, "require_pydantic"),
        patch.object(nd_manage_vrfs, "setup_logging"),
        patch.object(nd_manage_vrfs, "VrfWorkflowCoordinator", FakeCoordinator),
        pytest.raises(SystemExit) as exit_info,
    ):
        nd_manage_vrfs.main()

    assert exit_info.value.code == 0
    output = json.loads(capsys.readouterr().out)
    assert output["gathered"][0]["bgp_password"] == "********"
    assert output["response"][0]["fabricData"]["bgpPassword"] == "********"
    assert json.loads(output["payload"]["vrfTemplateConfig"])["bgpPassword"] == "********"
    assert output["message"] == "Controller returned password ********"
    assert result["gathered"][0]["bgp_password"] == "aabbccdd"


def test_vrf_failure_masks_input_password(monkeypatch, capsys):
    class FakeCoordinator:
        def __init__(self, module):
            pass

        def run(self):
            raise nd_manage_vrfs.NDStateMachineError("Failed for aabbccdd")

    args = {
        "fabric_name": "fab1",
        "state": "merged",
        "config": [{"vrf_name": "BLUE", "bgp_password": "aabbccdd", "bgp_passwd_encrypt": "3des"}],
    }
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    with (
        patch.object(nd_manage_vrfs, "require_pydantic"),
        patch.object(nd_manage_vrfs, "setup_logging"),
        patch.object(nd_manage_vrfs, "VrfWorkflowCoordinator", FakeCoordinator),
        pytest.raises(SystemExit) as exit_info,
    ):
        nd_manage_vrfs.main()

    assert exit_info.value.code == 1
    output = capsys.readouterr().out
    assert "aabbccdd" not in output
    assert json.loads(output)["failed"] is True
