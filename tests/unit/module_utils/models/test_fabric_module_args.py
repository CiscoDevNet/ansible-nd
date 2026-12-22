# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Tests for fabric argument handling and secret-aware output."""

import json

import pytest

from ansible.module_utils import basic as ansible_basic
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.module_args import FabricAnsibleModule


@pytest.mark.parametrize("fail", [False, True])
def test_fabric_module_preserves_sparse_config_and_masks_output(monkeypatch, capsys, fail):
    config = {"extra_config": "username alice password 7 inputSecret"}
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": {"config": config}}).encode())
    logs = []
    monkeypatch.setattr(ansible_basic.AnsibleModule, "log", lambda self, msg, **kwargs: logs.append(msg))
    sparse_spec = {"type": "dict", "options": {"extra_config": {"type": "str"}, "enabled": {"type": "bool"}}}
    default_spec = {"type": "dict", "options": {"extra_config": {"type": "str"}, "enabled": {"type": "bool", "default": True}}}

    module = FabricAnsibleModule(argument_spec={"config": default_spec}, sparse_config_spec=sparse_spec)

    assert module.params["config"]["extra_config"] == config["extra_config"]
    assert module.params["config"]["enabled"] is None
    assert "inputSecret" not in str(logs)
    assert "inputSecret" in module.no_log_values
    with pytest.raises(SystemExit):
        if fail:
            module.fail_json(msg="failure inputSecret controllerSecret", data={"discoveryPassword": "controllerSecret"})
        else:
            module.exit_json(msg="success inputSecret controllerSecret", data={"discoveryPassword": "controllerSecret"})

    output = capsys.readouterr().out
    assert "inputSecret" not in output
    assert "controllerSecret" not in output
    assert "********" in output
