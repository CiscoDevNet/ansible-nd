# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
# Summary

Unit tests for config_actions.parser.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from ansible import template as ansible_template
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar

from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import FABRIC_CONFIG_ACTIONS, RESOURCE_CONFIG_ACTIONS, SWITCH_CONFIG_ACTIONS


def _load_trusted_integration_yaml(loader: DataLoader, path: Path) -> list[dict]:
    """Load repository-owned integration YAML with template trust preserved."""
    trust = getattr(ansible_template, "trust_as_template", lambda value: value)
    return loader.load(trust(path.read_text(encoding="utf-8")), file_name=str(path))


def test_config_actions_parser_00000() -> None:
    """
    # Summary

    Verify omitted config_actions applies policy defaults.

    ## Raises

    None
    """
    actions = parse_config_actions(params={}, raw_args={}, policy=RESOURCE_CONFIG_ACTIONS)
    assert actions.provided is False
    assert actions.deploy is True
    assert actions.type == "resource"
    assert actions.save is False


def test_config_actions_parser_00010() -> None:
    """
    # Summary

    Verify explicit empty config_actions is rejected before defaults are applied.

    ## Raises

    None
    """
    with pytest.raises(ValueError, match="config_actions cannot be empty"):
        parse_config_actions(params={"config_actions": {"deploy": True, "type": "switch"}}, raw_args={"config_actions": {}}, policy=RESOURCE_CONFIG_ACTIONS)


def test_config_actions_parser_00020() -> None:
    """
    # Summary

    Verify explicit false values are preserved.

    ## Raises

    None
    """
    actions = parse_config_actions(
        params={"config_actions": {"deploy": False, "type": "resource"}},
        raw_args={"config_actions": {"deploy": False, "type": "resource"}},
        policy=RESOURCE_CONFIG_ACTIONS,
    )
    assert actions.provided is True
    assert actions.deploy is False
    assert actions.type == "resource"
    assert actions.explicit_options == frozenset({"deploy", "type"})


def test_config_actions_parser_00030() -> None:
    """
    # Summary

    Verify resource deploy is accepted only in resource mode.

    ## Raises

    None
    """
    params = {
        "config_actions": {"deploy": True, "type": "resource"},
        "config": [{"name": "BLUE"}, {"name": "GREEN", "deploy": False}],
    }
    raw_args = {
        "config_actions": {"deploy": True, "type": "resource"},
        "config": [{"name": "BLUE"}, {"name": "GREEN", "deploy": False}],
    }
    actions = parse_config_actions(params=params, raw_args=raw_args, policy=RESOURCE_CONFIG_ACTIONS)
    assert actions.resource_deploy_provided is True
    assert actions.resource_deploy_indexes == (1,)
    assert actions.resource_deploy_enabled(0) is True
    assert actions.resource_deploy_enabled(1) is False


def test_config_actions_parser_00040() -> None:
    """
    # Summary

    Verify item deploy is rejected when config_actions.type is switch.

    ## Raises

    None
    """
    params = {
        "config_actions": {"deploy": True, "type": "switch"},
        "config": [{"name": "BLUE", "deploy": False}],
    }
    raw_args = {
        "config_actions": {"deploy": True, "type": "switch"},
        "config": [{"name": "BLUE", "deploy": False}],
    }
    with pytest.raises(ValueError, match="allowed only when config_actions.type='resource'"):
        parse_config_actions(params=params, raw_args=raw_args, policy=RESOURCE_CONFIG_ACTIONS)


def test_config_actions_parser_00050() -> None:
    """
    # Summary

    Verify deploy requiring save is enforced by policy.

    ## Raises

    None
    """
    with pytest.raises(ValueError, match="deploy=true requires config_actions.save=true"):
        parse_config_actions(
            params={"config_actions": {"save": False, "deploy": True, "type": "switch"}},
            raw_args={"config_actions": {"save": False, "deploy": True, "type": "switch"}},
            policy=FABRIC_CONFIG_ACTIONS,
        )


def test_config_actions_parser_00060() -> None:
    """
    # Summary

    Verify omitted write actions are disabled in gathered state.

    ## Raises

    None
    """
    actions = parse_config_actions(params={}, raw_args={}, policy=RESOURCE_CONFIG_ACTIONS, state="gathered")
    assert actions.save is False
    assert actions.deploy is False
    assert actions.type == "resource"


def test_config_actions_parser_00070() -> None:
    """
    # Summary

    Verify explicitly enabled write actions are rejected in gathered state.

    ## Raises

    None
    """
    with pytest.raises(ValueError, match="not allowed for state='gathered'"):
        parse_config_actions(
            params={"config_actions": {"deploy": True, "type": "switch"}},
            raw_args={"config_actions": {"deploy": True}},
            policy=RESOURCE_CONFIG_ACTIONS,
            state="gathered",
        )


def test_config_actions_parser_00080() -> None:
    """
    # Summary

    Verify type-only config_actions cannot inherit write defaults in gathered state.

    ## Raises

    None
    """
    actions = parse_config_actions(
        params={"config_actions": {"save": True, "deploy": True, "type": "switch"}},
        raw_args={"config_actions": {"type": "switch"}},
        policy=SWITCH_CONFIG_ACTIONS,
        state="gathered",
    )
    assert actions.provided is True
    assert actions.explicit_options == frozenset({"type"})
    assert actions.save is False
    assert actions.deploy is False
    assert actions.type == "switch"


def test_config_actions_parser_00090() -> None:
    """
    # Summary

    Verify item-level deploy is rejected in gathered state.

    ## Raises

    None
    """
    params = {
        "config_actions": {"deploy": True, "type": "resource"},
        "config": [{"name": "BLUE", "deploy": True}],
    }
    raw_args = {
        "config_actions": {"type": "resource"},
        "config": [{"name": "BLUE", "deploy": True}],
    }
    with pytest.raises(ValueError, match=r"config\[\]\.deploy is not allowed for state='gathered'"):
        parse_config_actions(params=params, raw_args=raw_args, policy=RESOURCE_CONFIG_ACTIONS, state="gathered")


def test_config_actions_parser_00091() -> None:
    """
    # Summary

    Verify the integration harness produces name-only gathered selectors.

    ## Test

    - Load the actual standalone merged Network integration input.
    - Render the gathered config through the expression used by
      `conf_prep_tasks.yaml`.
    - Include an attachment-level deployment control in the prepared input.
    - Verify the rendered gathered input contains only Network names.
    - Pass the rendered input through gathered-state entry validation.

    ## Raises

    None
    """
    repository_root = Path(__file__).resolve().parents[4]
    integration_root = repository_root / "tests" / "integration" / "targets" / "nd_manage_networks"
    loader = DataLoader()

    merged_tasks = _load_trusted_integration_yaml(loader, integration_root / "tests" / "standalone" / "merged.yaml")
    prepared_network_config = next(
        task["ansible.builtin.set_fact"]["nd_network_merged_config"]
        for task in merged_tasks
        if "nd_network_merged_config" in task.get("ansible.builtin.set_fact", {})
    )
    assert any(item.get("deploy") is False for item in prepared_network_config)

    prep_tasks = _load_trusted_integration_yaml(loader, integration_root / "tasks" / "conf_prep_tasks.yaml")
    prep_facts = next(task["ansible.builtin.set_fact"] for task in prep_tasks if "ansible.builtin.set_fact" in task)
    gathered_expression = next(value for key, value in prep_facts.items() if "_gathered_conf" in key)
    integration_variables = {
        "prepared_network_config": prepared_network_config,
        "nd_network_base_id": 30000,
        "nd_network_base_vlan": 100,
        "nd_network_attach_block": [
            {
                "ip_address": "192.0.2.10",
                "vlan_id": 101,
                "interfaces": [{"mode": "access", "interface_range": "Ethernet1/1"}],
                "deploy": False,
            }
        ],
        "nd_network_l3_vrf_name": "TEST_VRF",
    }
    rendered_prepared_config = Templar(loader=loader, variables=integration_variables).template(prepared_network_config)
    assert all(isinstance(item, dict) for item in rendered_prepared_config)
    rendered_attachments = [attachment for item in rendered_prepared_config for attachment in item.get("attach", [])]
    assert all(isinstance(attachment, dict) for attachment in rendered_attachments)
    assert any(attachment.get("deploy") is False for attachment in rendered_attachments)

    gathered_config = Templar(loader=loader, variables=integration_variables).template(gathered_expression)

    assert gathered_config == [{"network_name": item["network_name"]} for item in rendered_prepared_config]
    actions = parse_config_actions(
        params={"config": gathered_config},
        raw_args={"config": gathered_config},
        policy=RESOURCE_CONFIG_ACTIONS,
        state="gathered",
    )
    assert actions.resource_deploy_provided is False
