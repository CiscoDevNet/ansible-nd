# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `nd_interface_ethernet_trunk_host` module-level helpers.

Covers `validate_interface_names`, `validate_within_item_duplicates`, `validate_across_item_duplicates`, and the
integrated `expand_config` flatten step. Live ND interaction is exercised by the integration target.
"""

# pylint: disable=invalid-name
# pylint: disable=line-too-long

from __future__ import absolute_import, division, print_function

import json
from typing import Any

import pytest
from ansible.module_utils import basic as ansible_basic
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import validate_gathered_filters
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_trunk_host_interface import (
    EthernetTrunkHostInterfaceModel,
)
from ansible_collections.cisco.nd.plugins.modules import nd_interface_ethernet_trunk_host
from ansible_collections.cisco.nd.plugins.modules.nd_interface_ethernet_trunk_host import (
    expand_config,
    expand_gathered_filters,
    validate_across_item_duplicates,
    validate_interface_names,
    validate_within_item_duplicates,
)

# --- validate_within_item_duplicates ---


def test_validate_within_item_duplicates_00000_no_duplicates():
    """
    # Summary

    Verify that distinct interface names within a single item produce no error.

    ## Test

    - Single item with two distinct interface names is accepted

    ## Classes and Methods

    - validate_within_item_duplicates()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "Ethernet1/2"]}]
    validate_within_item_duplicates(config)


def test_validate_within_item_duplicates_00100_exact_duplicate_raises():
    """
    # Summary

    Verify that the same interface name listed twice in one item raises ValueError with the
    offending name, switch, and item index in the message.

    ## Test

    - Single item with duplicate interface names raises ValueError

    ## Classes and Methods

    - validate_within_item_duplicates()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "Ethernet1/1"]}]
    with pytest.raises(ValueError, match=r"Duplicate interface 'Ethernet1/1' in interface_names for switch '1.1.1.1' \(config item 0\)"):
        validate_within_item_duplicates(config)


def test_validate_within_item_duplicates_00101_case_insensitive_raises():
    """
    # Summary

    Verify duplicate detection is case-insensitive within a single item.

    ## Test

    - Single item with `Ethernet1/1` and `ethernet1/1` raises ValueError

    ## Classes and Methods

    - validate_within_item_duplicates()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "ethernet1/1"]}]
    with pytest.raises(ValueError, match=r"Duplicate interface 'ethernet1/1'"):
        validate_within_item_duplicates(config)


def test_validate_within_item_duplicates_00102_reports_correct_item_index():
    """
    # Summary

    Verify the error identifies the offending item index (not 0) when the duplicate occurs in a
    later config item.

    ## Test

    - Two clean items followed by a third item with a duplicate raises with index 2

    ## Classes and Methods

    - validate_within_item_duplicates()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "2.2.2.2", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "3.3.3.3", "interface_names": ["Ethernet1/5", "Ethernet1/5"]},
    ]
    with pytest.raises(ValueError, match=r"\(config item 2\)"):
        validate_within_item_duplicates(config)


# --- validate_across_item_duplicates ---


def test_validate_across_item_duplicates_00000_no_duplicates():
    """
    # Summary

    Verify that distinct `(switch_ip, interface_name)` pairs across items produce no error.

    ## Test

    - Multiple items with no overlapping pairs are accepted

    ## Classes and Methods

    - validate_across_item_duplicates()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "Ethernet1/2"]},
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/3"]},
        {"switch_ip": "2.2.2.2", "interface_names": ["Ethernet1/1"]},
    ]
    validate_across_item_duplicates(config)


def test_validate_across_item_duplicates_00100_duplicate_pair_raises_with_both_indices():
    """
    # Summary

    Verify that the same `(switch_ip, interface_name)` pair appearing in two items raises ValueError
    with both offending item indices in the message.

    ## Test

    - Pair `(1.1.1.1, Ethernet1/1)` appears in items 0 and 2 raises ValueError naming both indices

    ## Classes and Methods

    - validate_across_item_duplicates()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "2.2.2.2", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
    ]
    with pytest.raises(ValueError, match=r"Interface 'Ethernet1/1' on switch '1.1.1.1' is specified in multiple config items \(0 and 2\)"):
        validate_across_item_duplicates(config)


def test_validate_across_item_duplicates_00101_case_insensitive():
    """
    # Summary

    Verify across-item duplicate detection is case-insensitive.

    ## Test

    - Item 0 lists `Ethernet1/1`, Item 1 lists `ethernet1/1` on the same switch raises ValueError

    ## Classes and Methods

    - validate_across_item_duplicates()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "1.1.1.1", "interface_names": ["ethernet1/1"]},
    ]
    with pytest.raises(ValueError, match=r"\(0 and 1\)"):
        validate_across_item_duplicates(config)


def test_validate_across_item_duplicates_00102_same_interface_different_switches_ok():
    """
    # Summary

    Verify the same interface name on different switches is not a duplicate.

    ## Test

    - `Ethernet1/1` on switch A and `Ethernet1/1` on switch B in separate items is accepted

    ## Classes and Methods

    - validate_across_item_duplicates()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "2.2.2.2", "interface_names": ["Ethernet1/1"]},
    ]
    validate_across_item_duplicates(config)


# --- expand_config ---


def test_expand_config_00000_flattens_to_one_record_per_interface():
    """
    # Summary

    Verify `expand_config` produces one flat record per interface name, sharing `switch_ip` and
    `config_data` from the source group.

    ## Test

    - Two interfaces in one item produce two flat records with `interface_name` set

    ## Classes and Methods

    - expand_config()
    """
    config = [
        {
            "switch_ip": "1.1.1.1",
            "interface_names": ["Ethernet1/1", "Ethernet1/2"],
            "config_data": {"network_os": {"policy": {"native_vlan": 100}}},
        }
    ]
    result = expand_config(config)
    assert len(result) == 2
    assert {item["interface_name"] for item in result} == {"Ethernet1/1", "Ethernet1/2"}
    assert all(item["switch_ip"] == "1.1.1.1" for item in result)
    assert all("interface_names" not in item for item in result)
    assert all(item["config_data"]["network_os"]["policy"]["native_vlan"] == 100 for item in result)


def test_expand_config_00001_split_configs_on_same_switch():
    """
    # Summary

    Verify `expand_config` correctly handles two items on the same switch with different configs,
    producing distinct flat records that preserve each item's `config_data`.

    ## Test

    - Two items, same switch, different `native_vlan` produces records that retain each VLAN

    ## Classes and Methods

    - expand_config()
    """
    config = [
        {
            "switch_ip": "1.1.1.1",
            "interface_names": ["Ethernet1/1"],
            "config_data": {"network_os": {"policy": {"native_vlan": 100}}},
        },
        {
            "switch_ip": "1.1.1.1",
            "interface_names": ["Ethernet1/2"],
            "config_data": {"network_os": {"policy": {"native_vlan": 200}}},
        },
    ]
    result = expand_config(config)
    assert len(result) == 2
    by_name = {item["interface_name"]: item for item in result}
    assert by_name["Ethernet1/1"]["config_data"]["network_os"]["policy"]["native_vlan"] == 100
    assert by_name["Ethernet1/2"]["config_data"]["network_os"]["policy"]["native_vlan"] == 200


def test_expand_config_00100_within_item_duplicate_raises():
    """
    # Summary

    Verify `expand_config` raises ValueError when a within-item duplicate is detected.

    ## Test

    - Single item with duplicate interface names raises before flattening

    ## Classes and Methods

    - expand_config()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "Ethernet1/1"]}]
    with pytest.raises(ValueError, match=r"Duplicate interface 'Ethernet1/1'"):
        expand_config(config)


def test_expand_config_00101_across_item_duplicate_raises():
    """
    # Summary

    Verify `expand_config` raises ValueError when an across-item duplicate is detected.

    ## Test

    - Two items sharing `(switch_ip, interface_name)` raises before flattening

    ## Classes and Methods

    - expand_config()
    """
    config = [
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
        {"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1"]},
    ]
    with pytest.raises(ValueError, match=r"is specified in multiple config items"):
        expand_config(config)


@pytest.mark.parametrize(
    "invalid_item,expected_match",
    [
        (
            {"interface_names": ["Ethernet1/1"]},
            r"switch_ip is required.*config item 0",
        ),
        (
            {"switch_ip": "", "interface_names": ["Ethernet1/1"]},
            r"switch_ip is required.*config item 0",
        ),
        (
            {"switch_ip": "   ", "interface_names": ["Ethernet1/1"]},
            r"switch_ip is required.*config item 0",
        ),
        (
            {"switch_ip": "1.1.1.1"},
            r"interface_names is required.*config item 0",
        ),
        (
            {"switch_ip": "1.1.1.1", "interface_names": None},
            r"interface_names is required.*config item 0",
        ),
        (
            {"switch_ip": "1.1.1.1", "interface_names": []},
            r"interface_names is required.*config item 0",
        ),
    ],
    ids=[
        "missing_switch_ip",
        "empty_switch_ip",
        "whitespace_switch_ip",
        "missing_interface_names",
        "null_interface_names",
        "empty_interface_names",
    ],
)
def test_expand_config_00103_rejects_missing_or_empty_write_identifiers(
    invalid_item,
    expected_match,
):
    """
    Verify every supplied write-state config item identifies a non-empty switch and at least one
    interface. This prevents malformed items from expanding to an empty proposed configuration.
    """
    with pytest.raises(ValueError, match=expected_match):
        expand_config([invalid_item])


def test_expand_config_00200_empty_input_returns_empty_list():
    """
    # Summary

    Verify `expand_config` returns an empty list when given an empty config list.

    ## Test

    - Empty input produces empty output

    ## Classes and Methods

    - expand_config()
    """
    assert expand_config([]) == []


# --- validate_interface_names ---


def test_validate_interface_names_00000_all_strings():
    """
    # Summary

    Verify `validate_interface_names` accepts a list of well-formed non-empty strings without raising.

    ## Test

    - Every entry is a non-empty string -> no error

    ## Classes and Methods

    - validate_interface_names()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", "Ethernet1/2"]}]
    validate_interface_names(config)


@pytest.mark.parametrize(
    "interface_names,offender,expected_match",
    [
        ([None], "null", r"interface_names\[0\] for switch '1.1.1.1' \(config item 0\) is null"),
        (["Ethernet1/1", None], "null", r"interface_names\[1\] for switch '1.1.1.1' \(config item 0\) is null"),
        ([""], "empty", r"interface_names\[0\] for switch '1.1.1.1' \(config item 0\) is empty"),
        (["   "], "whitespace_only", r"interface_names\[0\] for switch '1.1.1.1' \(config item 0\) is empty"),
        (["Ethernet1/1", ""], "empty", r"interface_names\[1\] for switch '1.1.1.1' \(config item 0\) is empty"),
        ([5], "non_string", r"interface_names\[0\] for switch '1.1.1.1' \(config item 0\) is not a string \(got int\)"),
        (["Ethernet1/1", 5], "non_string", r"interface_names\[1\] for switch '1.1.1.1' \(config item 0\) is not a string \(got int\)"),
    ],
    ids=["null_only", "null_after_valid", "empty_only", "whitespace_only", "empty_after_valid", "non_string_only", "non_string_after_valid"],
)
def test_validate_interface_names_00100_rejects_null_empty_or_non_string(interface_names, offender, expected_match):
    """
    # Summary

    Verify `validate_interface_names` raises `ValueError` for any `None`, empty-string, or non-string entry,
    naming the offending index and switch so the user can locate it in their playbook.

    ## Test

    - A null, empty-string, or non-string entry raises ValueError before the duplicate-check or expansion paths run

    ## Classes and Methods

    - validate_interface_names()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": interface_names}]
    with pytest.raises(ValueError, match=expected_match):
        validate_interface_names(config)


@pytest.mark.parametrize(
    "config",
    [
        [{"switch_ip": "1.1.1.1"}],
        [
            {
                "config_data": {
                    "network_os": {
                        "policy": {
                            "admin_state": True,
                        }
                    }
                }
            }
        ],
    ],
    ids=["switch_only", "policy_only"],
)
def test_expand_gathered_filters_00000_allows_partial_filters(config):
    """
    Verify write-state identifier validation does not leak into gathered-filter expansion.
    Gathered filters may omit interface_names or both resource identifiers.
    """
    assert expand_gathered_filters(config) == config


def test_validate_interface_names_00101_null_list_is_rejected():
    """
    # Summary

    Verify a whole-list `interface_names: ~` is rejected rather than becoming an
    authoritative empty list.

    ## Test

    - `interface_names: None` -> ValueError

    ## Classes and Methods

    - validate_interface_names()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": None}]
    with pytest.raises(ValueError, match="interface_names.*must be a list"):
        validate_interface_names(config)


def test_expand_config_00102_null_entry_raises_value_error_via_expand():
    """
    # Summary

    Verify `expand_config` surfaces the null-entry case as `ValueError` (not `AttributeError`) so the
    surrounding `except ValueError` in `main()` produces a friendly fail_json instead of a traceback.

    ## Test

    - `interface_names: [Ethernet1/1, null]` raises ValueError naming the null entry

    ## Classes and Methods

    - expand_config()
    - validate_interface_names()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": ["Ethernet1/1", None]}]
    with pytest.raises(ValueError, match=r"interface_names\[1\].*is null"):
        expand_config(config)


@pytest.mark.parametrize("invalid_name", [None, "", "   ", 5], ids=["null", "empty", "whitespace_only", "non_string"])
def test_expand_gathered_filters_00100_rejects_invalid_interface_names(invalid_name):
    """
    # Summary

    Verify gathered-filter expansion rejects invalid interface names before the state machine and
    controller-query paths are entered.

    ## Test

    - A null, empty, or non-string gathered interface name raises ValueError

    ## Classes and Methods

    - expand_gathered_filters()
    - validate_interface_names()
    """
    config = [{"switch_ip": "1.1.1.1", "interface_names": [invalid_name]}]
    with pytest.raises(ValueError, match=r"interface_names\[0\]"):
        expand_gathered_filters(config)


class _GatheredStateMachineReached(BaseException):
    """Signal that gathered preprocessing completed and reached the state machine."""

    def __init__(self, params: dict[str, Any], check_mode: bool) -> None:
        super().__init__()
        self.params = params
        self.check_mode = check_mode


class _GatheredModuleFailed(BaseException):
    """Capture module.fail_json output during gathered preprocessing."""

    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__()
        self.result = result


def _set_gathered_module_args(
    monkeypatch: pytest.MonkeyPatch,
    module_args: dict[str, Any],
) -> None:
    """Expose raw arguments to the real AnsibleModule parser."""
    payload = json.dumps({"ANSIBLE_MODULE_ARGS": module_args}).encode("utf-8")
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", payload)
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_PROFILE", "legacy", raising=False)


def _capture_gathered_state_machine(*, module, model_orchestrator) -> None:
    """Stop after gathered preprocessing and capture the parsed module parameters."""
    del model_orchestrator
    raise _GatheredStateMachineReached(module.params, module.check_mode)


def _raise_gathered_module_failed(_module, **kwargs: Any) -> None:
    """Replace fail_json so tests can inspect the failure."""
    raise _GatheredModuleFailed(kwargs)


@pytest.mark.parametrize(
    "config",
    [
        [{"switch_ip": "1.1.1.1"}],
        [
            {
                "config_data": {
                    "network_os": {
                        "policy": {
                            "admin_state": True,
                        }
                    }
                }
            }
        ],
    ],
    ids=["switch_only", "policy_only"],
)
@pytest.mark.parametrize(
    "check_mode",
    [False, True],
    ids=["normal_mode", "check_mode"],
)
def test_gathered_entrypoint_00200_allows_omitted_interface_names(
    monkeypatch: pytest.MonkeyPatch,
    config: list[dict[str, Any]],
    check_mode: bool,
) -> None:
    """
    Verify the real Ansible parser may inject interface_names=None for an omitted
    option without turning it into an explicitly invalid gathered filter.
    """
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "require_pydantic", lambda _module: None)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "setup_logging", lambda _module: None)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "NDStateMachine", _capture_gathered_state_machine)

    _set_gathered_module_args(
        monkeypatch,
        {
            "fabric_name": "fabric-1",
            "state": "gathered",
            "config": config,
            "_ansible_check_mode": check_mode,
        },
    )

    with pytest.raises(_GatheredStateMachineReached) as exc_info:
        nd_interface_ethernet_trunk_host.main()

    parsed_config = exc_info.value.params["config"]

    assert exc_info.value.check_mode is check_mode
    assert len(parsed_config) == 1
    assert "interface_names" not in parsed_config[0]

    if "switch_ip" in config[0]:
        assert parsed_config[0]["switch_ip"] == "1.1.1.1"
    else:
        policy = parsed_config[0]["config_data"]["network_os"]["policy"]
        assert policy["admin_state"] is True


@pytest.mark.parametrize(
    "check_mode",
    [False, True],
    ids=["normal_mode", "check_mode"],
)
def test_gathered_entrypoint_00201_rejects_explicit_null_interface_names(
    monkeypatch: pytest.MonkeyPatch,
    check_mode: bool,
) -> None:
    """Verify explicitly supplied interface_names=None remains invalid."""
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "require_pydantic", lambda _module: None)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "setup_logging", lambda _module: None)
    monkeypatch.setattr(
        nd_interface_ethernet_trunk_host.AnsibleModule,
        "fail_json",
        _raise_gathered_module_failed,
    )

    _set_gathered_module_args(
        monkeypatch,
        {
            "fabric_name": "fabric-1",
            "state": "gathered",
            "config": [
                {
                    "switch_ip": "1.1.1.1",
                    "interface_names": None,
                }
            ],
            "_ansible_check_mode": check_mode,
        },
    )

    with pytest.raises(_GatheredModuleFailed) as exc_info:
        nd_interface_ethernet_trunk_host.main()

    message = exc_info.value.result["msg"]

    assert "Gathered filter error" in message
    assert "interface_names" in message
    assert "must be a list" in message


def test_gathered_policy_filter_00300_does_not_inject_network_os_type():
    """Verify an omitted write-state discriminator does not become a gathered criterion."""
    validator = ArgumentSpecValidator(EthernetTrunkHostInterfaceModel.get_argument_spec())
    result = validator.validate(
        {
            "fabric_name": "fabric-1",
            "state": "gathered",
            "config": [{"config_data": {"network_os": {"policy": {"admin_state": True}}}}],
        }
    )

    assert result.error_messages == []
    network_os = result.validated_parameters["config"][0]["config_data"]["network_os"]
    assert network_os["network_os_type"] is None
    validate_gathered_filters(
        filters=result.validated_parameters["config"],
        normalize_filter=EthernetTrunkHostInterfaceModel.normalize_gathered_filter,
        supported_properties=EthernetTrunkHostInterfaceModel.gathered_filter_properties,
    )


def test_gathered_policy_filter_00310_rejects_explicit_network_os_type():
    """Verify an explicit discriminator remains outside the gathered-property allowlist."""
    validator = ArgumentSpecValidator(EthernetTrunkHostInterfaceModel.get_argument_spec())
    result = validator.validate(
        {
            "fabric_name": "fabric-1",
            "state": "gathered",
            "config": [{"config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"admin_state": True}}}}],
        }
    )

    with pytest.raises(ValueError, match="config_data.network_os.network_os_type"):
        validate_gathered_filters(
            filters=result.validated_parameters["config"],
            normalize_filter=EthernetTrunkHostInterfaceModel.normalize_gathered_filter,
            supported_properties=EthernetTrunkHostInterfaceModel.gathered_filter_properties,
        )


class _RoleDefaultsModuleExited(BaseException):
    """Signal that main() reached exit_json."""


@pytest.mark.parametrize("state", ["replaced", "overridden", "merged"])
def test_role_defaults_entrypoint_00300_hook_runs_before_manage_state(monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    """
    # Summary

    Verify `main()` hands the proposed items and the task state to the orchestrator's role-default hook before any state is managed
    (issue #731).

    ## Test

    - `main()` runs with a stand-in state machine whose orchestrator records its calls
    - `apply_role_defaults` is called once, with the state machine's proposed items and the task's state
    - It is called before `manage_state`

    ## Classes and Methods

    - nd_interface_ethernet_trunk_host.main()
    - EthernetTrunkHostInterfaceOrchestrator.apply_role_defaults
    """
    calls: list[tuple[Any, ...]] = []
    proposed = object()
    orchestrator = nd_interface_ethernet_trunk_host.EthernetTrunkHostInterfaceOrchestrator.model_construct()
    orchestrator_class = type(orchestrator)
    monkeypatch.setattr(orchestrator_class, "apply_role_defaults", lambda self, items, task_state: calls.append(("apply_role_defaults", items, task_state)))
    monkeypatch.setattr(orchestrator_class, "apply_config_actions", lambda self, params: False)
    monkeypatch.setattr(orchestrator_class, "remove_pending", lambda self: calls.append(("remove_pending",)))
    monkeypatch.setattr(orchestrator_class, "deploy_pending", lambda self: calls.append(("deploy_pending",)))

    class _Output:
        @staticmethod
        def format() -> dict[str, Any]:
            return {}

    class _StateMachine:
        def __init__(self, *, module, model_orchestrator) -> None:
            del module, model_orchestrator
            self.model_orchestrator = orchestrator
            self.proposed = proposed
            self.output = _Output()

        @staticmethod
        def manage_state() -> None:
            calls.append(("manage_state",))

    def _exit(_module, **kwargs: Any) -> None:
        raise _RoleDefaultsModuleExited()

    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "require_pydantic", lambda _module: None)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "setup_logging", lambda _module: None)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host, "NDStateMachine", _StateMachine)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host.AnsibleModule, "exit_json", _exit)
    monkeypatch.setattr(nd_interface_ethernet_trunk_host.AnsibleModule, "fail_json", _raise_gathered_module_failed)
    _set_gathered_module_args(
        monkeypatch,
        {"fabric_name": "fabric-1", "state": state, "config": [{"switch_ip": "192.0.2.10", "interface_names": ["Ethernet1/1"]}]},
    )

    with pytest.raises(_RoleDefaultsModuleExited):
        nd_interface_ethernet_trunk_host.main()

    names = [call[0] for call in calls]
    assert names.count("apply_role_defaults") == 1
    assert calls[names.index("apply_role_defaults")] == ("apply_role_defaults", proposed, state)
    assert names.index("apply_role_defaults") < names.index("manage_state")
