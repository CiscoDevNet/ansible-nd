# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Deeksha Pandey (@deekpand) <deekpand@cisco.com>


"""Unit tests for generic gathered-state local and Lucene filtering."""

from __future__ import annotations

import json

import pytest
from ansible.module_utils import basic as ansible_basic

from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import (
    GatheredLuceneSpec,
    build_lucene_expressions,
    filter_gathered_response,
    format_lucene_value,
    validate_gathered_filters,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import LoopbackInterfaceModel
from ansible_collections.cisco.nd.plugins.modules import (
    nd_manage_community_list,
    nd_manage_extended_community_list,
    nd_manage_prefix_list,
)


def _response(
    switch_ip: str = "192.0.2.10",
    interface_name: str = "loopback101",
    admin_state: bool = True,
    description: str = "primary loopback",
) -> dict:
    return {
        "switchIp": switch_ip,
        "interfaceName": interface_name,
        "interfaceType": "loopback",
        "configData": {
            "mode": "managed",
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {
                    "adminState": admin_state,
                    "ip": "10.101.0.1/32",
                    "description": description,
                    "policyType": "loopback",
                },
            },
        },
    }


def _filter(responses, filters):
    """Apply gathered filters and return matched models."""
    return filter_gathered_response(
        response_data=responses,
        filters=filters,
        model_class=LoopbackInterfaceModel,
        normalize_filter=LoopbackInterfaceModel.normalize_gathered_filter,
    )


def _lucene_spec() -> GatheredLuceneSpec:
    return GatheredLuceneSpec(
        base_terms=(
            ("interfaceType", "loopback"),
            ("policyType", "loopback"),
        ),
        field_map={
            ("interface_name",): "interfaceName",
        },
    )


def test_lucene_without_filters_returns_base_expression():
    assert build_lucene_expressions([], _lucene_spec()) == ["interfaceType:loopback AND policyType:loopback"]


def test_lucene_supported_fields_are_combined_with_and():
    assert build_lucene_expressions(
        [{"interface_name": "loopback101"}],
        _lucene_spec(),
    ) == ["interfaceType:loopback AND policyType:loopback AND interfaceName:loopback101"]


def test_lucene_multiple_items_remain_separate_expressions():
    assert build_lucene_expressions(
        [
            {"interface_name": "loopback101"},
            {"interface_name": "loopback102"},
        ],
        _lucene_spec(),
    ) == [
        "interfaceType:loopback AND policyType:loopback AND interfaceName:loopback101",
        "interfaceType:loopback AND policyType:loopback AND interfaceName:loopback102",
    ]


def test_lucene_unmapped_fields_fall_back_to_base_and_deduplicate():
    assert build_lucene_expressions(
        [
            {"config_data": {"network_os": {"policy": {"description": "first"}}}},
            {"config_data": {"network_os": {"policy": {"description": "second"}}}},
        ],
        _lucene_spec(),
    ) == ["interfaceType:loopback AND policyType:loopback"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (True, "true"),
        (False, "false"),
        (0, "0"),
        ("loopback101", "loopback101"),
        ("nx-os", '"nx-os"'),
        ('contains "quotes"', '"contains \\"quotes\\""'),
    ],
)
def test_format_lucene_value(value, expected):
    assert format_lucene_value(value) == expected


def test_no_filters_returns_all_responses():
    responses = [_response(), _response(), _response(interface_name="loopback102")]
    result = _filter(responses, [])
    assert len(result) == 2
    assert result[0].interface_name == "loopback101"
    assert result[1].interface_name == "loopback102"


def test_one_filter_item_uses_and_semantics_and_normalizes_name():
    responses = [
        _response(),
        _response(switch_ip="192.0.2.11"),
        _response(interface_name="loopback102"),
    ]

    result = _filter(
        responses,
        [{"switch_ip": "192.0.2.10", "interface_name": "Loopback101"}],
    )

    assert len(result) == 1
    assert result[0].switch_ip == "192.0.2.10"
    assert result[0].interface_name == "loopback101"


def test_ansible_injected_null_values_do_not_become_criteria():
    responses = [_response(), _response(interface_name="loopback102")]

    result = _filter(
        responses,
        [{"switch_ip": None, "interface_name": "Loopback101"}],
    )

    assert len(result) == 1
    assert result[0].interface_name == "loopback101"


def test_multiple_filter_items_use_or_semantics():
    responses = [
        _response(),
        _response(interface_name="loopback102"),
        _response(interface_name="loopback103"),
    ]

    result = _filter(
        responses,
        [{"interface_name": "loopback101"}, {"interface_name": "loopback102"}],
    )

    assert len(result) == 2
    assert result[0].interface_name == "loopback101"
    assert result[1].interface_name == "loopback102"


def test_nested_false_value_is_an_active_filter():
    responses = [
        _response(admin_state=False),
        _response(interface_name="loopback102", admin_state=True),
    ]
    filters = [{"config_data": {"network_os": {"policy": {"admin_state": False}}}}]

    result = _filter(responses, filters)
    assert len(result) == 1
    assert result[0].interface_name == "loopback101"
    assert result[0].config_data.network_os.policy.admin_state is False


def test_duplicate_identifiers_are_returned_once():
    response = _response()

    result = _filter([response, dict(response)], [{"interface_name": "loopback101"}])
    assert len(result) == 1
    assert result[0].interface_name == "loopback101"


def test_nonmatching_filter_returns_empty_list():
    result = _filter([_response()], [{"interface_name": "loopback999"}])
    assert result == []


@pytest.mark.parametrize("filter_item", [{}, {"switch_ip": None}, {"interface_name": ""}])
def test_empty_filter_item_is_rejected(filter_item):
    with pytest.raises(ValueError, match="at least one filtering criterion"):
        _filter([_response()], [filter_item])


@pytest.mark.parametrize("empty_value", ["", "   ", [], {}])
def test_mixed_valid_and_empty_filter_values_are_rejected(empty_value):
    with pytest.raises(
        ValueError,
        match=r"contains empty values.*'secondary'",
    ):
        validate_gathered_filters(
            filters=[
                {
                    "name": "wanted",
                    "secondary": empty_value,
                }
            ],
            normalize_filter=None,
            supported_properties=("name", "secondary"),
        )


def test_validate_rejects_non_dict_filters_item():
    with pytest.raises(ValueError, match="must be a dictionary.*index 0"):
        validate_gathered_filters(
            filters=["not_a_dict"],
            normalize_filter=None,
            supported_properties=("switch_ip",),
        )


def test_validate_rejects_unsupported_properties():
    with pytest.raises(ValueError, match="unsupported properties.*'extra_field'"):
        validate_gathered_filters(
            filters=[{"extra_field": "value"}],
            normalize_filter=None,
            supported_properties=("switch_ip", "interface_name"),
        )


def test_validate_rejects_conflicting_alias_values():
    with pytest.raises(ValueError, match="conflicting values"):
        validate_gathered_filters(
            filters=[
                {
                    "tenant_name": "TENANT1",
                    "tenantName": "TENANT2",
                }
            ],
            supported_properties=("tenant_name",),
            supported_aliases={"tenantName": "tenant_name"},
        )


def test_validate_rejects_nested_unsupported_property():
    with pytest.raises(ValueError, match="unsupported properties.*'config_data.network_os.policy.extra_config'"):
        validate_gathered_filters(
            filters=[{"config_data": {"network_os": {"policy": {"extra_config": "value"}}}}],
            normalize_filter=None,
            supported_properties=LoopbackInterfaceModel.gathered_filter_properties,
        )


def test_validate_skips_property_check_when_supported_properties_empty():
    # Backward compatibility: empty tuple means no property restriction
    # Should only fail on active-value check if filter is empty, not on property check
    validate_gathered_filters(
        filters=[{"any_fields": "any_value"}],
        normalize_filter=None,
        supported_properties=(),
    )


def _set_gathered_module_args(monkeypatch, config, *, check_mode=False):
    args = {
        "fabric_name": "fabric-1",
        "state": "gathered",
        "config": [config],
        "_ansible_check_mode": check_mode,
        "_ansible_no_log": True,
    }
    payload = json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode("utf-8")
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_ARGS", payload)
    monkeypatch.setattr(ansible_basic, "_ANSIBLE_PROFILE", "legacy", raising=False)


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "module, canonical, alias, first, second",
    [
        (nd_manage_community_list, "tenant_name", "tenantName", "TENANT1", "TENANT2"),
        (nd_manage_extended_community_list, "tenant_name", "tenantName", "TENANT1", "TENANT2"),
        (nd_manage_prefix_list, "tenant_name", "tenantName", "TENANT1", "TENANT2"),
        (nd_manage_prefix_list, "ip_version", "ipVersion", "ipv4", "ipv6"),
        (nd_manage_prefix_list, "tenant_name", "tenantName", 123, "0123"),
        (nd_manage_prefix_list, "tenant_name", "tenantName", None, "123"),
    ],
)
def test_gathered_module_rejects_conflicting_aliases(monkeypatch, capsys, module, canonical, alias, first, second, check_mode):
    _set_gathered_module_args(monkeypatch, {canonical: first, alias: second}, check_mode=check_mode)

    def unexpected_state_machine(**kwargs):
        pytest.fail("Conflicting aliases reached NDStateMachine")

    monkeypatch.setattr(module, "NDStateMachine", unexpected_state_machine)

    with pytest.raises(SystemExit) as error:
        module.main()

    result = json.loads(capsys.readouterr().out)
    assert error.value.code == 1
    assert result["failed"] is True
    assert result["changed"] is False
    assert "conflicting values" in result["msg"]
    assert f"'{canonical}'" in result["msg"]
    assert f"'{alias}'" in result["msg"]


@pytest.mark.parametrize(
    "module, orchestrator",
    [
        (nd_manage_prefix_list, nd_manage_prefix_list.ManagePrefixListOrchestrator),
        (nd_manage_community_list, nd_manage_community_list.ManageCommunityListOrchestrator),
        (nd_manage_extended_community_list, nd_manage_extended_community_list.ManageExtendedCommunityListOrchestrator),
    ],
)
@pytest.mark.parametrize(
    "config",
    [
        {"tenant_name": 123},
        {"tenantName": 123},
        {"tenant_name": 123, "tenantName": "123"},
        {"tenant_name": "123", "tenantName": 123},
    ],
)
def test_gathered_accepts_numeric_tenant_names(monkeypatch, capsys, module, orchestrator, config):
    _set_gathered_module_args(monkeypatch, config)
    monkeypatch.setattr(module, "setup_logging", lambda _module: None)

    requested_filters = []

    def fake_query_all(self, *, gathered_filters):
        requested_filters.append(gathered_filters)
        return []

    monkeypatch.setattr(orchestrator, "query_all", fake_query_all)

    with pytest.raises(SystemExit) as error:
        module.main()

    result = json.loads(capsys.readouterr().out)
    assert error.value.code == 0
    assert result["changed"] is False
    assert requested_filters == [[{"tenant_name": "123"}]]
