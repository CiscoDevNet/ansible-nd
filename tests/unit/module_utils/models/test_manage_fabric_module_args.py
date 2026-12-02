# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Exercise default-bearing fabric options through the native Ansible loader."""

from __future__ import annotations

import json

import pytest
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import validate_gathered_filters
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_ibgp_vxlan import FabricIbgpModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.module_args import FabricAnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric_group.manage_fabric_group_vxlan import FabricGroupVxlanModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_ibgp_vxlan import ManageIbgpFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


@pytest.fixture
def load_module(monkeypatch):
    def load(args, model_class=FabricIbgpModel):
        monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
        if hasattr(basic, "_ANSIBLE_PROFILE"):
            monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
            monkeypatch.setattr(basic, "_PARSED_MODULE_ARGS", None)
        required_if = model_class.get_required_if() if model_class is FabricIbgpModel else None
        return FabricAnsibleModule(
            argument_spec=model_class.get_argument_spec(include_defaults=True),
            sparse_config_spec=model_class.get_argument_spec()["config"],
            supports_check_mode=True,
            required_if=required_if,
        )

    return load


@pytest.mark.parametrize("explicit_null", [False, True])
@pytest.mark.parametrize("release,expected_default", [("4.2.1", None), ("4.3.1", 600)])
def test_omitted_release_default_through_module(load_module, explicit_null, release, expected_default):
    management = {"bgp_asn": "65001"}
    if explicit_null:
        management["ospf_max_metric_startup_wait"] = None
    module = load_module(
        {
            "state": "replaced",
            "config": [{"fabric_name": "fabric1", "management": management}],
            "_ansible_check_mode": True,
        }
    )
    assert module.check_mode is True
    assert module.argument_spec["config"]["options"]["management"]["options"]["ospf_max_metric_startup_wait"]["default"] == 600
    model = FabricIbgpModel.from_config(module.params["config"][0], context={"state": module.params["state"]})
    assert model.management.ospf_max_metric_startup_wait == 600
    assert "ospf_max_metric_startup_wait" not in model.management.model_fields_set

    rest_send = RestSend({"check_mode": module.check_mode, "state": module.params["state"]})
    rest_send.controller_product_version = release
    ManageIbgpFabricOrchestrator(rest_send=rest_send).preflight([model])
    payload_management = model.to_payload()["management"]
    if expected_default is None:
        assert "ospfMaxMetricStartupWait" not in payload_management
    else:
        assert payload_management["ospfMaxMetricStartupWait"] == expected_default


def test_explicit_values_equal_to_defaults_keep_presence(load_module):
    config = {
        "fabric_name": "fabric1",
        "management": {
            "ospf_max_metric_startup_wait": "600",
            "allow_smart_switch_ha": False,
            "key_management_entity_server_port": "0",
            "ntp_server_collection": [],
        },
    }
    module = load_module({"config": [config]})
    model = FabricIbgpModel.from_config(module.params["config"][0], context={"state": module.params["state"]})
    assert set(config["management"]) <= model.management.model_fields_set
    assert model.management.ospf_max_metric_startup_wait == 600
    assert model.management.allow_smart_switch_ha is False
    assert model.management.key_management_entity_server_port == 0
    assert model.management.ntp_server_collection == []

    rest_send = RestSend({"check_mode": False, "state": module.params["state"]})
    rest_send.controller_product_version = "4.2.1"
    with pytest.raises(RuntimeError, match="ospf_max_metric_startup_wait"):
        ManageIbgpFabricOrchestrator(rest_send=rest_send).preflight([model])


def test_merged_omission_preserves_existing_controller_value(load_module):
    existing = FabricIbgpModel.from_config(
        {"fabric_name": "fabric1", "management": {"bgp_asn": "65001", "ospf_max_metric_startup_wait": 450}}
    )
    module = load_module({"config": [{"fabric_name": "fabric1", "management": {"bgp_asn": "65001"}}]})
    proposal = FabricIbgpModel.from_config(module.params["config"][0], context={"state": module.params["state"]})

    assert proposal.management.ospf_max_metric_startup_wait == 600
    assert existing.merge(proposal).management.ospf_max_metric_startup_wait == 450


def test_serialized_dicts_are_typed_and_secrets_registered(load_module):
    key_material = "synthetic-key"
    management = json.dumps({"ospf_keys": [json.dumps({"key_id": "0", "key_string": key_material})]})
    module = load_module({"config": [json.dumps({"fabric_name": "fabric1", "management": management})]})
    loaded_key = module.params["config"][0]["management"]["ospf_keys"][0]
    model = FabricIbgpModel.from_config(module.params["config"][0], context={"state": module.params["state"]})

    assert loaded_key["key_id"] == 0
    assert model.management.ospf_keys[0].key_type == "7"
    assert "key_type" not in model.management.ospf_keys[0].model_fields_set
    assert key_material in module.no_log_values


def test_gathered_filters_do_not_include_injected_defaults(load_module):
    assert load_module({"state": "gathered"}).params["config"] is None
    filters = [{"fabric_name": "fabric1", "telemetry_collection": False}]
    module = load_module({"state": "gathered", "config": filters})
    result = validate_gathered_filters(
        module.params["config"],
        normalize_filter=FabricIbgpModel.normalize_gathered_filter,
        supported_properties=FabricIbgpModel.gathered_filter_properties,
    )
    assert result == filters


def test_fabric_group_defaults_preserve_nested_presence(load_module):
    module = load_module(
        {"config": [{"fabric_name": "group1", "management": {"downstream_vni": False}}]},
        model_class=FabricGroupVxlanModel,
    )
    management_spec = module.argument_spec["config"]["options"]["management"]["options"]
    model = FabricGroupVxlanModel.from_config(module.params["config"][0])

    assert management_spec["l2_vni_range"]["default"] == "30000-49000"
    assert model.management.l2_vni_range == "30000-49000"
    assert "l2_vni_range" not in model.management.model_fields_set
    assert model.management.downstream_vni is False
    assert "downstream_vni" in model.management.model_fields_set


@pytest.mark.parametrize(
    "args,option",
    [
        ({}, "config"),
        ({"config": [{"fabric_name": "fabric1", "unexpected_key": True}]}, "unexpected_key"),
        ({"config": [{"fabric_name": "fabric1", "management": {"ospf_max_metric_startup_wait": "invalid"}}]}, "ospf_max_metric_startup_wait"),
    ],
)
def test_native_validation_errors_are_preserved(load_module, capsys, args, option):
    with pytest.raises(SystemExit) as error:
        load_module(args)

    assert error.value.code == 1
    failure = json.loads(capsys.readouterr().out)
    assert failure["failed"] is True
    assert option in failure["msg"]
