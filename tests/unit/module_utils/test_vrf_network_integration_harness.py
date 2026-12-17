# Copyright: (c) 2026, Cisco Systems
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Validate runnable VRF/Network fixtures against Ansible and the public models."""

from copy import deepcopy
from functools import partialmethod
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
import yaml
from ansible import template as ansible_template
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible.parsing.dataloader import DataLoader
from ansible.parsing.mod_args import ModuleArgsParser
from ansible.playbook.block import Block
from ansible.playbook.conditional import Conditional
from ansible.plugins.loader import module_loader
from ansible.template import Templar
from ansible.utils.unsafe_proxy import wrap_var
from ansible.vars.manager import VariableManager
from ansible_collections.cisco.nd.plugins.action.nd4x_module_test import ActionModule
from ansible_collections.cisco.nd.plugins.filter.tests.integration.nd_network_interface_name import FilterModule
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.argument_spec import config_actions_spec
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import RESOURCE_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.config_models import NetworkConfigModel, NetworkParentConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import VrfConfigModel, VrfParentConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_argument_specs import network_module_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_argument_specs import vrf_parent_argument_spec, vrf_standalone_argument_spec
from jinja2 import Environment, FileSystemLoader
from jsonpath_ng.ext import parse
from ansible.plugins.filter.core import to_bool, to_nice_yaml

TARGETS = Path(__file__).resolve().parents[2] / "integration/targets"
RESOURCES = ("network", "vrf")
TOPOLOGIES = ("standalone", "msd", "mcfg")
RELEASES = ("4.2.1", "4.3.1")


def load_fixture_yaml(path):
    """Load repository-owned YAML with template trust intact on modern Ansible."""
    data = path.read_text(encoding="utf-8")
    trust_as_template = getattr(ansible_template, "trust_as_template", None)
    if trust_as_template is not None:
        data = trust_as_template(data)
    return DataLoader().load(data, file_name=str(path))


def load_task_block(tasks):
    """Parse task structure and tags without requiring modules in the unit sandbox."""
    loader = DataLoader()
    parse_without_plugin_lookup = partialmethod(ModuleArgsParser.parse, skip_action_validation=True)
    with patch.object(ModuleArgsParser, "parse", parse_without_plugin_lookup):
        return Block.load(data={"block": tasks}, loader=loader, variable_manager=VariableManager(loader=loader))


def fixture_context(resource, topology, release):
    """Use target defaults and vars rather than a second copy of the fixtures."""
    target = TARGETS / ("nd_manage_networks" if resource == "network" else "nd_manage_vrfs")
    variables = load_fixture_yaml(target / "defaults/main.yaml")
    variables.update(load_fixture_yaml(target / "vars/main.yaml"))
    variables.update(
        {
            "ansible_it_fabric": "UNIT_FABRIC",
            "ansible_msd_parent_fabric": "UNIT_PARENT",
            "ansible_msd_child_fabric": "UNIT_CHILD",
            "ansible_mcfg_parent_fabric": "UNIT_MCFG",
            "ansible_mcfg_child_fabric": "UNIT_CHILD",
            "ansible_switch1": "192.0.2.10",
            "nd_network_harness_vlan_monitor": "UNIT_L2_MONITOR",
            "nd_network_harness_interface_monitor": "UNIT_L3_MONITOR",
            "nd_vrf_harness_monitor": "UNIT_MONITOR",
            f"nd_{resource}_test_topology": topology,
            f"nd4x_{resource}_run_id": "unit1234",
            f"nd4x_{resource}_version": {"current": {"platformVersion": release}},
        }
    )
    templar = Templar(loader=DataLoader(), variables=variables)
    return target, variables, templar


def test_load_task_block_does_not_require_builtin_modules():
    tasks = [{"ansible.builtin.find": {"paths": "/unused"}, "tags": ["nd4x"]}]
    with patch.object(module_loader, "find_plugin_with_context", side_effect=AssertionError("The unit sandbox need not load builtin modules")):
        task = load_task_block(tasks).block[0]
    assert task.action == "ansible.builtin.find"
    assert task.evaluate_tags(["nd4x"], [], {})


def test_fixture_loader_does_not_trust_runtime_strings():
    _target, variables, _templar = fixture_context("network", "standalone", "4.3.1")
    variables["ansible_it_fabric"] = wrap_var("{{ 6 * 7 }}")
    templar = Templar(loader=DataLoader(), variables=variables)
    assert templar.template(variables["nd4x_network_common_args"])["fabric_name"] == "{{ 6 * 7 }}"


def validate_actions(config, actions, state="merged"):
    """Use the real shared parser, including explicit false override tracking."""
    raw_args = {"config_actions": deepcopy(actions), "config": deepcopy(config)}
    result = ArgumentSpecValidator(config_actions_spec(RESOURCE_CONFIG_ACTIONS)).validate({"config_actions": actions})
    assert not result.error_messages, result.error_messages
    return parse_config_actions(params={**result.validated_parameters, "config": config}, raw_args=raw_args, policy=RESOURCE_CONFIG_ACTIONS, state=state)


def validate_config(resource, topology, config, state="merged", defer_dependencies=False):
    """Run real argument conversion before the public input-model validators."""
    assert "deploy_type" not in config
    validate_actions([config], {"type": "resource", "deploy": False}, state)
    if resource == "network":
        spec = network_module_argument_spec()
        model = NetworkConfigModel if topology == "standalone" else NetworkParentConfigModel
    else:
        spec = vrf_standalone_argument_spec() if topology == "standalone" else vrf_parent_argument_spec()
        model = VrfConfigModel if topology == "standalone" else VrfParentConfigModel
    result = ArgumentSpecValidator(spec).validate(deepcopy(config))
    assert not result.error_messages, result.error_messages
    return model.from_config(
        result.validated_parameters,
        context={"state": state, "defer_omitted_network_mode": True, "defer_omitted_vlan_network_type": True, "defer_dependencies": defer_dependencies},
    )


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("release", RELEASES)
def test_harness_seed_fixtures_match_module_contract(resource, topology, release):
    target, variables, templar = fixture_context(resource, topology, release)
    fixture_names = ["seed", "extra"] + (["l3", "pvlan_primary"] if resource == "network" else [])
    if resource == "network" and topology != "mcfg":
        fixture_names.append("pvlan_secondaries")
    template_name = "nd_network_conf.j2" if resource == "network" else "nd_vrf_conf.j2"
    environment = Environment(loader=FileSystemLoader(target / "templates"))
    environment.filters["to_nice_yaml"] = to_nice_yaml
    for name in fixture_names:
        if topology == "mcfg" and name.startswith("pvlan"):
            continue
        rendered = templar.template(variables[f"nd4x_{resource}_{name}"])
        configs = rendered if isinstance(rendered, list) else [rendered]
        forwarded = yaml.safe_load(environment.get_template(template_name).render(**{f"{resource}_conf": configs}))
        assert forwarded == configs
        for config in forwarded:
            validate_config(resource, topology, config)


@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("state", ("replaced", "overridden", "staged"))
def test_authoritative_network_fixtures_exercise_omitted_layer_with_native_readback(topology, release, state):
    target, variables, templar = fixture_context("network", topology, release)
    variables["ansible_search_path"] = [str(target)]
    templar = Templar(loader=DataLoader(), variables=variables)
    tasks = load_fixture_yaml(target / f"tasks/nd4x_{state}.yaml")
    task = next(task for task in tasks if task.get("name", "").startswith(state.upper() + ":"))
    harness = task["cisco.nd.nd4x_module_test"]
    config = templar.template(harness["config"])
    assert len(config) == 1
    assert "network_mode" not in config[0]
    assert "vrf_name" not in config[0]
    assert config[0]["vlan_name"]
    validate_config("network", topology, config[0], state)
    assert templar.template(harness["expected"])["idempotency"] == {"changed": False, "failed": False}
    expectations = [expectation for query in harness["nd_queries"] for expectation in query.get("expect", [])]
    assert {"jsonpath": "$.current.networkMode", "equals": "layer2"} in expectations
    assert {"jsonpath": "$.current.vrfName", "equals": "NA"} in expectations
    assert "check_mode_queries" in harness


@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("state", ("replaced", "overridden"))
def test_l3_network_reset_fixture_omits_layer_and_required_vrf_association(topology, release, state):
    target, variables, templar = fixture_context("network", topology, release)
    variables.update(ansible_search_path=[str(target)], nd4x_definition_state=state)
    templar = Templar(loader=DataLoader(), variables=variables)
    tasks = load_fixture_yaml(target / "tasks/nd4x_definition_state.yaml")
    task = next(task for task in tasks if "L3: Retain omitted network mode" in task.get("name", ""))
    harness = task["cisco.nd.nd4x_module_test"]
    config = templar.template(harness["config"])
    assert len(config) == 1
    assert "network_mode" not in config[0]
    assert "vrf_name" not in config[0]
    assert config[0]["routing_tag"] == 12345
    assert "mtu" not in config[0]
    validate_config("network", topology, config[0], state)
    assert {"jsonpath": "$.current.networkMode", "equals": "layer3"} in harness["nd_queries"][0]["expect"]
    assert {"jsonpath": "$.current.vrfName", "equals": "{{ nd4x_network_vrf_name }}"} in harness["nd_queries"][0]["expect"]
    assert templar.template(harness["expected"])["idempotency"] == {"changed": False, "failed": False}


@pytest.mark.parametrize("topology", ("standalone", "msd"))
@pytest.mark.parametrize("release", RELEASES)
def test_primary_pvlan_layer_regression_stays_in_opt_in_suite(topology, release):
    target, variables, templar = fixture_context("network", topology, release)
    tasks = load_fixture_yaml(target / "tasks/nd4x_pvlan.yaml")
    task = next(task for task in tasks if "omitted network mode preserves the primary PVLAN" in task.get("name", ""))
    assert task["loop"] == ["merged", "replaced", "staged"]
    assert any("privateVlan" in str(prerequisite.get("ansible.builtin.assert", {})) for prerequisite in tasks)
    for state in task["loop"]:
        variables["item"] = state
        templar = Templar(loader=DataLoader(), variables=variables)
        harness = task["cisco.nd.nd4x_module_test"]
        config = templar.template(harness["config"])
        assert "network_mode" not in config[0]
        assert "vlan_network_type" not in config[0]
        assert "vrf_name" not in config[0]
        validate_config("network", topology, config[0], state)
        assert {"jsonpath": "$.current.networkMode", "equals": "layer3"} in harness["nd_queries"][0]["expect"]
        assert {"jsonpath": "$.current.vlanNetworkType", "equals": "privatePrimary"} in harness["nd_queries"][0]["expect"]
        assert templar.template(harness["expected"])["idempotency"] == {"changed": False, "failed": False}


@pytest.mark.parametrize("topology", ("msd", "mcfg"))
@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("state", ("replaced", "overridden"))
def test_child_only_reset_preserves_the_preceding_parent_routing_tag(topology, release, state):
    target, variables, _templar = fixture_context("network", topology, release)
    variables.update(ansible_search_path=[str(target)], nd4x_definition_state=state)
    templar = Templar(loader=DataLoader(), variables=variables)
    parent_tasks = load_fixture_yaml(target / "tasks/nd4x_definition_state.yaml")
    parent_task = next(task for task in parent_tasks if "L3: Retain omitted network mode" in task.get("name", ""))
    parent_config = templar.template(parent_task["cisco.nd.nd4x_module_test"]["config"])[0]
    child_tasks = load_fixture_yaml(target / "tasks/nd4x_child_state.yaml")
    child_task = next(task for task in child_tasks if "CHILD RESET: Omitted member fields" in task.get("name", ""))
    harness = child_task["cisco.nd.nd4x_module_test"]
    child_config = templar.template(harness["config"])[0]
    assert child_config["routing_tag"] == parent_config["routing_tag"]
    assert "child_fabric_config" not in child_config
    validate_config("network", topology, child_config, state)
    assert templar.template(harness["expected"])["idempotency"] == {"changed": False, "failed": False}


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("release", RELEASES)
def test_harness_property_fixtures_respect_ownership_and_dependencies(resource, topology, release):
    target, variables, templar = fixture_context(resource, topology, release)
    del target
    for case in templar.template(variables[f"nd4x_{resource}_property_cases"]):
        if case.get("minimum_version", "4.2.1") > release:
            continue
        config = {f"{resource}_name": "UNIT_RESOURCE", "deploy": False}
        if topology != "standalone" and case["scope"] == "fabric":
            config["child_fabric_config"] = [{"fabric_name": "UNIT_CHILD", **case["settings"]}]
        else:
            config.update(case["settings"])
        validate_config(resource, topology, config)
        if "followup_settings" in case:
            followup = {f"{resource}_name": "UNIT_RESOURCE", "deploy": False}
            if topology != "standalone" and case["scope"] == "fabric":
                followup["child_fabric_config"] = [{"fabric_name": "UNIT_CHILD", **case["followup_settings"]}]
            else:
                followup.update(case["followup_settings"])
            validate_config(resource, topology, followup, defer_dependencies=resource == "vrf" and topology == "standalone")
            effective = deepcopy(config)
            if "child_fabric_config" in followup:
                effective["child_fabric_config"][0].update(case["followup_settings"])
            else:
                effective.update(case["followup_settings"])
            validate_config(resource, topology, effective)


@pytest.mark.parametrize("resource", RESOURCES)
def test_configuration_template_preserves_explicit_false_zero_empty_and_nested_intent(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del variables, templar
    config = (
        {
            "network_name": "N",
            "deploy": False,
            "secondary_gateway_ipv4_collection": [],
            "attach": [{"ip_address": "192.0.2.10", "attachment_options": {"svi_enabled": False}}],
        }
        if resource == "network"
        else {
            "vrf_name": "V",
            "deploy": False,
            "route_distinguisher_id": 0,
            "enable_vrf_vpn_route_leaking": False,
            "import_vpn_rt": [],
            "child_fabric_config": [{"fabric_name": "CHILD", "v6_rp_external": False}],
            "attach": [{"ip_address": "192.0.2.10", "attachment_options": {"loopback_id": 0}}],
        }
    )
    environment = Environment(loader=FileSystemLoader(target / "templates"))
    environment.filters["to_nice_yaml"] = to_nice_yaml
    template_name = "nd_network_conf.j2" if resource == "network" else "nd_vrf_conf.j2"
    assert yaml.safe_load(environment.get_template(template_name).render(**{f"{resource}_conf": [config]})) == [config]


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("topology", TOPOLOGIES)
def test_negative_fixtures_fail_for_the_documented_reason(resource, topology):
    target, variables, templar = fixture_context(resource, topology, "4.3.1")
    del target
    for case in templar.template(variables[f"nd4x_{resource}_negative_cases"]):
        if case.get("standalone_only") and topology != "standalone" or case.get("parent_only") and topology == "standalone":
            continue
        with pytest.raises((ValueError, AssertionError)) as error:
            if "module_args" in case:
                validate_actions([case["config"]], case["module_args"]["config_actions"], case.get("state", "merged"))
            else:
                validate_config(resource, topology, case["config"])
        assert case["message"] in str(error.value)


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("topology", TOPOLOGIES)
def test_common_args_explicitly_disable_resource_deployment(resource, topology):
    target, variables, templar = fixture_context(resource, topology, "4.3.1")
    del target
    common = templar.template(variables[f"nd4x_{resource}_common_args"])
    assert common["config_actions"] == {"type": "resource", "deploy": False}
    actions = validate_actions([{f"{resource}_name": "UNIT"}], common["config_actions"])
    assert actions.type == "resource"
    assert actions.deploy is False
    assert actions.resource_deploy_overrides == (None,)


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("state", ("merged", "replaced", "overridden", "staged", "deleted", "gathered"))
def test_resource_override_and_inheritance_contract(resource, state):
    config = [{f"{resource}_name": "UNIT"}]
    actions = validate_actions(config, {"type": "resource", "deploy": state != "gathered"}, state)
    assert actions.resource_deploy_overrides == (None,)
    assert actions.resource_deploy_enabled(0) is (state != "gathered")
    if state != "gathered":
        config[0]["deploy"] = False
        actions = validate_actions(config, {"type": "resource", "deploy": True}, state)
        assert actions.resource_deploy_enabled(0) is False
        config[0]["deploy"] = True
        actions = validate_actions(config, {"type": "resource", "deploy": False}, state)
        assert actions.resource_deploy_enabled(0) is True


@pytest.mark.parametrize("resource", RESOURCES)
def test_gathered_template_strips_deployment_and_definition_intent(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del variables, templar
    configs = [{f"{resource}_name": "A", "deploy": False}, {f"{resource}_name": "B", "deploy": True, "attach": []}]
    environment = Environment(loader=FileSystemLoader(target / "templates"))
    environment.filters["to_nice_yaml"] = to_nice_yaml
    template_name = "nd_network_conf.j2" if resource == "network" else "nd_vrf_conf.j2"
    selectors = yaml.safe_load(environment.get_template(template_name).render(**{f"{resource}_conf": configs, "name_only": True}))
    assert selectors == [{f"{resource}_name": "A"}, {f"{resource}_name": "B"}]
    validate_actions(selectors, {"type": "resource", "deploy": False}, "gathered")


def native_resource_calls(node, seen=None):
    """Traverse parsed tasks and aliased mappings without counting aliases twice."""
    if seen is None:
        seen = set()
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("cisco.nd.nd_manage_networks", "cisco.nd.nd_manage_vrfs"):
                yield value
            else:
                yield from native_resource_calls(value, seen)
    elif isinstance(node, list):
        for value in node:
            yield from native_resource_calls(value, seen)


@pytest.mark.parametrize("resource", RESOURCES)
def test_native_setup_and_legacy_calls_use_explicit_resource_actions(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del variables, templar
    count = 0
    for path in target.rglob("*.yaml"):
        for args in native_resource_calls(load_fixture_yaml(path)):
            count += 1
            assert args["config_actions"] == {"type": "resource", "deploy": False}, path
            validate_actions([], args["config_actions"], args.get("state", "merged"))
    assert count > 0


@pytest.mark.parametrize("resource", RESOURCES)
def test_all_target_yaml_and_static_harness_contracts_parse(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del variables, templar
    plugin = ActionModule.__new__(ActionModule)
    for path in sorted((target / "tasks").glob("nd4x_*.yaml")):
        tasks = load_fixture_yaml(path)
        assert isinstance(tasks, list), path
        for task in tasks:
            if "cisco.nd.nd4x_module_test" in task:
                args = deepcopy(task["cisco.nd.nd4x_module_test"])
                args["common_args"] = {"fabric_name": "UNIT_FABRIC"}
                args["config"] = [{"network_name" if resource == "network" else "vrf_name": "UNIT_RESOURCE"}]
                args["check_mode_queries"] = []
                if isinstance(args.get("module_args"), str):
                    args["module_args"] = {}
                if isinstance(args.get("expected"), str):
                    args["expected"] = {"check_mode": {"changed": True}, "apply": {"changed": True}}
                args.pop("nd_queries", None)
                plugin._validate_arguments(args)


def walk_tasks(block):
    """Walk Ansible's inherited blocks, not just YAML tag strings."""
    for section in (block.block, block.rescue, block.always):
        for item in section:
            if isinstance(item, Block):
                yield from walk_tasks(item)
            else:
                yield item


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("selected", ("merged", "replaced", "gathered", "deleted", "staged", "overridden", "negative", "properties", "attachments"))
def test_tag_selection_keeps_state_includes_isolated_and_cleanup_selected(resource, selected):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del variables, templar
    tasks = load_fixture_yaml(target / "tasks/main.yaml")
    block = load_task_block(tasks)
    selected_tasks = [task for task in walk_tasks(block) if task.evaluate_tags([f"nd4x_{selected}"], [], {})]
    includes = [task.args for task in selected_tasks if task.action == "ansible.builtin.include_tasks"]
    filenames = [args.get("file", args.get("_raw_params")) for args in includes]
    assert "nd4x_preflight.yaml" in filenames
    assert f"nd4x_{selected}.yaml" in filenames
    assert "nd4x_cleanup.yaml" in filenames
    state_includes = [name for name in filenames if name and name.startswith("nd4x_") and name not in ("nd4x_preflight.yaml", "nd4x_cleanup.yaml")]
    assert state_includes == [f"nd4x_{selected}.yaml"]
    cleanup = next(args for args in includes if args.get("file", args.get("_raw_params")) == "nd4x_cleanup.yaml")
    assert cleanup["apply"]["tags"] == ["always"]


@pytest.mark.parametrize(
    ("resource", "tag"),
    [
        ("network", "nd4x_staged_vpc"),
        ("network", "nd4x_staged_listed"),
        ("vrf", "nd4x_staged_listed"),
        ("network", "nd4x_fabric_features"),
        ("vrf", "nd4x_fabric_features"),
        ("network", "nd4x_vxlan_parity"),
        ("network", "nd4x_enable_ir"),
        ("network", "nd4x_multicast_to_ingress"),
        ("vrf", "nd4x_vxlan_parity"),
        ("network", "nd4x_vpc_first_attach"),
        ("vrf", "nd4x_vpc_first_attach"),
    ],
)
def test_isolated_tag_selects_only_the_fixture_case_without_harness_cleanup(resource, tag):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del templar
    tasks = load_fixture_yaml(target / "tasks/main.yaml")
    tags = [tag]
    variables["ansible_run_tags"] = tags
    facts = tasks[0]["ansible.builtin.set_fact"]
    variables.update(Templar(loader=DataLoader(), variables=variables).template(facts))
    variables[f"nd4x_{resource}_supported"] = True
    variables[f"nd4x_{resource}_ownership_claimed"] = True
    assert to_bool(variables[f"nd4x_{resource}_harness_only"])
    preflight = next(
        task
        for task in tasks
        if isinstance(task.get("ansible.builtin.include_tasks"), dict) and task["ansible.builtin.include_tasks"].get("file") == "nd4x_preflight.yaml"
    )
    assert not assert_conditions(preflight["when"], variables)
    outer = next(task for task in tasks if "always" in task)
    assert not assert_conditions(outer["when"], variables)
    block = load_task_block(tasks)
    case = next(task for task in walk_tasks(block) if task.args.get("file", task.args.get("_raw_params")) == f"{tag}.yaml")
    assert case.evaluate_tags(tags, [], {})
    assert not case.evaluate_tags(["nd4x"], [], {})
    assert not case.evaluate_tags(["nd4x_staged"], [], {})
    case_tasks = load_fixture_yaml(target / f"tasks/{tag}.yaml")
    load_task_block(case_tasks)


@pytest.mark.parametrize("resource", RESOURCES)
def test_fabric_feature_cases_use_valid_sparse_config_without_deploying(resource):
    target, _variables, _templar = fixture_context(resource, "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_fabric_features.yaml")[-1]
    cases = tasks["vars"][f"nd4x_{resource}_feature_cases"]
    harness = next(task["cisco.nd.nd4x_module_test"] for task in tasks["block"] if "cisco.nd.nd4x_module_test" in task)
    common = load_fixture_yaml(target / "vars/main.yaml")[f"nd4x_{resource}_common_args"]
    assert {case["setting"] for case in cases} == {"trm_enable", "ipv6_trm", "netflow_enable"}
    assert common["config_actions"] == {"type": "resource", "deploy": False}
    assert harness["expected"] == {"check_mode": {"changed": False, "failed": True}, "apply": {"changed": False, "failed": True}}
    assert harness["check_mode_queries"][0]["expected_status"] == 200
    assert harness["idempotency"] is False
    assert all(task["cisco.nd.nd_rest"]["method"] == "get" for task in tasks["block"] if "cisco.nd.nd_rest" in task)
    for case in cases:
        config = {f"{resource}_name": "UNIT_RESOURCE", **case["config"]}
        assert config[case["setting"]] is True
        validate_config(resource, "standalone", config, harness["state"], defer_dependencies=True)


@pytest.mark.parametrize(
    ("resource", "case"),
    [
        ("network", "vxlan_parity"),
        ("network", "enable_ir_pvlan"),
        ("network", "enable_ir_reject"),
        ("network", "multicast_to_ingress_verify"),
        ("vrf", "vxlan_parity"),
        ("vrf", "vxlan_trm"),
        ("network", "vpc_first_attach"),
        ("vrf", "vpc_first_attach"),
        ("network", "vpc_partial_ports"),
        ("network", "vpc_vlan"),
    ],
)
def test_parity_harness_tasks_use_nondeploying_scoped_actions(resource, case):
    target, variables, _templar = fixture_context(resource, "standalone", "4.3.1")
    path = target / "tasks" / f"nd4x_{case}.yaml"
    block = load_task_block(load_fixture_yaml(path))
    common = variables[f"nd4x_{resource}_common_args"]
    assert common["config_actions"] == {"type": "resource", "deploy": False}
    action_tasks = []
    for task in walk_tasks(block):
        if task.action == "cisco.nd.nd4x_module_test":
            action_tasks.append(task)
            assert task.args["module"] == f"cisco.nd.nd_manage_{resource}s"
            assert task.args["common_args"] == "{{ nd4x_" + resource + "_common_args }}"
            if case == "multicast_to_ingress_verify":
                assert task.args["state"] == "{{ nd4x_transition_state }}"
            else:
                assert task.args["state"] in {"merged", "replaced", "staged"}
            assert "check_mode_queries" in task.args
            assert task.args.get("module_args", {}) == ({"staged_attachment_scope": "listed"} if task.args["state"] == "staged" else {})
        elif task.action == "cisco.nd.nd_rest":
            assert task.args["method"] == "get" or task.args["path"].endswith("_path }}") and "content" in task.args
        elif task.action == f"cisco.nd.nd_manage_{resource}s":
            assert task.args["config_actions"] == common["config_actions"]
            assert task.args["state"] == "merged"
    assert action_tasks


@pytest.mark.parametrize(("validation_first", "validates_peer", "accepted"), [(True, True, True), (False, True, False), (True, False, False)])
def test_partial_port_harness_requires_peer_validation_before_detach(validation_first, validates_peer, accepted):
    target, _variables, _templar = fixture_context("network", "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_vpc_partial_ports.yaml")
    task = next(task for task in tasks if task["name"].startswith("Verify validation"))
    fabric_path = "/api/v1/manage/fabrics/UNIT_FABRIC"
    path = fabric_path + "/networkAttachments"
    validate = path + "/validateInterfaces"
    calls = {
        "paths": [validate, path, path],
        "payload": [{"attachments": [{"switchId": "A"}, *([{"switchId": "B"}] if validates_peer else [])]}, None, None],
    }
    if not validation_first:
        for rows in calls.values():
            rows[0], rows[1] = rows[1], rows[0]
    variables = {
        "nd4x_network_api": fabric_path,
        "nd4x_vpc_target_id": "A",
        "nd4x_vpc_peer_id": "B",
        "nd4x_vpc_partial": {
            "first_run_result": {f"api_{field}": value for field, value in calls.items()},
            "second_run_result": {"api_paths": [path + "/query"]},
        },
        **task["vars"],
    }
    assert assert_conditions(task["ansible.builtin.assert"]["that"], variables) is accepted


@pytest.mark.parametrize("mode", ["ingress", "multicast", "parent"])
@pytest.mark.parametrize("verb", ["POST", "PUT"])
@pytest.mark.parametrize("wrong_flag", [False, True])
def test_enable_ir_pvlan_harness_requires_wire_omission_and_keeps_multicast_group(mode, verb, wrong_flag):
    topology = "msd" if mode == "parent" else "standalone"
    target, variables, templar = fixture_context("network", topology, "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_enable_ir_pvlan.yaml")
    test = tasks[1]
    names = templar.template(variables["nd4x_network_names"])[4:6]
    fabric = templar.template(variables["nd4x_network_fabric"])
    api = templar.template(variables["nd4x_network_api"])
    group = "239.1.1.37"
    template = {"mcastGroup": group} if mode == "multicast" else {}
    bodies = [
        {"networkName": name, "fabricName": fabric, "vlanNetworkType": role, "networkTemplateConfig": dict(template)}
        for name, role in zip(names, ("privateSecondaryCommunity", "privateSecondaryIsolated"))
    ]
    if wrong_flag:
        bodies[1]["networkTemplateConfig"]["enableIR"] = str(mode == "ingress").lower()
    wire = {
        "api_verbs": [verb] if verb == "POST" else [verb, verb],
        "api_paths": [f"{api}/networks"] if verb == "POST" else [f"{api}/networks/{name}" for name in names],
        "api_payload": [{"networks": bodies}] if verb == "POST" else bodies,
    }
    variables.update(
        nd4x_ir_modes={} if mode == "parent" else {fabric: mode},
        nd4x_ir_multicast_group=group,
        nd4x_ir_phase={"verb": verb},
        nd4x_ir_pvlan={"first_run_result": {"parent_fabric": wire} if mode == "parent" else wire},
        **test["vars"],
    )
    assert assert_conditions(test["ansible.builtin.assert"]["that"], variables) is not wrong_flag


@pytest.mark.parametrize(
    ("mode", "data", "accepted"),
    [
        ("ingress", {}, True),
        ("multicast", {"multicastGroup": "239.1.1.37"}, True),
        ("parent", {}, True),
        ("ingress", {"enableIr": True}, False),
        ("multicast", {"enableIr": False, "multicastGroup": "239.1.1.37"}, False),
        ("multicast", {}, False),
        ("parent", {"enableIr": False}, False),
    ],
)
def test_enable_ir_regular_harness_requires_wire_omission_and_keeps_multicast_group(mode, data, accepted):
    target, variables, templar = fixture_context("network", "msd", "4.3.1")
    test = load_fixture_yaml(target / "tasks/nd4x_enable_ir_regular.yaml")[4]
    parent = templar.template(variables["nd4x_network_fabric"])
    name = templar.template(variables["nd4x_network_names"])[1]
    fabric = parent if mode == "parent" else "UNIT_CHILD"
    l2 = {"fabricData": data} if data else {}
    item = {
        "fabric_name": fabric,
        "api_verbs": ["PUT"],
        "api_paths": [f"/api/v1/manage/fabrics/{fabric}/networks/{name}"],
        "api_payload": [{"networkName": name, "fabricName": fabric, "l2Data": l2}],
    }
    variables.update(item=item, nd4x_ir_modes={"UNIT_CHILD": mode}, nd4x_ir_multicast_group="239.1.1.37", **test["vars"])
    assert assert_conditions(test["ansible.builtin.assert"]["that"], variables) is accepted


@pytest.mark.parametrize(
    ("role", "mode", "fields", "accepted"),
    [
        (None, "ingress", {}, True),
        (None, "ingress", {"multicastGroup": "239.1.1.37"}, False),
        (None, "multicast", {"multicastGroup": "239.1.1.38"}, True),
        (None, "multicast", {"multicastGroup": "239.1.1.37"}, False),
        ("privateSecondaryCommunity", "ingress", {}, True),
        ("privateSecondaryCommunity", "ingress", {"mcastGroup": "239.1.1.37"}, False),
        ("privateSecondaryIsolated", "ingress", {}, True),
        ("privateSecondaryIsolated", "ingress", {"enableIR": "true"}, False),
    ],
)
def test_multicast_transition_harness_checks_the_group_and_flag_in_each_put(role, mode, fields, accepted):
    target, _variables, _templar = fixture_context("network", "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_multicast_to_ingress_verify.yaml")
    task = next(task for task in tasks if task["name"].startswith("Check each PUT"))
    path = "/api/v1/manage/fabrics/FAB/networks/NET"
    expected = {"name": "NET", "path": path, "mode": mode}
    payload = {"fabricName": "FAB", "networkName": "NET"}
    if role:
        expected["role"] = role
        payload["networkTemplateConfig"] = fields
    else:
        payload["l2Data"] = {"fabricData": fields}
    if mode == "multicast":
        expected["group"] = "239.1.1.38"
    variables = {"item": ["PUT", path, payload, {"RETURN_CODE": 204}], "nd4x_transition_rows": [expected], **task["vars"]}
    assert assert_conditions(task["ansible.builtin.assert"]["that"], variables) is accepted


@pytest.mark.parametrize(("verbs", "changed", "accepted"), [(["GET"], False, True), (["GET", "PUT"], False, False), (["GET"], True, False)])
def test_multicast_transition_harness_requires_no_writes_on_repeat(verbs, changed, accepted):
    target, _variables, _templar = fixture_context("network", "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_multicast_to_ingress_verify.yaml")
    task = next(task for task in tasks if task["name"].startswith("Require zero PUTs"))
    variables = {"item": {"api_verbs": verbs}, "nd4x_transition_result": {"second_run_result": {"changed": changed}}, **task["vars"]}
    assert assert_conditions(task["ansible.builtin.assert"]["that"], variables) is accepted


@pytest.mark.parametrize("role", [None, "privateSecondaryIsolated"])
@pytest.mark.parametrize(("saved_fields", "accepted"), [({}, True), ({"group": None}, False), ({"group": "239.1.1.37"}, False)])
def test_multicast_transition_harness_requires_group_key_absent_in_ingress_readback(role, saved_fields, accepted):
    target, _variables, _templar = fixture_context("network", "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_multicast_to_ingress_verify.yaml")
    task = next(task for task in tasks if task["name"].startswith("Verify saved updates"))
    expected = {"name": "NET", "mode": "ingress"}
    current = {"networkName": "NET"}
    if role:
        expected["role"] = role
        current.update(vlanNetworkType=role, primaryNetworkId=30101, networkTemplateConfig={"enableIR": "true"})
        if "group" in saved_fields:
            current["networkTemplateConfig"]["mcastGroup"] = saved_fields["group"]
    else:
        fabric = {"enableIr": True}
        if "group" in saved_fields:
            fabric["multicastGroup"] = saved_fields["group"]
        current["l2Data"] = {"fabricData": fabric}
    variables = {
        "item": {"item": expected, "current": current, "status": 200},
        "nd4x_network_pvlan_primary": {"network_id": 30101},
        **task["vars"],
    }
    assert assert_conditions(task["ansible.builtin.assert"]["that"], variables) is accepted


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("unlisted_attachment_survives", [True, False])
def test_listed_staging_readback_requires_the_unlisted_attachment(resource, unlisted_attachment_survives):
    target, _variables, _templar = fixture_context(resource, "standalone", "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_staged_listed.yaml")[-1]["block"]
    check = tasks[-1]
    assertions = check["ansible.builtin.assert"]["that"]
    env = Environment()
    prefix = f"nd4x_{resource}_listed"
    name_key = f"{resource}Name"
    listed = [{name_key: "listed", "switchId": switch, "attach": True} for switch in ("S1", "S2")]
    unlisted = {name_key: "unlisted", "switchId": "S2", "attach": True}
    before = {"current": {"attachments": [*listed, unlisted]}}
    after = {
        "current": {
            "meta": {"counts": {"remaining": 0}},
            "attachments": [listed[0], {**listed[1], "attach": False}, {**unlisted, "attach": unlisted_attachment_survives}],
        }
    }
    variables = {
        f"{prefix}_keep_id": "S1",
        f"{prefix}_remove_id": "S2",
        f"nd_{resource}_harness_listed_target": "listed",
        f"nd_{resource}_harness_listed_unlisted": "unlisted",
        f"{prefix}_before": before,
        f"{prefix}_after": after,
    }
    variables.update({name: env.compile_expression(value.removeprefix("{{ ").removesuffix(" }}"))(**variables) for name, value in check["vars"].items()})
    assert all(env.compile_expression(expression)(**variables) for expression in assertions) is unlisted_attachment_survives


def assert_conditions(conditions, variables):
    """Evaluate the target's real safety expressions with Ansible's evaluator."""
    loader = DataLoader()
    templar = Templar(loader=loader, variables=variables)
    evaluate = getattr(templar, "evaluate_conditional", None)
    if callable(evaluate):
        return all(evaluate(condition) for condition in conditions)
    conditional = Conditional(loader=loader)
    conditional.when = conditions
    return conditional.evaluate_conditional(templar, variables)


def network_port_assertions(filename, task_name):
    """Load the actual expressions and register the collection filter as Ansible does."""
    path = TARGETS / "nd_manage_networks/tasks" / filename
    tasks = load_fixture_yaml(path)
    if filename == "nd4x_pvlan.yaml":
        tasks = next(task["block"] for task in tasks if task["name"] == "Exercise explicitly reserved PVLAN attachment ports")
    guard = next(task["ansible.builtin.assert"]["that"] for task in tasks if task["name"] == task_name)
    env = Environment()
    env.filters.update({"cisco.nd.tests.integration." + name: implementation for name, implementation in FilterModule().filters().items()})
    env.filters["bool"] = to_bool
    return [env.compile_expression(expression) for expression in guard]


@pytest.mark.parametrize(
    ("expected", "ports", "matches"),
    [
        ("Ethernet1/61", ["eth1/61"], True),
        ("eth1/61", ["Ethernet1/61"], True),
        ("Gi1/0/1", ["GigabitEthernet1/0/1"], True),
        ("TenGigabitEthernet1/0/1", ["TE1/0/1"], True),
        ("Po10", ["Port-channel10"], True),
        ("TenGigabitEthernet1/0/1", ["t1/0/1"], False),
        ("Ethernet1/61", ["eth1/62"], False),
        ("Ethernet1/61", ["eth1/61", "eth1/62"], False),
        ("Ethernet1/61", [], False),
    ],
)
def test_pvlan_port_assertions_normalize_both_sides_without_weakening_identity(expected, ports, matches):
    assertions = network_port_assertions("nd4x_pvlan.yaml", "Require all PVLAN bindings and both reserved ports to persist")
    names = ["other0", "other1", "other2", "primary", "community", "isolated"]
    for secondary in names[4:]:
        bindings = [
            {
                "networkName": name,
                "attach": True,
                "interfaces": [{"interfaceRange": port} for port in (ports if name == secondary else ["eth1/63"])],
            }
            for name in names[3:]
        ]
        variables = {
            "nd4x_network_pvlan_bindings": {"current": {"attachments": bindings}},
            "nd4x_network_names": names,
            "nd_network_harness_pvlan_community_interface": expected if secondary == "community" else "Ethernet1/63",
            "nd_network_harness_pvlan_isolated_interface": expected if secondary == "isolated" else "Ethernet1/63",
        }
        assert all(assertion(**variables) for assertion in assertions) is matches


@pytest.mark.parametrize(
    ("filename", "task_name", "result"),
    [
        ("nd4x_attachments.yaml", "Require the saved SVI setting and any reserved port binding", "nd4x_network_options_readback"),
        ("nd4x_attachment_state.yaml", "Require every omitted writable Network attachment sibling to survive", "nd4x_network_sparse_binding"),
    ],
)
@pytest.mark.parametrize(
    ("returned", "mode", "matches"),
    [("Te1/0/1", "trunk", True), ("Te1/0/2", "trunk", False), ("Te1/0/1", "access", False)],
)
def test_network_trunk_preservation_assertions_normalize_names_and_keep_mode_filter(filename, task_name, result, returned, mode, matches):
    assertions = network_port_assertions(filename, task_name)
    binding = {
        "instanceValues": {"sviEnabled": False, "switchRouteTargetExport": ["65000:50982"]},
        "extraConfig": "! ND4X attachment state",
        "interfaces": [{"interfaceRange": returned, "mode": mode}],
    }
    variables = {
        result: {"current": {"attachments": [binding]}},
        "nd_network_harness_interface_tests_enabled": True,
        "nd4x_network_interface": "TenGigabitEthernet1/0/1",
    }
    assert all(assertion(**variables) for assertion in assertions) is matches


@pytest.mark.parametrize("resource", RESOURCES)
def test_destructive_scope_guard_rejects_unowned_members(resource):
    target, variables, templar = fixture_context(resource, "msd", "4.3.1")
    del templar
    tasks = load_fixture_yaml(target / "tasks/nd4x_scope_preflight.yaml")
    guard = next(task["ansible.builtin.assert"]["that"] for task in tasks if "ansible.builtin.assert" in task)
    name_key = "networkName" if resource == "network" else "vrfName"
    variables.update(
        {
            f"nd4x_{resource}_destructive_enabled": True,
            f"nd4x_{resource}_names": ["OWNED"],
            f"nd4x_{resource}_inventory_by_scope": {"parent": [{name_key: "OWNED"}], "member": []},
        }
    )
    assert assert_conditions(guard, variables)
    variables[f"nd4x_{resource}_inventory_by_scope"]["member"] = [{name_key: "SOMEONE_ELSE"}]
    assert not assert_conditions(guard, variables)
    variables[f"nd4x_{resource}_inventory_by_scope"]["member"] = []
    variables[f"nd4x_{resource}_destructive_enabled"] = False
    assert not assert_conditions(guard, variables)


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("fault", (None, "scope", "switches", "resources", "different_apply_targets", "switch_endpoint"))
def test_deploy_assertions_enforce_scope_and_identical_predictive_targets(resource, fault):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del templar
    tasks = load_fixture_yaml(target / "tasks/nd4x_attachments.yaml")
    guard = next(
        task["ansible.builtin.assert"]["that"] for task in tasks if task.get("name") == "Require resource-scoped predictive and applied deployment targets"
    )
    index = 1 if resource == "network" else 0
    names = ["L2", "L3"] if resource == "network" else ["VRF"]
    targets = {"resources": [names[index]], "switches": ["SWITCH1"]}
    planned = {"status": "planned", "effective": {"type": "resource"}, "targets": targets}
    applied = {**deepcopy(planned), "status": "completed"}
    check_result = {"config_actions": [planned]}
    apply_result = {"config_actions": [applied], "api_paths": [f"/api/v1/manage/fabrics/FAB/{resource}Actions/deploy"]}
    if fault == "scope":
        planned["effective"]["type"] = "switch"
    elif fault in ("switches", "resources"):
        planned["targets"][fault] = ["UNREQUESTED"]
    elif fault == "different_apply_targets":
        applied["targets"]["switches"] = ["OTHER_SWITCH"]
    elif fault == "switch_endpoint":
        apply_result["api_paths"] = ["/api/v1/manage/fabrics/FAB/switchActions/deploy"]
    variables.update(
        {
            f"nd4x_{resource}_names": names,
            f"nd_{resource}_harness_switch_id": "SWITCH1",
            f"nd4x_{resource}_deploy_check": check_result,
            f"nd4x_{resource}_deploy_apply": apply_result,
        }
    )
    assert assert_conditions(guard, variables) is (fault is None)


@pytest.mark.parametrize("resource", RESOURCES)
def test_preflight_only_selection_does_not_enter_mutation_or_cleanup_block(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del templar
    tasks = load_fixture_yaml(target / "tasks/main.yaml")
    variables.update({"ansible_run_tags": ["nd4x_preflight"]})
    facts = tasks[0]["ansible.builtin.set_fact"]
    variables.update(Templar(loader=DataLoader(), variables=variables).template(facts))
    variables[f"nd4x_{resource}_supported"] = True
    outer = next(task for task in tasks if "always" in task)
    assert not assert_conditions(outer["when"], variables)


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("wrapped", (False, True))
def test_gathered_assertions_select_owned_resource_among_unrelated_definitions(resource, wrapped):
    target, variables, templar = fixture_context(resource, "msd", "4.3.1")
    name_key = resource + "_name"
    owned_name = templar.template(variables[f"nd4x_{resource}_names"])[0]
    gathered = {"gathered": [{name_key: "UNRELATED", "netflow_enable": True}, {name_key: owned_name}]}
    result = {"parent_fabric": gathered} if wrapped else gathered
    variables[f"nd4x_{resource}_gathered"] = {"first_run_result": result}
    tasks = load_fixture_yaml(target / "tasks/nd4x_gathered.yaml")
    select = next(task for task in tasks if task.get("name") == "Select the owned fixture from the gathered inventory")
    variables.update(Templar(loader=DataLoader(), variables=variables).template(select["ansible.builtin.set_fact"]))
    guards = [task["ansible.builtin.assert"]["that"] for task in tasks if "ansible.builtin.assert" in task]
    assert all(assert_conditions(guard, variables) for guard in guards)
    variables[f"nd4x_{resource}_gathered_requested"][0]["netflow_enable"] = True
    assert not assert_conditions(guards[-1], variables)


@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("pvlan_enabled", (False, True))
def test_secondary_cleanup_requires_supported_pvlan_opt_in(topology, pvlan_enabled):
    target, variables, templar = fixture_context("network", topology, "4.3.1")
    del templar
    variables["nd4x_network_pvlan_enabled"] = pvlan_enabled
    tasks = load_fixture_yaml(target / "tasks/nd4x_reset.yaml")
    assert assert_conditions(tasks[0]["when"], variables) is (pvlan_enabled and topology != "mcfg")
    assert "when" not in tasks[1]


@pytest.mark.parametrize("topology", TOPOLOGIES)
def test_attachment_deployment_does_not_require_arp_suppression_tcam(topology):
    target, variables, templar = fixture_context("network", topology, "4.3.1")
    tasks = load_fixture_yaml(target / "tasks/nd4x_attachments.yaml")
    create = next(task for task in tasks if task.get("name") == "Create and attach a fresh resource in one module call")
    config = templar.template(create["cisco.nd.nd4x_module_test"]["config"])
    assert config[0]["arp_suppression"] is False
    assert templar.template(variables["nd4x_network_l3"])["arp_suppression"] is True


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("wire_key,wire_integer", (("3des", 3), ("type6", 6), ("type7", 7)))
@pytest.mark.parametrize("correct_type", (False, True))
def test_bgp_wire_guard_uses_actual_ansible_conditions_without_coercion(release, wire_key, wire_integer, correct_type):
    target, variables, templar = fixture_context("vrf", "standalone", release)
    del templar
    named_release = release == "4.3.1"
    observed = wire_key if named_release == correct_type else wire_integer
    variables.update(
        {
            "nd4x_vrf_property_case": {"wire_key": wire_key, "wire_integer": wire_integer},
            "nd4x_vrf_property_result": {"nd_query_results": [{"result": {"current": {"fabricData": {"bgpPasswordKeyType": observed}}}}]},
        }
    )
    tasks = load_fixture_yaml(target / "tasks/nd4x_property.yaml")
    guard = next(task for task in tasks if task.get("name") == "Verify release-specific BGP key readback without coercing its type")
    assert assert_conditions(guard["ansible.builtin.assert"]["that"], variables) is correct_type


def inventory_replay(resource, pages, page_size=1000):
    """Render the actual recursive inventory tasks using read-only page fixtures."""
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del templar
    prefix = f"nd4x_{resource}"
    variables.update(
        {
            f"nd_{resource}_harness_page_size": page_size,
            f"{prefix}_scope": {"api": "/api/v1/manage/fabrics/UNIT", "suffix": ""},
            f"{prefix}_offset": 0,
            f"{prefix}_page_count": 0,
            f"{prefix}_rows": [],
        }
    )
    tasks = load_fixture_yaml(target / "tasks/nd4x_inventory_page.yaml")
    read_paths = []
    for current in pages:
        for task in tasks:
            templar = Templar(loader=DataLoader(), variables=variables)
            if "when" in task and not assert_conditions([task["when"]], variables):
                continue
            if "cisco.nd.nd_rest" in task:
                request = templar.template(task["cisco.nd.nd_rest"])
                read_paths.append(request["path"])
                variables[f"{prefix}_page"] = {"status": 200, "current": current}
            elif "ansible.builtin.set_fact" in task:
                variables.update(templar.template(task["ansible.builtin.set_fact"]))
            elif "ansible.builtin.assert" in task:
                assert assert_conditions(task["ansible.builtin.assert"]["that"], variables), task["name"]
        if not variables[f"{prefix}_more"]:
            return variables[f"{prefix}_rows"], read_paths
    raise AssertionError("Inventory was truncated before the next advertised page")


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("page_size", (1, 100, 1000))
def test_inventory_without_counts_uses_the_configured_page_size(resource, page_size):
    collection = "networks" if resource == "network" else "vrfs"
    name_key = "networkName" if resource == "network" else "vrfName"
    rows = [{name_key: f"RESOURCE_{number:04d}"} for number in range(page_size + 1)]
    pages = [{collection: rows[:page_size]}, {collection: rows[page_size:]}]
    if len(pages[-1][collection]) == page_size:
        pages.append({collection: []})
    actual, paths = inventory_replay(resource, pages, page_size)
    assert actual == rows
    assert [parse_qs(urlparse(path).query)["max"] for path in paths] == [[str(page_size)]] * len(pages)
    assert [parse_qs(urlparse(path).query)["offset"] for path in paths] == [[str(index * page_size)] for index in range(len(pages))]


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("page_size,valid", ((0, False), (-1, False), (10001, False), ("invalid", False), (1, True), (10000, True)))
def test_inventory_page_size_is_bounded_before_controller_access(resource, page_size, valid):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del templar
    tasks = load_fixture_yaml(target / "tasks/nd4x_preflight.yaml")
    guards = [condition for condition in tasks[0]["ansible.builtin.assert"]["that"] if "harness_page_size" in condition]
    assert len(guards) == 2
    variables[f"nd_{resource}_harness_page_size"] = page_size
    assert assert_conditions(guards, variables) is valid


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("metadata_key", ("meta", "metadata"))
def test_complete_inventory_pagination_handles_both_metadata_contracts(resource, metadata_key):
    collection = "networks" if resource == "network" else "vrfs"
    name_key = "networkName" if resource == "network" else "vrfName"
    rows = [{name_key: f"RESOURCE_{number:03d}"} for number in range(205)]
    pages = [
        {collection: rows[:100], metadata_key: {"counts": {"total": 205, "remaining": 105}}},
        {collection: rows[100:200], metadata_key: {"counts": {"total": 205, "remaining": 5}}},
        {collection: rows[200:], metadata_key: {"counts": {"total": 205, "remaining": 0}}},
    ]
    actual, paths = inventory_replay(resource, pages)
    assert actual == rows
    assert [parse_qs(urlparse(path).query)["offset"] for path in paths] == [["0"], ["100"], ["200"]]


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("fault", ("repeated", "duplicate", "empty", "truncated", "contradictory"))
def test_inventory_safety_fails_closed_on_invalid_or_incomplete_pages(resource, fault):
    collection = "networks" if resource == "network" else "vrfs"
    name_key = "networkName" if resource == "network" else "vrfName"
    rows = [{name_key: "ONE"}]
    page = {collection: rows, "meta": {"counts": {"total": 2, "remaining": 1}}}
    if fault == "repeated":
        pages = [page, {collection: rows, "meta": {"counts": {"total": 2, "remaining": 0}}}]
    elif fault == "duplicate":
        pages = [{collection: rows * 2}]
    elif fault == "empty":
        pages = [{collection: [], "meta": {"counts": {"total": 1, "remaining": 1}}}]
    elif fault == "contradictory":
        pages = [{collection: rows, "meta": {"counts": {"total": 2, "remaining": 0}}}]
    else:
        pages = [page]
    with pytest.raises(AssertionError):
        inventory_replay(resource, pages)


@pytest.mark.parametrize("resource", RESOURCES)
@pytest.mark.parametrize("topology", TOPOLOGIES)
@pytest.mark.parametrize("page_size", (100, 1000))
def test_predictive_query_contract_covers_every_receiving_scope(resource, topology, page_size):
    target, variables, templar = fixture_context(resource, topology, "4.3.1")
    del templar
    prefix = f"nd4x_{resource}"
    variables[f"nd_{resource}_harness_page_size"] = page_size
    scopes = [{"name": "PARENT", "api": "/api/v1/manage/fabrics/PARENT", "suffix": ""}]
    if topology != "standalone":
        scopes.extend(
            [
                {"name": "CHILD1", "api": "/api/v1/manage/fabrics/CHILD1", "suffix": "?clusterName=C1" if topology == "mcfg" else ""},
                {"name": "CHILD2", "api": "/api/v1/manage/fabrics/CHILD2", "suffix": "?clusterName=C2" if topology == "mcfg" else ""},
            ]
        )
    tasks = load_fixture_yaml(target / "tasks/nd4x_preflight.yaml")
    supported = next(task for task in tasks if "block" in task)["block"]
    snapshot_task = next(task for task in supported if task.get("name") == "Build complete predictive definition and attachment snapshots")
    variables[f"{prefix}_snapshots"] = []
    for scope in scopes:
        variables["item"] = scope
        variables.update(Templar(loader=DataLoader(), variables=variables).template(snapshot_task["ansible.builtin.set_fact"]))
    snapshots = variables[f"{prefix}_snapshots"]
    ActionModule.__new__(ActionModule)._validate_check_mode_queries(snapshots)
    assert len(snapshots) == len(scopes) * 2
    for scope in scopes:
        queries = [query for query in snapshots if query["path"].startswith(scope["api"] + "/")]
        assert len(queries) == 2
        assert all(query["pagination"]["page_size"] == page_size and not query.get("ignore_keys") for query in queries)
        attachment_query = next(query for query in queries if query.get("method") == "post")
        assert attachment_query["content"] == {}
        assert parse_qs(urlparse(attachment_query["path"]).query)["includeAll"] == ["true"]
        if scope["suffix"]:
            assert parse_qs(urlparse(attachment_query["path"]).query)["clusterName"] == [scope["name"].replace("CHILD", "C")]


@pytest.mark.parametrize("resource", RESOURCES)
def test_property_native_assertions_are_valid_harness_queries(resource):
    target, variables, templar = fixture_context(resource, "standalone", "4.3.1")
    del target
    plugin = ActionModule.__new__(ActionModule)
    for case in templar.template(variables[f"nd4x_{resource}_property_cases"]):
        expectations = [{"jsonpath": expression, "equals": value} for expression, value in case["native"].items()]
        expectations.extend(case.get("followup_expect", []))
        plugin._validate_nd_queries([{"path": "/api/v1/manage/fabrics/UNIT/resource", "expected_status": 200, "expect": expectations}])
        for expectation in expectations:
            parse(expectation["jsonpath"])
