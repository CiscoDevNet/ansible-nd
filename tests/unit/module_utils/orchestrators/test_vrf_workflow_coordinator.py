# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for VRF workflow result aggregation.
"""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import pytest
from copy import deepcopy
from urllib.parse import parse_qs, urlsplit
from typing import Literal
from unittest.mock import patch

from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import Field, ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.types import ConfigActions
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_data_models import VrfDataModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.capabilities import VrfWriteCapabilities
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs import vrf_data_models
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators import vrf_workflow_coordinator as coordinator_mod
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_workflow_coordinator import (
    VrfWorkflowCoordinator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_attachment_manager import (
    VrfAttachmentManager,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_state_machine import (
    VrfStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_dependency_checker import (
    VrfDependencyChecker,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multicluster_parent_vrf import (
    MulticlusterParentVrfStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multisite_parent_vrf import (
    MultisiteParentVrfStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.child_vrf import ChildVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.standalone_vrf import StandaloneVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import (
    VrfConfigModel,
    VrfParentConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_argument_specs import (
    vrf_parent_argument_spec,
    vrf_standalone_argument_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


class _Module:
    def __init__(self, params, check_mode=False):
        self.params = params
        self.check_mode = check_mode
        self._verbosity = 3

    def fail_json(self, **kwargs):
        raise AssertionError(kwargs)


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_parent_vrf_rejects_misplaced_input_before_any_state_machine(strategy_cls, state, check_mode, monkeypatch):
    spec = {**vrf_parent_argument_spec(), **vrf_standalone_argument_spec()}
    accepted = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": spec}}).validate(
        {"config": [{"vrf_name": "BLUE", "trm_enable": False}]}
    )
    assert not accepted.error_messages
    module = _Module({"fabric_name": "PARENT", "state": state, "config": accepted.validated_parameters["config"]}, check_mode=check_mode)
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"managementType": "vxlan", "members": []})
    coordinator = VrfWorkflowCoordinator(module=module, strategy=strategy)
    calls = []
    monkeypatch.setattr(coordinator, "_run_state_machine_with_attachments", lambda *_args, **_kwargs: calls.append("parent"))
    monkeypatch.setattr(coordinator, "_run_child_task", lambda *_args, **_kwargs: calls.append("child"))

    with pytest.raises(AssertionError, match="must be set under child_fabric_config"):
        coordinator._handle_parent_workflow(dict(module.params), strategy.fabric_type)

    assert not calls


class _AttachmentCoordinator:
    @staticmethod
    def _attachment_matches(existing, desired):
        return VrfAttachmentManager.attachment_matches(existing, desired)


class _StagedVrfAttachmentCoordinator:
    def __init__(self):
        self.posts = []
        self.traces = []

    def _trace(self, event, **details):
        self.traces.append((event, details))

    @staticmethod
    def _attachment_matches(existing, desired):
        return VrfAttachmentManager.attachment_matches(existing, desired)

    @staticmethod
    def _expand_desired_attachments_with_vpc_peers(desired, _attachment_details):
        return desired

    def _planned_detach_payloads(self, state, config, current, desired):
        return VrfAttachmentManager(self).planned_detach_payloads(state, config, current, desired)

    @staticmethod
    def _record_deploy_target(deploy_targets, vrf_name, switch_id):
        deploy_targets.setdefault(vrf_name, set())
        if switch_id:
            deploy_targets[vrf_name].add(switch_id)

    def _post_vrf_attachments(self, _module_args, _strategy, payloads, deploy_targets, operation_type):
        self.posts.append((payloads, deploy_targets, operation_type))
        return {"changed": True, "payloads": payloads, "deploy_targets": deploy_targets}


def test_vrf_dependency_filter_is_encoded_once_in_network_query_path():
    requested_paths = []

    class Orchestrator:
        @staticmethod
        def _make_endpoint(endpoint_cls):
            endpoint = endpoint_cls()
            endpoint.fabric_name = "fab1"
            return endpoint

        @staticmethod
        def _request(**kwargs):
            requested_paths.append(kwargs["path"])
            return {"networks": []}

    class Coordinator:
        @staticmethod
        def _new_vrf_orchestrator(_module_args, _strategy):
            return Orchestrator(), {}

    class Strategy:
        fabric_name = "fab1"
        is_multicluster = False
        is_parent = False

    checker = VrfDependencyChecker(Coordinator())

    assert checker.query_networks_for_vrfs({}, Strategy(), ["VRF PRIMARY&50%"], use_filter=True) == []
    assert requested_paths == [
        "/api/v1/manage/fabrics/fab1/networks?max=10000&filter=vrfName%3AVRF%20PRIMARY%2650%25",
    ]


def test_vrf_workflow_coordinator_resolves_strategy_with_gen3_restsend():
    events = []
    module = _Module({"fabric_name": "fab1", "state": "gathered", "config": []}, check_mode=True)

    class FakeResolver:
        def __init__(self, rest_send, fabric_name):
            events.append(("VrfFabricResolver", rest_send, fabric_name))
            self.workflow_trace = [{"event": "fabric_resolver_start"}]

        def resolve(self):
            events.append(("resolve",))
            return _StandaloneStrategy()

    with patch.object(coordinator_mod, "VrfFabricResolver", FakeResolver):
        coordinator = VrfWorkflowCoordinator(module=module)
        strategy = coordinator._resolve_strategy(dict(module.params))

    resolver_rest_send = events[0][1]
    assert strategy.fabric_type == "standalone"
    assert resolver_rest_send.params["check_mode"] is False
    assert resolver_rest_send.timeout == 1
    assert resolver_rest_send.send_interval == 1
    assert events == [("VrfFabricResolver", resolver_rest_send, "fab1"), ("resolve",)]
    assert coordinator.workflow_trace[0]["event"] == "fabric_resolver_start"


def test_vrf_parent_child_task_args_follow_property_state_without_child_deletion():
    """
    # Summary

    Verify merged child intent stays sparse, while authoritative parent states
    replace named child definitions without using child-wide deletion scope.
    """
    strategy = MulticlusterParentVrfStrategy(
        fabric_name="MCFG_R",
        fabric_data={"members": [{"fabricName": "AK-VXLAN", "clusterName": "ND42-REL"}]},
    )

    for state in ("merged", "replaced", "overridden"):
        args = strategy.build_child_task_args(
            child_fabric_name="AK-VXLAN",
            vrf_configs=[{"vrf_name": "BLUE", "adv_host_routes": True}],
            state=state,
        )
        assert args["state"] == ("merged" if state == "merged" else "replaced")

    args = strategy.build_child_task_args(
        child_fabric_name="AK-VXLAN",
        vrf_configs=[{"vrf_name": "BLUE"}],
        state="gathered",
    )
    assert args["state"] == "gathered"


class _ParentStrategy:
    config_model_cls = VrfParentConfigModel
    fabric_data = {"members": [{"fabricName": "AK-VXLAN"}]}
    fabric_name = "msd_p"

    @property
    def fabric_type(self):
        return "multisite_parent"

    @property
    def is_child(self):
        return False

    @property
    def is_parent(self):
        return True

    @property
    def is_multicluster(self):
        return False

    def child_fabric_members(self):
        return ["AK-VXLAN"]

    def build_child_task_args(self, child_fabric_name, vrf_configs, state):
        return {
            "fabric_name": child_fabric_name,
            "state": state,
            "config": vrf_configs,
        }


def test_vrf_parent_parse_accepts_child_trm_for_mvpn_targets():
    """Member-only prerequisites are supplied in the child configuration."""
    coordinator = VrfWorkflowCoordinator(module=_Module({}), strategy=_ParentStrategy())
    parsed = coordinator._parse_config(
        [
            {
                "vrf_name": "BLUE",
                "child_fabric_config": [{"fabric_name": "AK-VXLAN", "trm_enable": True, "import_mvpn_rt": ["65000:1"]}],
            }
        ],
        VrfParentConfigModel,
        "merged",
    )
    assert "trm_enable" not in parsed[0]
    assert parsed[0]["child_fabric_config"][0]["trm_enable"] is True


@pytest.fixture
def child_vrf_trm_controller(monkeypatch):
    """Keep real VRF orchestration and replace only controller responses and parent execution."""
    controller = {
        "inventory": [
            {
                "fabricName": "c1",
                "vrfName": "BLUE",
                "vrfType": "vxlanIbgp",
                "vrfId": 50000,
                "vlanId": 2001,
                "fabricData": {
                    "trmData": {
                        "ipv4Trm": True,
                        "ipv6Trm": True,
                        "v4RpAddress": "10.0.0.2",
                        "v6RpAddress": "2001:db8::2",
                        "loopbackNumber": 5,
                        "l3VniMulticastGroup": "239.1.1.1",
                    }
                },
            }
        ],
        "queries": [],
        "writes": [],
        "requests": [],
        "parents": [],
    }

    def query_all(orchestrator, **_kwargs):
        controller["queries"].append((orchestrator.strategy.fabric_name, orchestrator.strategy.is_multicluster))
        return deepcopy(controller["inventory"])

    def request(orchestrator, **kwargs):
        assert orchestrator.strategy.is_child
        assert kwargs["verb"] == HttpVerbEnum.PUT
        payload = kwargs["data"]
        controller["requests"].append(deepcopy(kwargs))
        controller["writes"].append(payload)
        controller["inventory"][0].update(deepcopy(payload))
        return {}

    def parent_run(_coordinator, module_args, **_kwargs):
        controller["parents"].append(module_args)
        return {"changed": False, "failed": False, "output_level": "normal"}

    monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "query_all", query_all)
    monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "_request", request)
    monkeypatch.setattr(VrfWorkflowCoordinator, "_run_state_machine_with_attachments", parent_run)
    monkeypatch.setattr(VrfWorkflowCoordinator, "_collect_deferred_deploy_payloads", lambda *_args: [])
    return controller


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize(
    "field,value",
    [("rp_address", "10.0.0.1"), ("v6_rp_address", "2001:db8::1"), ("rp_loopback_id", 6), ("import_mvpn_rt", ["65000:1"])],
)
@pytest.mark.parametrize("concrete_child_type", [None, "vxlanIbgp", "vxlanEbgp"])
def test_parent_sparse_child_trm_update_inherits_enabled_state_and_converges(
    strategy_cls, state, field, value, child_vrf_trm_controller, concrete_child_type, monkeypatch
):
    """Sparse TRM edits pass parent parsing and cached child validation without restating toggles."""
    controller = child_vrf_trm_controller
    if concrete_child_type:
        monkeypatch.setitem(vrf_data_models._VRF_MODEL_BY_TYPE, concrete_child_type, _ConcreteVxlanVrfModel)
        controller["inventory"][0]["vrfType"] = concrete_child_type
    multicluster = strategy_cls is MulticlusterParentVrfStrategy
    member = {
        "fabricName": "c1",
        "fabricState": "member",
        "managementType": "vxlanIbgp",
        "manageFabricDetails": {"management": {"type": "vxlanIbgp", "tenantRoutedMulticast": True, "tenantRoutedMulticastIpv6": True}},
    }
    if multicluster:
        member["clusterName"] = "cluster1"
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"members": [member]})
    config = [{"vrf_name": "BLUE", "child_fabric_config": [{"fabric_name": "c1", field: value}]}]
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": strategy.get_argument_spec()}})
    validated = validator.validate({"config": config})
    assert not validated.error_messages

    if state != "merged":
        args = {"fabric_name": "PARENT", "state": state, "config": deepcopy(validated.validated_parameters["config"]), "output_level": "normal"}
        coordinator = VrfWorkflowCoordinator(_Module(args, check_mode=True), strategy)
        with pytest.raises(ValueError, match="require|TRM"):
            coordinator._handle_parent_workflow(args, strategy.fabric_type)
        assert controller["parents"] == []
        assert controller["writes"] == []
        return

    for run, check_mode in enumerate((True, False, False, True)):
        args = {"fabric_name": "PARENT", "state": state, "config": deepcopy(validated.validated_parameters["config"]), "output_level": "normal"}
        coordinator = VrfWorkflowCoordinator(_Module(args, check_mode=check_mode), strategy)
        result = coordinator._handle_parent_workflow(args, strategy.fabric_type)
        assert result["failed"] is False
        assert result["changed"] is (run < 2)
        assert len(controller["writes"]) == (0 if run == 0 else 1)
        assert controller["queries"] == [("c1", multicluster)] * (run + 1)
        assert len(controller["parents"]) == run + 1

    payload = controller["writes"][0]
    assert set(payload) == {"fabricName", "vrfName", "vrfType", "fabricData"}
    assert payload["vrfType"] == (concrete_child_type or "vxlanIbgp")
    public = VrfDataModel.from_response(controller["inventory"][0]).to_gathered_config()
    assert public[field] == value
    assert public["trm_enable"] is True
    assert public["ipv6_trm"] is True
    assert public["underlay_mcast_ip"] == "239.1.1.1"
    assert controller["inventory"][0]["vrfId"] == 50000
    assert controller["inventory"][0]["vlanId"] == 2001
    assert all("rp_address" not in task["config"][0] and "trm_enable" not in task["config"][0] for task in controller["parents"])


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("explicit_member", [False, True])
def test_authoritative_parent_resets_omitted_child_options_and_preserves_parent_context(strategy_cls, state, explicit_member, child_vrf_trm_controller):
    controller = child_vrf_trm_controller
    row = controller["inventory"][0]
    row["coreData"] = {"vrfVlanName": "INHERITED", "mtu": 9000, "routeTargetImport": ["65000:90"]}
    row["fabricData"] = {
        "l3VniWithoutVlan": False,
        "bgpAsOverride": True,
        "bgpAllowAsIn": True,
        "bgpAllowAsInNum": 6,
        "bgpLogNeighborChange": True,
        "bgpPassword": "aabbccdd",
        "bgpPasswordKeyType": "type6",
        "trmData": {"ipv4Trm": True, "v4RpAbsent": True, "l3VniMulticastGroup": "239.1.1.1", "mvpnRouteTargetImport": ["65000:1"]},
    }
    member = {"fabricName": "c1", "fabricState": "member", "managementType": "vxlanIbgp"}
    if strategy_cls is MulticlusterParentVrfStrategy:
        member["clusterName"] = "cluster1"
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"members": [member]})
    config = [{"vrf_name": "BLUE", **({"child_fabric_config": [{"fabric_name": "c1"}]} if explicit_member else {})}]
    inherited = deepcopy(row["coreData"])
    for run, check_mode in enumerate((True, False, False, True)):
        args = {"fabric_name": "PARENT", "state": state, "config": deepcopy(config), "output_level": "normal"}
        result = VrfWorkflowCoordinator(_Module(args, check_mode=check_mode), strategy)._handle_parent_workflow(args, strategy.fabric_type)
        assert not result.get("failed"), result
        assert result["changed"] is (run < 2)
        assert len(controller["writes"]) == (0 if run == 0 else 1)
        assert controller["inventory"][0]["coreData"] == inherited
        assert controller["inventory"][0]["vrfId"] == 50000
        assert controller["inventory"][0]["vlanId"] == 2001
    fabric = controller["writes"][0]["fabricData"]
    assert fabric["bgpAsOverride"] is False
    assert fabric["bgpAllowAsIn"] is False and fabric["bgpAllowAsInNum"] == 3
    assert fabric["trmData"]["ipv4Trm"] is False
    assert "bgpPassword" not in fabric and "bgpPasswordKeyType" not in fabric
    assert not fabric["trmData"].get("mvpnRouteTargetImport")


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("enabled", [False, True])
def test_parent_child_leaking_uses_controller_release_and_converges(strategy_cls, state, enabled, child_vrf_trm_controller):
    controller = child_vrf_trm_controller
    controller["inventory"][0]["fabricData"] = {"enableVrfVpnRouteLeaking": not enabled}
    multicluster = strategy_cls is MulticlusterParentVrfStrategy
    member = {"fabricName": "c1", "fabricState": "member", "managementType": "vxlanIbgp"}
    if multicluster:
        member["clusterName"] = "cluster1"
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"members": [member]})
    validated = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": strategy.get_argument_spec()}}).validate(
        {"config": [{"vrf_name": "BLUE", "child_fabric_config": [{"fabric_name": "c1", "enable_vrf_vpn_route_leaking": enabled}]}]}
    )
    assert not validated.error_messages

    for run, check_mode in enumerate((True, False, False, True)):
        args = {"fabric_name": "PARENT", "state": state, "config": deepcopy(validated.validated_parameters["config"]), "output_level": "normal"}
        coordinator = VrfWorkflowCoordinator(_Module(args, check_mode=check_mode), strategy)
        coordinator._controller_version = "4.3.1.175"
        result = coordinator._handle_parent_workflow(args, strategy.fabric_type)
        assert not result["failed"]
        assert result["changed"] is (run < 2)
        assert len(controller["writes"]) == (0 if run == 0 else 1)
        assert controller["queries"] == [("c1", multicluster)] * (run + 1)

    payload = controller["writes"][0]
    assert set(payload) == {"fabricName", "vrfName", "vrfType", "fabricData"}
    assert payload["fabricData"]["enableVrfVpnRouteLeaking"] is enabled
    assert all("enable_vrf_vpn_route_leaking" not in task["config"][0] for task in controller["parents"])
    endpoint = urlsplit(controller["requests"][0]["path"])
    assert endpoint.path == "/api/v1/manage/fabrics/c1/vrfs/BLUE"
    assert parse_qs(endpoint.query) == ({"clusterName": ["cluster1"]} if multicluster else {})


class _ConcreteVxlanVrfModel(VrfDataModel):
    """Exercise future concrete dispatch without changing the shipping registry."""

    vrf_type: Literal["vxlan", "vxlanIbgp", "vxlanEbgp"] = Field(alias="vrfType")


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("existing_mode", [False, True])
@pytest.mark.parametrize("explicit_mode", [None, False, True])
@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
def test_parent_child_l3vni_mode_preserves_state_and_reuses_inventory(
    *, strategy_cls, state, existing_mode, explicit_mode, vrf_type, child_vrf_trm_controller
):
    """Sparse child mode preservation converges using one inventory snapshot per run."""
    controller = child_vrf_trm_controller
    if vrf_type != "vxlanIbgp":
        controller["inventory"][0]["vrfType"] = vrf_type
    controller["inventory"][0]["fabricData"] = {"l3VniWithoutVlan": existing_mode, "bgpLogNeighborChange": False}
    multicluster = strategy_cls is MulticlusterParentVrfStrategy
    member = {
        "fabricName": "c1",
        "fabricState": "member",
        "managementType": vrf_type,
        "manageFabricDetails": {"management": {"type": vrf_type, "l3VniNoVlanDefaultOption": not existing_mode}},
    }
    if multicluster:
        member["clusterName"] = "cluster1"
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"members": [member]})
    child = {"fabric_name": "c1", "bgp_log_neighbor_change": True}
    if explicit_mode is not None:
        child["l3vni_wo_vlan"] = explicit_mode
    config = [{"vrf_name": "BLUE", "child_fabric_config": [child]}]
    validated = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": strategy.get_argument_spec()}}).validate({"config": config})
    assert not validated.error_messages
    expected = existing_mode if explicit_mode is None else explicit_mode

    for run, check_mode in enumerate((True, False, False, True)):
        args = {"fabric_name": "PARENT", "state": state, "config": deepcopy(validated.validated_parameters["config"]), "output_level": "normal"}
        coordinator = VrfWorkflowCoordinator(_Module(args, check_mode=check_mode), strategy)
        result = coordinator._handle_parent_workflow(args, strategy.fabric_type)
        assert not result["failed"]
        assert result["changed"] is (run < 2)
        assert len(controller["writes"]) == (0 if run == 0 else 1)
        assert controller["queries"] == [("c1", multicluster)] * (run + 1)

    payload = controller["writes"][0]
    assert set(payload) == {"fabricName", "vrfName", "vrfType", "fabricData"}
    assert payload["fabricData"]["l3VniWithoutVlan"] is expected
    assert controller["inventory"][0]["vlanId"] == 2001
    assert all("l3vni_wo_vlan" not in task["config"][0] for task in controller["parents"])


@pytest.mark.parametrize("multicluster", [False, True])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("vrf_type", ["vxlan", "vxlanIbgp", "vxlanEbgp"])
def test_sparse_new_child_type_uses_cached_fabric_context(multicluster, state, vrf_type, child_vrf_trm_controller, monkeypatch):
    controller = child_vrf_trm_controller
    controller["inventory"] = []
    monkeypatch.setitem(vrf_data_models._VRF_MODEL_BY_TYPE, vrf_type, _ConcreteVxlanVrfModel)
    strategy = ChildVrfStrategy(
        fabric_name="c1",
        fabric_data={"management": {"type": vrf_type}},
        cluster_name="cluster1" if multicluster else None,
    )
    config = [{"vrf_name": "BLUE", "bgp_log_neighbor_change": False}]
    module = _Module({"fabric_name": "c1", "state": state, "config": config, "output_level": "info"}, check_mode=True)
    coordinator = VrfWorkflowCoordinator(module, strategy)
    sm, original_config, original_state = coordinator._new_state_machine(module.params)
    try:
        proposed = sm.proposed.get(("BLUE", "c1"))
        assert isinstance(proposed, _ConcreteVxlanVrfModel)
        payload = proposed.to_payload(exclude_unset=True)
        assert {key: value for key, value in payload.items() if key != "fabricData"} == {
            "fabricName": "c1",
            "vrfName": "BLUE",
            "vrfType": vrf_type,
        }
        assert payload["fabricData"]["bgpLogNeighborChange"] is False
        if state == "merged":
            assert payload["fabricData"] == {"bgpLogNeighborChange": False}
        else:
            assert payload["fabricData"]["bgpAllowAsInNum"] == 3
            assert payload["fabricData"]["trmData"]["ipv4Trm"] is False
        assert sm.output.format()["proposed"][0]["vrf_type"] == vrf_type
        assert controller["queries"] == [("c1", multicluster)]
        assert controller["writes"] == []
    finally:
        coordinator._restore_state_machine_params(original_config, original_state)
    assert module.params["config"] is config


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("child_state", ["disabled", "absent", "explicit_false"])
def test_parent_sparse_child_rp_requires_effective_trm_before_parent_work(strategy_cls, child_state, child_vrf_trm_controller):
    """An unavailable or explicitly disabled prerequisite fails before any parent or child write."""
    controller = child_vrf_trm_controller
    child = {"fabric_name": "c1", "rp_address": "10.0.0.1"}
    if child_state == "disabled":
        controller["inventory"][0]["fabricData"]["trmData"] = {"ipv4Trm": False, "ipv6Trm": False}
    elif child_state == "absent":
        controller["inventory"] = []
    else:
        child["trm_enable"] = False
    strategy = strategy_cls(
        fabric_name="PARENT",
        fabric_data={"members": [{"fabricName": "c1", "fabricState": "member", "managementType": "vxlanIbgp"}]},
    )
    for check_mode in (False, True):
        args = {"fabric_name": "PARENT", "state": "merged", "config": [{"vrf_name": "BLUE", "child_fabric_config": [child]}]}
        coordinator = VrfWorkflowCoordinator(_Module(args, check_mode=check_mode), strategy)
        with pytest.raises(ValidationError, match="rp_address requires trm_enable=True on the child"):
            coordinator._handle_parent_workflow(args, strategy.fabric_type)
    assert controller["parents"] == []
    assert controller["writes"] == []


class _McfgParentStrategy(_ParentStrategy):
    fabric_data = {"members": [{"fabricName": "nacfab", "clusterName": "ND42-REL"}]}
    fabric_name = "MCFG_C"

    @property
    def fabric_type(self):
        return "multicluster_parent"

    @property
    def is_multicluster(self):
        return True


class _StandaloneStrategy:
    config_model_cls = VrfConfigModel
    fabric_type = "standalone"
    fabric_name = "AK-VXLAN"

    @property
    def is_child(self):
        return False

    @property
    def is_parent(self):
        return False

    @property
    def is_multicluster(self):
        return False


class _FabricDefaultStrategy(_StandaloneStrategy):
    fabric_data = {"manageFabricDetails": {"management": {"l3VniNoVlanDefaultOption": True}}}


@pytest.fixture
def external_vrf_workflow(monkeypatch):
    """Run real argspec/coordinator/CRUD against release-shaped External readback."""
    stored = []
    requests = []

    def run(*, vrf_type, version, state, config, check_mode=False, bindings=None):
        accepted = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": vrf_standalone_argument_spec()}}).validate(
            {"config": [{**entry, "deploy": False} for entry in config]}
        )
        assert not accepted.error_messages
        args = {"fabric_name": "ISN", "state": state, "config": deepcopy(accepted.validated_parameters["config"]), "output_level": "debug"}
        original = deepcopy(args)
        coordinator = VrfWorkflowCoordinator(
            _Module(deepcopy(args), check_mode=check_mode), StandaloneVrfStrategy(fabric_name="ISN", fabric_data={"management": {"type": vrf_type}})
        )

        def rest_send(params):
            rest = RestSend(params)
            rest.controller_version = version
            return rest

        def request(orchestrator, **kwargs):
            requests.append(kwargs)
            path = urlsplit(kwargs["path"]).path
            if bindings is not None:
                if path.endswith("/switches"):
                    assert path.endswith("/fabrics/ISN/switches")
                    return {"switches": [{"switchId": "SW1", "fabricManagementIp": "192.0.2.10"}]}
                if path.endswith("/vrfAttachments/query"):
                    return {"attachments": deepcopy(bindings)}
                if path.endswith("/vrfAttachments"):
                    assert not check_mode
                    for binding in kwargs["data"]["attachments"]:
                        assert set(binding) == {"vrfName", "switchId", "attach"}
                        bindings[:] = [dict(binding, status="notApplicable")]
                    orchestrator.rest_send.result_current = {"success": True, "changed": True}
                    orchestrator._register_api_call(path, kwargs["verb"], kwargs["operation_type"], kwargs["data"])  # pylint: disable=protected-access
                    return {}
                if path.endswith("/vrfActions/deploy"):
                    assert not check_mode
                    assert kwargs["data"] == {"vrfNames": ["BLUE"], "switchIds": ["SW1"]}
                    return {}
            if kwargs["verb"] == HttpVerbEnum.GET:
                if "/networks" in kwargs["path"]:
                    return {"networks": []}
                return {"vrfs": deepcopy(stored)}
            assert not check_mode
            if kwargs["path"].endswith("/vrfActions/remove"):
                stored[:] = [item for item in stored if item["vrfName"] not in kwargs["data"]["vrfNames"]]
                return {}
            payloads = kwargs["data"]["vrfs"] if kwargs["verb"] == HttpVerbEnum.POST else [kwargs["data"]]
            for payload in payloads:
                assert payload["fabricName"] == "ISN"
                assert payload["vrfType"] == vrf_type
                assert set(payload) <= {"fabricName", "vrfName", "vrfType", "description"}
                if version == "4.2.1.10":
                    assert kwargs["verb"] == HttpVerbEnum.POST, "The known-broken External PUT must never be sent"
                    assert "description" not in payload
                saved = deepcopy(payload)
                if saved.get("description") == "":
                    saved.pop("description")
                stored[:] = [item for item in stored if item["vrfName"] != saved["vrfName"]] + [saved]
            return {}

        monkeypatch.setattr(coordinator, "_new_rest_send", rest_send)
        monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "_request", request)
        if bindings is None:
            monkeypatch.setattr(coordinator, "_current_attachment_details_ignore_missing", lambda *_args: [])
        requests.clear()
        try:
            result = coordinator._handle_standalone_workflow(args, "standalone")
            assert not result.get("failed")
            return result
        finally:
            assert coordinator.module.params == original

    return run, stored, requests


@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_external_connectivity_bindings_reuse_workflow_without_definition_updates(external_vrf_workflow, version, state):
    run, stored, requests = external_vrf_workflow
    original = {"fabricName": "ISN", "vrfName": "BLUE", "vrfType": "externalConnectivity"}
    stored.append(original.copy())
    bindings = []

    def verify(entry, operation_state, attach):
        payload = {"vrfName": "BLUE", "switchId": "SW1", "attach": attach}
        for check_mode, changed in ((True, True), (False, True), (False, False), (True, False)):
            result = run(vrf_type="externalConnectivity", version=version, state=operation_state, config=[entry], check_mode=check_mode, bindings=bindings)
            assert result["changed"] is changed
            assert stored == [original]
            assert not any(request["verb"] == HttpVerbEnum.PUT for request in requests)
            writes = [request for request in requests if request["path"].endswith("/vrfAttachments")]
            assert [request["data"] for request in writes] == ([{"attachments": [payload]}] if changed and not check_mode else [])
            if check_mode and changed:
                assert result["check_mode_attachment_payloads"] == [payload]
            if attach and changed and not check_mode:
                bindings[0].update(vlanId=2022, instanceValues={"loopbackId": 3}, extraConfig="owned elsewhere", peerSwitchId="SW2")

    verify({"vrf_name": "BLUE", "attach": [{"ip_address": "192.0.2.10"}]}, state, True)
    verify({"vrf_name": "BLUE", "attach": []}, "replaced", False)


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "vrf_type,ip,match",
    [
        ("externalConnectivity", "192.0.2.11", "Unable to resolve attach.ip_address"),
        ("vxlanExternal", "192.0.2.10", "unsupported options: attach"),
    ],
)
def test_external_vrf_wrong_fabric_or_switch_fails_before_writes(external_vrf_workflow, check_mode, vrf_type, ip, match):
    run, stored, requests = external_vrf_workflow
    with pytest.raises((AssertionError, ValueError), match=match):
        run(
            vrf_type=vrf_type,
            version="4.3.1.175",
            state="merged",
            config=[{"vrf_name": "BLUE", "attach": [{"ip_address": ip}]}],
            check_mode=check_mode,
            bindings=[],
        )
    assert not stored
    assert all(request["verb"] == HttpVerbEnum.GET for request in requests)


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("version", ["4.2.1.10", None])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("description", ["probe", ""])
@pytest.mark.parametrize("exists", [False, True])
def test_external_vrf_unsupported_descriptions_fail_before_any_write(*, external_vrf_workflow, vrf_type, version, state, check_mode, description, exists):
    run, stored, requests = external_vrf_workflow
    if exists:
        stored.append({"fabricName": "ISN", "vrfName": "BLUE", "vrfType": vrf_type})
    before = deepcopy(stored)
    with pytest.raises(ValueError, match=r"requires ND 4\.3\.1 or later"):
        run(
            vrf_type=vrf_type,
            version=version,
            state=state,
            config=[{"vrf_name": "NEW_FIRST"}, {"vrf_name": "BLUE", "vrf_description": description}],
            check_mode=check_mode,
        )
    assert stored == before
    assert len(requests) == 1 and requests[0]["verb"] == HttpVerbEnum.GET


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("version", ["4.2.1.10", None])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_external_vrf_name_only_creation_and_repeats_remain_supported(external_vrf_workflow, vrf_type, version, state):
    run, stored, requests = external_vrf_workflow
    config = [{"vrf_name": "BLUE"}]
    for check_mode, expected in ((True, True), (False, True), (False, False), (True, False)):
        assert run(vrf_type=vrf_type, version=version, state=state, config=config, check_mode=check_mode)["changed"] is expected
        assert sum(item["verb"] == HttpVerbEnum.GET for item in requests) == 1
        assert sum(item["verb"] != HttpVerbEnum.GET for item in requests) == int(expected and not check_mode)
    assert stored == [{"fabricName": "ISN", "vrfName": "BLUE", "vrfType": vrf_type}]


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_external_vrf_43_description_lifecycle_converges(external_vrf_workflow, vrf_type, state):
    run, stored, requests = external_vrf_workflow
    for description in ("probe", "probe2", ""):
        config = [{"vrf_name": "BLUE", "vrf_description": description}]
        for check_mode, expected in ((True, True), (False, True), (False, False), (True, False)):
            assert run(vrf_type=vrf_type, version="4.3.1.175", state=state, config=config, check_mode=check_mode)["changed"] is expected
            assert sum(item["verb"] == HttpVerbEnum.GET for item in requests) == 1
            assert sum(item["verb"] != HttpVerbEnum.GET for item in requests) == int(expected and not check_mode)
        assert stored[0].get("description", "") == description


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_external_vrf_43_omitted_description_preserves_state_semantics(external_vrf_workflow, vrf_type, state):
    run, stored, requests = external_vrf_workflow
    stored.append({"fabricName": "ISN", "vrfName": "BLUE", "vrfType": vrf_type, "description": "probe"})
    changed = state != "merged"
    for check_mode, expected in ((True, changed), (False, changed), (False, False), (True, False)):
        assert run(vrf_type=vrf_type, version="4.3.1.175", state=state, config=[{"vrf_name": "BLUE"}], check_mode=check_mode)["changed"] is expected
        assert sum(item["verb"] == HttpVerbEnum.GET for item in requests) == 1
        assert sum(item["verb"] != HttpVerbEnum.GET for item in requests) == int(expected and not check_mode)
    assert stored[0].get("description", "") == ("probe" if state == "merged" else "")


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_vrf_42_blocks_any_in_place_update(external_vrf_workflow, vrf_type, state, check_mode):
    """Even an unexpected echoed description cannot permit an authoritative PUT."""
    run, stored, requests = external_vrf_workflow
    stored.append({"fabricName": "ISN", "vrfName": "BLUE", "vrfType": vrf_type, "description": "unexpected readback"})
    before = deepcopy(stored)
    if state == "merged":
        assert not run(vrf_type=vrf_type, version="4.2.1.10", state=state, config=[{"vrf_name": "BLUE"}], check_mode=check_mode)["changed"]
    else:
        with pytest.raises(ValueError, match="an in-place update requires ND 4.3.1 or later"):
            run(vrf_type=vrf_type, version="4.2.1.10", state=state, config=[{"vrf_name": "BLUE"}], check_mode=check_mode)
    assert stored == before
    assert len(requests) == 1 and requests[0]["verb"] == HttpVerbEnum.GET


@pytest.mark.parametrize("vrf_type", ["externalConnectivity", "vxlanExternal"])
@pytest.mark.parametrize("state", ["gathered", "deleted"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_vrf_42_read_delete_selectors_ignore_description(external_vrf_workflow, vrf_type, state, check_mode):
    run, stored, requests = external_vrf_workflow
    stored.append({"fabricName": "ISN", "vrfName": "BLUE", "vrfType": vrf_type})
    result = run(vrf_type=vrf_type, version="4.2.1.10", state=state, config=[{"vrf_name": "BLUE", "vrf_description": "unobservable"}], check_mode=check_mode)
    assert result["changed"] is (state == "deleted")
    writes = [item for item in requests if item["verb"] != HttpVerbEnum.GET]
    assert len(writes) == int(state == "deleted" and not check_mode)
    assert all(item["path"].endswith("/vrfActions/remove") for item in writes)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged", "gathered", "deleted"])
def test_vrf_parsing_leaves_l3vni_creation_default_until_inventory_lookup(state):
    """Parsing must not turn a fabric creation default into requested mode."""
    coordinator = VrfWorkflowCoordinator(module=_Module({}), strategy=_FabricDefaultStrategy())
    assert "l3vni_wo_vlan" not in coordinator._parse_config([{"vrf_name": "BLUE"}], VrfConfigModel, state)[0]
    assert coordinator._parse_config([{"vrf_name": "BLUE", "vlan_id": 2001}], VrfConfigModel, state)[0]["vlan_id"] == 2001
    assert coordinator._parse_config([{"vrf_name": "BLUE", "l3vni_wo_vlan": False}], VrfConfigModel, state)[0]["l3vni_wo_vlan"] is False


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_vrf_parent_does_not_inject_fabric_l3vni_default(state):
    coordinator = VrfWorkflowCoordinator(module=_Module({}), strategy=_ParentStrategy())
    parsed = coordinator._parse_config([{"vrf_name": "BLUE", "vlan_id": 2001}], VrfParentConfigModel, state)
    assert "l3vni_wo_vlan" not in parsed[0]
    assert parsed[0]["vlan_id"] == 2001


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize(
    "existing_mode,fabric_default,fields,expected",
    [
        (None, True, {}, True),
        (None, False, {}, False),
        (None, None, {}, None),
        (None, True, {"vlan_id": 2001}, False),
        (None, True, {"vrf_vlan_name": "BLUE_VLAN"}, False),
        (None, True, {"vrf_intf_desc": "BLUE SVI"}, False),
        (False, True, {}, False),
        (True, False, {}, True),
        ("unreported", True, {}, None),
        (True, True, {"vlan_id": 2001}, False),
        (False, False, {"l3vni_wo_vlan": True}, True),
        (True, True, {"l3vni_wo_vlan": False}, False),
    ],
)
def test_vrf_l3vni_workflow_create_update_and_repeat(*, state, check_mode, vrf_type, existing_mode, fabric_default, fields, expected, monkeypatch):
    """Actual parsing, CRUD, check-mode planning and normalized repeats obey mode precedence."""
    entry = {"vrf_name": "BLUE", "vrf_id": 50001, "deploy": False, **fields}
    accepted = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": vrf_standalone_argument_spec()}}).validate({"config": [entry]})
    assert not accepted.error_messages
    current = {"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfId": 50001, "vrfType": vrf_type}
    if existing_mode == "unreported":
        current["vlanId"] = 2001
    else:
        current["fabricData"] = {"l3VniWithoutVlan": existing_mode}
    stored = [current] if existing_mode is not None else []
    requests = []

    def request(_self, **kwargs):
        requests.append(kwargs)
        if kwargs["verb"] == HttpVerbEnum.GET:
            return {"vrfs": deepcopy(stored)}
        assert not check_mode
        assert kwargs["verb"] in (HttpVerbEnum.POST, HttpVerbEnum.PUT)
        payload = deepcopy(kwargs["data"]["vrfs"][0] if kwargs["verb"] == HttpVerbEnum.POST else kwargs["data"])
        if expected is None:
            assert "l3VniWithoutVlan" not in payload.get("fabricData", {})
            if existing_mode == "unreported":
                assert payload["vlanId"] == 2001
        else:
            assert payload["fabricData"]["l3VniWithoutVlan"] is expected
        if expected is True:
            assert "vlanId" not in payload
            assert not {"vrfVlanName", "vrfInterfaceDescription", "mtu", "ipv6LinkLocal"}.intersection(payload.get("coreData") or {})
            payload.setdefault("coreData", {}).update({"mtu": 9216, "ipv6LinkLocal": True})
        stored[:] = [payload]
        return {}

    monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "_request", request)
    strategy = StandaloneVrfStrategy(fabric_name="AK-VXLAN", fabric_data={"management": {"type": vrf_type, "l3VniNoVlanDefaultOption": fabric_default}})

    def run():
        module_args = {"fabric_name": "AK-VXLAN", "state": state, "config": deepcopy(accepted.validated_parameters["config"]), "output_level": "debug"}
        coordinator = VrfWorkflowCoordinator(_Module(deepcopy(module_args), check_mode=check_mode), strategy)
        monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
        monkeypatch.setattr(coordinator, "_current_attachment_details_ignore_missing", lambda *_args: [])
        plan_attachments = coordinator._desired_attachment_map

        def desired_attachments(args, active_strategy):
            assert args["config"][0].get("l3vni_wo_vlan") is expected
            return plan_attachments(args, active_strategy)

        monkeypatch.setattr(coordinator, "_desired_attachment_map", desired_attachments)
        result = coordinator._handle_standalone_workflow(module_args, "standalone")
        assert not result.get("failed")
        assert (result["proposed"][0].get("fabric_data") or {}).get("l3VniWithoutVlan") is expected
        return result

    first = run()
    # This minimal fixture omits core defaults that an authoritative definition explicitly applies.
    changed = (
        state != "merged"
        or existing_mode is None
        or (existing_mode != "unreported" and existing_mode is not expected)
        or any(key in fields for key in ("vlan_id", "vrf_vlan_name", "vrf_intf_desc"))
    )
    assert first["changed"] is changed
    assert sum(item["verb"] == HttpVerbEnum.GET for item in requests) == 1
    assert sum(item["verb"] != HttpVerbEnum.GET for item in requests) == int(changed and not check_mode)
    if check_mode:
        assert run()["changed"] is changed
    else:
        requests.clear()
        assert run()["changed"] is False
        assert len(requests) == 1 and requests[0]["verb"] == HttpVerbEnum.GET


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "field,value", [("vlan_id", 2001), ("vrf_vlan_name", "BLUE_VLAN"), ("vrf_intf_desc", "BLUE SVI"), ("vrf_int_mtu", 9216), ("ipv6_linklocal_enable", False)]
)
def test_vrf_explicit_no_vlan_rejects_svi_before_any_write(state, check_mode, field, value, monkeypatch):
    """Explicit contradictions still fail before CRUD in normal and check mode."""
    module_args = {"fabric_name": "AK-VXLAN", "state": state, "config": [{"vrf_name": "BLUE", "l3vni_wo_vlan": True, field: value}]}
    strategy = StandaloneVrfStrategy(fabric_name="AK-VXLAN", fabric_data={"management": {"l3VniNoVlanDefaultOption": True}})
    coordinator = VrfWorkflowCoordinator(_Module(deepcopy(module_args), check_mode=check_mode), strategy)
    requests = []

    def request(_self, **kwargs):
        requests.append(kwargs)
        assert kwargs["verb"] == HttpVerbEnum.GET
        return {"vrfs": []}

    monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "_request", request)
    monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
    with pytest.raises((AssertionError, ValidationError), match=field):
        coordinator._handle_standalone_workflow(module_args, "standalone")
    assert len(requests) == int(state == "merged")
    assert coordinator.module.params == module_args


@pytest.mark.parametrize("vrf_type", ["aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_ai_vrf_saved_no_vlan_mode_rejects_svi_mtu_before_write(vrf_type, check_mode, monkeypatch):
    args = {"fabric_name": "AK-VXLAN", "state": "merged", "config": [{"vrf_name": "BLUE", "vrf_int_mtu": 9000}]}
    strategy = StandaloneVrfStrategy(fabric_name="AK-VXLAN", fabric_data={"management": {"type": vrf_type, "l3VniNoVlanDefaultOption": False}})
    coordinator = VrfWorkflowCoordinator(_Module(deepcopy(args), check_mode=check_mode), strategy)
    requests = []

    def request(_self, **kwargs):
        requests.append(kwargs["verb"])
        assert kwargs["verb"] == HttpVerbEnum.GET
        return {"vrfs": [{"fabricName": "AK-VXLAN", "vrfName": "BLUE", "vrfId": 50001, "vrfType": vrf_type, "fabricData": {"l3VniWithoutVlan": True}}]}

    monkeypatch.setattr(coordinator_mod.NDVrfOrchestrator, "_request", request)
    monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
    with pytest.raises((AssertionError, ValidationError), match="vrf_int_mtu"):
        coordinator._handle_standalone_workflow(args, "standalone")
    assert requests == [HttpVerbEnum.GET]


def test_standalone_merged_parsing_defers_cross_field_dependencies():
    coordinator = VrfWorkflowCoordinator(_Module({}), _StandaloneStrategy())
    intent = {"vrf_name": "BLUE", "rp_address": "192.0.2.9"}
    assert coordinator._parse_config([intent], VrfConfigModel, "merged") == [intent]
    with pytest.raises(AssertionError, match="require trm_enable=True"):
        coordinator._parse_config([intent], VrfConfigModel, "replaced")


class _ChildStrategy:
    config_model_cls = VrfConfigModel
    fabric_type = "multisite_child"
    fabric_name = "AK-VXLAN"

    @property
    def is_child(self):
        return True

    @property
    def is_parent(self):
        return False


class _Results:
    def __init__(self):
        self.finalized = 0

    def build_final_result(self):
        self.finalized += 1
        return {}


class _AttachmentQueryOrchestrator:
    def __init__(self, strategy, responses):
        self.strategy = strategy
        self.responses = responses
        self.requests = []
        self.rest_send = RestSend({"check_mode": False})
        self.request_check_modes = []

    def _make_endpoint(self, endpoint_cls):
        endpoint = endpoint_cls()
        endpoint.fabric_name = self.strategy.fabric_name
        return endpoint

    def _request(self, **kwargs):
        self.requests.append(kwargs)
        self.request_check_modes.append(self.rest_send.check_mode)
        return self.responses.pop(0)


class _ExistingVrf:
    def __init__(self, vrf_name):
        self.vrf_name = vrf_name


class _FakeStateMachine:
    def __init__(self, calls, existing=None):
        self.existing = existing or []
        self.calls = calls
        self.state = None

    def manage_state(self):
        self.calls.append(("manage_state", self.state))


class _ReplacedVrfCoordinator:
    def __init__(self, existing=None, initial_attachment_details=None, post_attachment_details=None, check_mode=False):
        self.module = _Module({"state": "replaced"}, check_mode=check_mode)
        self.calls = []
        self.attachments = VrfAttachmentManager(self)
        self.initial_attachment_details = initial_attachment_details or []
        self.post_attachment_details = post_attachment_details or []
        self.state_machine = _FakeStateMachine(self.calls, existing=existing)
        self.posted_payloads = []

    @staticmethod
    def _desired_attachment_map(module_args, _strategy):
        desired = {}
        for vrf in module_args.get("config") or []:
            vrf_name = vrf.get("vrf_name")
            for attachment in vrf.get("attach") or []:
                switch_id = attachment.get("switch_id")
                desired[(vrf_name, switch_id)] = {"vrfName": vrf_name, "switchId": switch_id, "attach": True}
        return desired

    @staticmethod
    def _configured_vrf_names(config):
        return [vrf["vrf_name"] for vrf in config]

    def _new_state_machine(self, module_args, _strategy):
        self.state_machine.state = module_args["state"]
        self.calls.append(("new_state_machine",))
        return self.state_machine, "original-config", "original-state"

    @staticmethod
    def _preflight_fabric_features(*_args, **_kwargs):
        pass

    def _current_attachment_details_ignore_missing(self, _module_args, _strategy, vrf_names):
        self.calls.append(("initial_query", vrf_names))
        return list(self.initial_attachment_details)

    @staticmethod
    def _attachment_map_from_details(attachments, vrf_names=None):
        return VrfAttachmentManager.attachment_map_from_details(attachments, vrf_names)

    def _current_attachment_details(self, _module_args, _strategy, vrf_names):
        self.calls.append(("post_query", vrf_names))
        return list(self.post_attachment_details)

    def _apply_attachment_phase(self, module_args, strategy, phase, desired=None, current_vrf_names=None, current=None, attachment_details=None, *, plan=None):
        trace = self.attachments.apply_phase(module_args, strategy, phase, desired, current_vrf_names, current, attachment_details, plan=plan)
        self.calls.append((phase, current_vrf_names, trace.get("current"), trace.get("desired")))
        return trace

    @staticmethod
    def _expand_desired_attachments_with_vpc_peers(desired, attachment_details):
        return VrfAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, attachment_details)

    def _planned_detach_payloads(self, state, config, current, desired):
        return self.attachments.planned_detach_payloads(state, config, current, desired)

    @staticmethod
    def _attachment_matches(existing, desired):
        return VrfAttachmentManager.attachment_matches(existing, desired)

    @staticmethod
    def _record_deploy_target(deploy_targets, vrf_name, switch_id):
        VrfAttachmentManager.record_deploy_target(deploy_targets, vrf_name, switch_id)

    def _post_vrf_attachments(self, _module_args, _strategy, payloads, deploy_targets, operation_type):
        self.posted_payloads.append({"payloads": payloads, "deploy_targets": deploy_targets, "operation_type": operation_type})
        return {"changed": bool(payloads), "failed": False, "payloads": payloads, "deploy_targets": deploy_targets}

    @staticmethod
    def _format_state_machine_output(_state_machine):
        return {"changed": True, "failed": False, "after": [{"vrf_name": "BLUE"}]}

    @staticmethod
    def _merge_api_trace(result, trace, prepend=False):
        if prepend:
            result.setdefault("prepended", []).append(trace)
        if trace.get("changed"):
            result["changed"] = True

    @staticmethod
    def _build_deploy_payloads(_config, *_target_maps):
        return []

    @staticmethod
    def _build_pending_vrf_deploy_payloads(_result, _config, _module_args, _strategy, _existing_names=None):
        return []

    def _restore_state_machine_params(self, original_config, original_state):
        self.calls.append(("restore", original_config, original_state))

    def _trace(self, event, **_details):
        self.calls.append(("trace", event))


class _StagedVrfCoordinator:
    def __init__(self):
        self.module = _Module({"state": "staged"})
        self.attachments = VrfAttachmentManager(self)
        self.calls = []
        self.state_machine = _FakeStateMachine(self.calls, existing=[_ExistingVrf("BLUE"), _ExistingVrf("OMIT")])
        self.current_attachment_details = [
            {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
            {"vrfName": "BLUE", "switchId": "SERIAL2", "attach": True},
            {"vrfName": "OMIT", "switchId": "SERIAL3", "attach": True},
        ]

    @staticmethod
    def _desired_attachment_map(_module_args, _strategy):
        return {("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}}

    @staticmethod
    def _configured_vrf_names(config):
        return [vrf["vrf_name"] for vrf in config]

    def _new_state_machine(self, module_args, _strategy):
        self.state_machine.state = module_args["state"]
        self.calls.append(("new_state_machine", module_args["state"], list(module_args.get("config") or [])))
        return self.state_machine, "original-config", "original-state"

    @staticmethod
    def _preflight_fabric_features(*_args, **_kwargs):
        pass

    def _current_attachment_details_ignore_missing(self, _module_args, _strategy, vrf_names):
        self.calls.append(("attachment_query", vrf_names))
        return list(self.current_attachment_details)

    @staticmethod
    def _attachment_map_from_details(attachments, vrf_names=None):
        return VrfAttachmentManager.attachment_map_from_details(attachments, vrf_names)

    @staticmethod
    def _planned_detach_payloads(state, config, current, desired):
        return VrfAttachmentManager(None).planned_detach_payloads(state, config, current, desired)

    _expand_desired_attachments_with_vpc_peers = staticmethod(VrfAttachmentManager.expand_desired_attachments_with_vpc_peers)
    _attachment_matches = staticmethod(VrfAttachmentManager.attachment_matches)
    _record_deploy_target = staticmethod(VrfAttachmentManager.record_deploy_target)

    @staticmethod
    def _filter_attachment_details_by_vrf(attachments, vrf_names):
        return VrfAttachmentManager.filter_attachment_details_by_vrf(attachments, vrf_names)

    def _ensure_vrfs_have_no_networks(self, _module_args, _strategy, vrf_names):
        raise AssertionError(f"staged must not run VRF deletion dependency checks: {vrf_names}")

    def _apply_deleted_attachment_phase(self, _module_args, _strategy, vrf_names, attachment_details=None):
        self.calls.append(("omitted_detach", vrf_names, attachment_details))
        return {"changed": True, "payloads": [{"vrfName": vrf_names[0], "switchId": "SERIAL3", "attach": False}], "deploy_targets": {}}

    def _apply_attachment_phase(self, module_args, _strategy, phase, desired=None, current_vrf_names=None, current=None, attachment_details=None, **_kwargs):
        self.calls.append(("attachment_phase", phase, module_args["state"], current_vrf_names, current, attachment_details))
        if phase == "pre":
            return {
                "changed": True,
                "payloads": VrfAttachmentManager(self).planned_detach_payloads(module_args["state"], module_args.get("config") or [], current, desired),
                "current": current,
                "desired": desired,
                "deploy_targets": {},
            }
        return {"changed": False, "payloads": [], "current": current, "desired": desired, "deploy_targets": {}}

    @staticmethod
    def _format_state_machine_output(_state_machine):
        return {"changed": True, "failed": False, "after": [{"vrf_name": "BLUE"}]}

    @staticmethod
    def _merge_api_trace(result, trace, prepend=False):
        if prepend:
            result.setdefault("prepended", []).append(trace)
        if trace.get("changed"):
            result["changed"] = True

    @staticmethod
    def _build_deploy_payloads(_config, *_target_maps):
        raise AssertionError("staged must not build deploy payloads")

    @staticmethod
    def _build_pending_vrf_deploy_payloads(_result, _config, _module_args, _strategy, _existing_names=None):
        raise AssertionError("staged must not build pending deploy payloads")

    def _restore_state_machine_params(self, original_config, original_state):
        self.calls.append(("restore", original_config, original_state))

    def _trace(self, event, **_details):
        self.calls.append(("trace", event))


def _unattached_vpc_attachment_rows(vrf_name="BLUE", switch_id="SERIAL1", peer_switch_id="SERIAL2"):
    return [
        {
            "vrfName": vrf_name,
            "switchId": switch_id,
            "peerSwitchId": peer_switch_id,
            "attach": False,
            "status": "notApplicable",
        },
        {
            "vrfName": vrf_name,
            "switchId": peer_switch_id,
            "peerSwitchId": switch_id,
            "attach": False,
            "status": "notApplicable",
        },
    ]


def test_vrf_attachment_manager_staged_detaches_like_overridden():
    manager = VrfAttachmentManager(_AttachmentCoordinator())
    current = {
        ("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
        ("BLUE", "SERIAL2"): {"vrfName": "BLUE", "switchId": "SERIAL2", "attach": True},
    }
    desired = {("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}}

    assert manager.planned_detach_payloads("staged", [{"vrf_name": "BLUE"}], current, desired) == [{"vrfName": "BLUE", "switchId": "SERIAL2", "attach": False}]


def test_vrf_attachment_manager_staged_pre_phase_posts_detach():
    coordinator = _StagedVrfAttachmentCoordinator()
    manager = VrfAttachmentManager(coordinator)

    trace = manager.apply_phase(
        {"state": "staged", "config": [{"vrf_name": "BLUE"}]},
        _StandaloneStrategy(),
        phase="pre",
        desired={},
        current_vrf_names=["BLUE"],
        current={("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}},
        attachment_details=[{"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}],
    )

    assert trace["payloads"] == [{"vrfName": "BLUE", "switchId": "SERIAL1", "attach": False}]
    assert coordinator.posts[0][0] == trace["payloads"]
    assert ("vrf_attachment_phase_skip", {"phase": "pre", "reason": "state_not_pre_detach"}) not in coordinator.traces


def test_vrf_attachment_manager_staged_post_phase_posts_attach():
    coordinator = _StagedVrfAttachmentCoordinator()
    manager = VrfAttachmentManager(coordinator)
    desired = {("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}}

    trace = manager.apply_phase(
        {"state": "staged", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
        phase="post",
        desired=desired,
        current_vrf_names=["BLUE"],
        current={},
        attachment_details=[{"vrfName": "BLUE", "switchId": "SERIAL1", "attach": False}],
    )

    assert trace["payloads"] == [{"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}]
    assert coordinator.posts[0][0] == trace["payloads"]
    assert ("vrf_attachment_phase_skip", {"phase": "post", "reason": "state_not_post_attach"}) not in coordinator.traces


def test_vrf_staged_detaches_omitted_vrfs_without_running_overridden_crud_delete():
    coordinator = _StagedVrfCoordinator()
    state_machine = VrfStateMachine(coordinator)

    config = [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]

    result = state_machine.run({"state": "staged", "config": config}, _StandaloneStrategy())

    assert result["changed"] is True
    assert coordinator.calls.count(("new_state_machine", "staged", config)) == 1
    assert not any(call[0] == "new_state_machine" and call[1] == "overridden" for call in coordinator.calls)
    assert not any(call[0] == "new_state_machine" and call[1] == "replaced" for call in coordinator.calls)
    assert ("manage_state", "replaced") in coordinator.calls
    assert ("attachment_query", ["BLUE", "OMIT"]) in coordinator.calls
    assert (
        "omitted_detach",
        ["OMIT"],
        [{"vrfName": "OMIT", "switchId": "SERIAL3", "attach": True}],
    ) in coordinator.calls


def test_vrf_replaced_first_create_with_attachment_skips_missing_pre_query():
    """
    # Summary

    Verify first-create state=replaced does not query attachments for a VRF
    that is absent before CRUD creation.
    """
    coordinator = _ReplacedVrfCoordinator(post_attachment_details=_unattached_vpc_attachment_rows())
    state_machine = VrfStateMachine(coordinator)

    result = state_machine.run(
        {"state": "replaced", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
    )

    assert result["changed"] is True
    assert ("initial_query", []) not in coordinator.calls
    assert ("post_query", ["BLUE"]) in coordinator.calls
    assert ("manage_state", "replaced") in coordinator.calls
    assert coordinator.posted_payloads[-1]["payloads"] == [
        {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
    ]


@pytest.mark.parametrize("check_mode", [False, True])
def test_vrf_feature_preflight_rejects_before_replaced_attachment_or_crud(check_mode):
    coordinator = _ReplacedVrfCoordinator()
    coordinator.module.check_mode = check_mode

    def reject_feature(*_args, **_kwargs):
        raise ValueError("fabric feature disabled")

    coordinator._preflight_fabric_features = reject_feature

    with pytest.raises(ValueError, match="fabric feature disabled"):
        VrfStateMachine(coordinator).run(
            {"state": "replaced", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
            _StandaloneStrategy(),
        )

    assert not any(call[0] in ("pre", "post", "manage_state") for call in coordinator.calls)


def test_vrf_replaced_existing_unattached_vpc_posts_only_named_member():
    """
    # Summary

    Verify state=replaced preserves attach=false vPC query rows for existing
    VRFs so ND can add the unnamed peer from the named member's POST.
    """
    coordinator = _ReplacedVrfCoordinator(
        existing=[_ExistingVrf("BLUE")],
        initial_attachment_details=_unattached_vpc_attachment_rows(),
    )
    state_machine = VrfStateMachine(coordinator)

    result = state_machine.run(
        {"state": "replaced", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
    )

    assert result["changed"] is True
    assert ("initial_query", ["BLUE"]) in coordinator.calls
    assert ("post_query", ["BLUE"]) not in coordinator.calls
    assert coordinator.posted_payloads[-1]["payloads"] == [
        {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
    ]


def test_vrf_first_attach_preserves_named_member_after_staged_detach():
    coordinator = _ReplacedVrfCoordinator(
        existing=[_ExistingVrf("BLUE")],
        initial_attachment_details=_unattached_vpc_attachment_rows() + [{"vrfName": "BLUE", "switchId": "SERIAL9", "attach": True}],
    )

    result = VrfStateMachine(coordinator).run(
        {"state": "staged", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
    )

    assert result["changed"] is True
    assert [post["payloads"] for post in coordinator.posted_payloads] == [
        [{"vrfName": "BLUE", "switchId": "SERIAL9", "attach": False}],
        [{"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}],
    ]


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("deploy", [False, True])
@pytest.mark.parametrize("missing_direction", [None, 0, 1])
def test_vrf_replaced_sends_saved_vpc_peer_without_adding_a_deploy_target(check_mode, deploy, missing_direction, monkeypatch):
    details = _unattached_vpc_attachment_rows()
    for index, row in enumerate(details, 1):
        row.update(attach=True, instanceValues={"routeTargetImport": [f"65000:{index}"]}, extraConfig=f"! switch {index}")
    if missing_direction is not None:
        details[missing_direction].pop("peerSwitchId")
    coordinator = _ReplacedVrfCoordinator(
        existing=[_ExistingVrf("BLUE")],
        initial_attachment_details=details,
        check_mode=check_mode,
    )
    validated = []
    validate = coordinator.attachments._saved_peers_for_vpc_updates

    def validate_before_crud(*args):
        assert not any(call[0] == "manage_state" for call in coordinator.calls)
        assert not coordinator.posted_payloads
        saved = validate(*args)
        validated.append(saved)
        return saved

    monkeypatch.setattr(coordinator.attachments, "_saved_peers_for_vpc_updates", validate_before_crud)

    VrfStateMachine(coordinator).run(
        {"state": "replaced", "config": [{"vrf_name": "BLUE", "deploy": deploy, "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
    )

    (post,) = coordinator.posted_payloads
    assert validated == [[post["payloads"][1]]]
    assert post["payloads"] == [
        {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True, "instanceValues": {}, "extraConfig": ""},
        {"vrfName": "BLUE", "switchId": "SERIAL2", "attach": True, "instanceValues": {"routeTargetImport": ["65000:2"]}, "extraConfig": "! switch 2"},
    ]
    assert post["deploy_targets"] == ({"BLUE": {"SERIAL1"}} if deploy else {})
    assert ("initial_query", ["BLUE"]) in coordinator.calls
    assert ("post_query", ["BLUE"]) not in coordinator.calls


def _saved_vpc_vrf_rows():
    source, peer = _unattached_vpc_attachment_rows()
    source.update(attach=True, vlanId=2001, extraConfig="! source", instanceValues={"loopbackId": 1, "loopbackIpv4Address": "198.18.0.1"})
    peer.update(attach=True, vlanId=2001, extraConfig="! peer", instanceValues={"loopbackId": 2, "loopbackIpv4Address": "198.18.0.2"})
    return source, peer


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("change_both", [False, True])
@pytest.mark.parametrize("peer_pending", [False, True])
def test_vrf_vpc_update_sends_both_rows_in_one_post_and_repeat_is_unchanged(check_mode, change_both, peer_pending, monkeypatch):
    source, peer = _saved_vpc_vrf_rows()
    peer["status"] = "pending" if peer_pending else "inSync"
    peer["instanceValues"].update(routeTargetImport=["65000:2"], smartSwitch=False, hypershieldConnectivityStatus="notApplicable")
    peer["extensionValues"] = [{"interfaceName": "Ethernet1/9", "dot1qId": 2001, "neighborAsn": "65009", "autoPeerConfig": False}]
    saved_options = {key: value for key, value in peer["instanceValues"].items() if key not in {"smartSwitch", "hypershieldConnectivityStatus"}}
    expected_extension = {key: value for key, value in peer["extensionValues"][0].items() if key != "autoPeerConfig"}
    strategy = StandaloneVrfStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module_args = {"state": "replaced", "config": [{"vrf_name": "BLUE"}]}
    coordinator = VrfWorkflowCoordinator(module=_Module(module_args, check_mode=check_mode), strategy=strategy)
    current = VrfAttachmentManager.attachment_map_from_details([source, peer])
    desired = {
        ("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True, "extraConfig": "! desired source"},
    }
    if change_both:
        desired[("BLUE", "SERIAL2")] = {"vrfName": "BLUE", "switchId": "SERIAL2", "attach": True, "extraConfig": "! desired peer"}
    requests = []

    class Controller:
        @staticmethod
        def _make_endpoint(endpoint_cls):
            endpoint = endpoint_cls()
            endpoint.fabric_name = "fab1"
            return endpoint

        @staticmethod
        def _request(**kwargs):
            requests.append(kwargs)
            batch = kwargs["data"]["attachments"]
            written = {row["switchId"] for row in batch}
            for row in batch:
                existing = current[(row["vrfName"], row["switchId"])]
                if existing["peerSwitchId"] not in written:
                    current[(row["vrfName"], existing["peerSwitchId"])].update(instanceValues={}, extraConfig="")
                existing.update(deepcopy(row))
            return {"results": [{"vrfName": "BLUE", "switchId": serial, "status": "success"} for serial in written]}

    monkeypatch.setattr(coordinator, "_new_vrf_orchestrator", lambda *_args: (Controller(), None))
    monkeypatch.setattr(coordinator, "_finalize_api_trace", lambda _results, targets: {"changed": True, "deploy_targets": targets})
    original = deepcopy(current)
    trace = coordinator._apply_attachment_phase(module_args, strategy, phase="post", desired=desired, current=current)

    assert trace["changed"]
    assert trace["deploy_targets"] == {"BLUE": {"SERIAL1", "SERIAL2"} if change_both else {"SERIAL1"}}
    assert trace.get("peer_replay_deploy_exclusions", {}) == ({} if change_both or peer_pending else {"BLUE": {"SERIAL2"}})
    if check_mode:
        assert not requests and current == original
        batch = trace["check_mode_attachment_payloads"]
    else:
        (request,) = requests
        assert request["path"] == "/api/v1/manage/fabrics/fab1/vrfAttachments"
        batch = request["data"]["attachments"]
    assert [row["switchId"] for row in batch] == ["SERIAL1", "SERIAL2"]
    assert batch[0]["extraConfig"] == "! desired source"
    if change_both:
        assert batch[1]["extraConfig"] == "! desired peer" and batch[1]["instanceValues"] == {}
    else:
        assert batch[1] == {
            "vrfName": "BLUE",
            "switchId": "SERIAL2",
            "attach": True,
            "vlanId": 2001,
            "instanceValues": saved_options,
            "extraConfig": "! peer",
            "extensionValues": [expected_extension],
        }
    if not check_mode:
        assert coordinator._apply_attachment_phase(module_args, strategy, phase="post", desired=desired, current=current) == {}
        assert len(requests) == 1


@pytest.mark.parametrize("problem", ["missing", "wrong_peer", "self_peer", "unsupported_value", "invalid_value", "incomplete_loopback"])
def test_vrf_vpc_existing_update_refuses_unsafe_saved_peer_before_post(problem):
    source, peer = _saved_vpc_vrf_rows()
    rows = [source, peer]
    if problem == "missing":
        rows.pop()
    elif problem == "wrong_peer":
        peer["peerSwitchId"] = "OTHER"
    elif problem == "self_peer":
        source["peerSwitchId"] = "SERIAL1"
    elif problem == "unsupported_value":
        peer["instanceValues"]["enableVrfVpnRouteLeaking"] = True
    elif problem == "invalid_value":
        peer["instanceValues"]["loopbackIpv4Address"] = "not-an-address"
    else:
        peer["instanceValues"].pop("loopbackIpv4Address")
    coordinator = _StagedVrfAttachmentCoordinator()
    manager = VrfAttachmentManager(coordinator)
    desired = {("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True, "extraConfig": "! desired"}}
    message = "conflicting vPC peer metadata" if problem in ("wrong_peer", "self_peer") else "Cannot safely update VRF 'BLUE' on 'SERIAL1': vPC peer 'SERIAL2'"
    with pytest.raises(ValueError, match=message):
        manager.apply_phase(
            {"state": "replaced", "config": [{"vrf_name": "BLUE"}]},
            _StandaloneStrategy(),
            phase="post",
            desired=desired,
            current=manager.attachment_map_from_details(rows),
            attachment_details=rows,
        )
    assert not coordinator.posts


def test_vrf_vpc_preservation_does_not_replay_an_observed_unattached_peer():
    source, peer = _saved_vpc_vrf_rows()
    peer["attach"] = False
    update = {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True, "extraConfig": "! desired"}
    current = VrfAttachmentManager.attachment_map_from_details([source, peer])
    assert not VrfAttachmentManager._saved_peers_for_vpc_updates([update], current, [source, peer])


@pytest.mark.parametrize("existing_attached", [False, True])
def test_vrf_replaced_batches_existing_and_new_vpc_attachments(existing_attached):
    """
    # Summary

    Verify mixed replaced input combines pre-CRUD raw rows for existing VRFs
    with post-CRUD raw rows for newly-created VRFs.
    """
    coordinator = _ReplacedVrfCoordinator(
        existing=[_ExistingVrf("BLUE")],
        initial_attachment_details=_saved_vpc_vrf_rows() if existing_attached else _unattached_vpc_attachment_rows(),
        post_attachment_details=_unattached_vpc_attachment_rows("GREEN", "SERIAL3", "SERIAL4"),
    )
    state_machine = VrfStateMachine(coordinator)

    result = state_machine.run(
        {
            "state": "replaced",
            "config": [
                {"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]},
                {"vrf_name": "GREEN", "attach": [{"switch_id": "SERIAL3"}]},
            ],
        },
        _StandaloneStrategy(),
    )

    assert result["changed"] is True
    assert ("initial_query", ["BLUE"]) in coordinator.calls
    assert ("post_query", ["GREEN"]) in coordinator.calls
    (post,) = coordinator.posted_payloads
    blue = {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True}
    green = {"vrfName": "GREEN", "switchId": "SERIAL3", "attach": True}
    if existing_attached:
        assert post["payloads"] == [
            {**blue, "vlanId": 2001, "instanceValues": {}, "extraConfig": ""},
            {
                "vrfName": "BLUE",
                "switchId": "SERIAL2",
                "attach": True,
                "vlanId": 2001,
                "instanceValues": {"loopbackId": 2, "loopbackIpv4Address": "198.18.0.2"},
                "extraConfig": "! peer",
            },
            green,
        ]
    else:
        assert post["payloads"] == [blue, green]
    assert post["deploy_targets"] == {
        "BLUE": {"SERIAL1"} if existing_attached else {"SERIAL1", "SERIAL2"},
        "GREEN": {"SERIAL3", "SERIAL4"},
    }


def test_vrf_replaced_check_mode_existing_unattached_vpc_previews_only_named_member():
    """
    # Summary

    Verify check mode previews the same single attachment row for a confirmed
    unbound pair.
    """
    coordinator = _ReplacedVrfCoordinator(
        existing=[_ExistingVrf("BLUE")],
        initial_attachment_details=_unattached_vpc_attachment_rows(),
        check_mode=True,
    )
    state_machine = VrfStateMachine(coordinator)

    result = state_machine.run(
        {"state": "replaced", "config": [{"vrf_name": "BLUE", "attach": [{"switch_id": "SERIAL1"}]}]},
        _StandaloneStrategy(),
    )

    assert result["changed"] is True
    assert ("post_query", ["BLUE"]) not in coordinator.calls
    assert coordinator.posted_payloads[-1]["payloads"] == [
        {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
    ]


def test_vrf_attachment_query_chunks_large_vrf_name_sets():
    class Coordinator:
        def __init__(self):
            self.queried_chunks = []

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            self.queried_chunks.append(vrf_names)
            return []

    coordinator = Coordinator()
    manager = VrfAttachmentManager(coordinator=coordinator)
    manager.delete_wait_chunk_size = 2

    result = manager.current_attachment_details_ignore_missing(
        {},
        _StandaloneStrategy(),
        [f"vrf-{index}" for index in range(5)],
    )

    assert result == []
    assert coordinator.queried_chunks == [["vrf-0", "vrf-1"], ["vrf-2", "vrf-3"], ["vrf-4"]]


def test_vrf_delete_wait_timeout_ignores_removed_override_and_scales_adaptively_without_connection():
    class Coordinator:
        module = type("Module", (), {"params": {"timeout": 600}})()

    manager = VrfAttachmentManager(coordinator=Coordinator())

    # Stale top-level timeout values no longer override this internal wait policy.
    assert manager._delete_wait_timeout(1) == 600
    assert manager._delete_wait_timeout(30) == 600
    assert manager._delete_wait_timeout(31) == 630
    assert manager._delete_wait_timeout(6000) == 900


def test_vrf_delete_wait_uses_scoped_vrf_query_and_attachment_gate():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    class Coordinator:
        module = Module()

        def __init__(self):
            self.queried_names = []
            self.queried_attachments = []

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            self.queried_attachments.append(vrf_names)
            return [
                {"vrfName": "OTHER", "switchId": "OTHER-SWITCH", "attach": True, "status": "pending"},
                {"vrfName": "BLUE", "switchId": "FDO123", "attach": False, "status": "notApplicable"},
            ]

        def _query_current_vrfs_by_names(self, _module_args, _strategy, vrf_names):
            self.queried_names.append(vrf_names)
            return [{"vrfName": "BLUE", "vrfStatus": "notApplicable"}]

        def _query_current_vrfs(self, *_args):
            raise AssertionError("delete readiness must use scoped VRF queries")

    coordinator = Coordinator()
    manager = VrfAttachmentManager(coordinator=coordinator)

    manager.wait_for_vrfs_delete_ready(
        {},
        _StandaloneStrategy(),
        ["BLUE"],
    )

    assert coordinator.queried_attachments == [["BLUE"]]
    assert coordinator.queried_names == [["BLUE"]]


def test_vrf_delete_wait_blocks_on_pending_attachment_even_when_vrf_status_is_ready():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs)

    class Coordinator:
        module = Module()

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return [{"vrfName": "BLUE", "switchId": "FDO123", "attach": False, "status": "pending"}]

        def _query_current_vrfs_by_names(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return [{"vrfName": "BLUE", "vrfStatus": "notApplicable"}]

    manager = VrfAttachmentManager(coordinator=Coordinator())
    manager.delete_wait_base_timeout = 0
    manager.delete_wait_extra_chunk_timeout = 0
    manager.delete_wait_max_timeout = 0
    manager.delete_wait_delay = 0
    manager.undeploy_retry_attempts = 0

    with pytest.raises(RuntimeError, match="last_attachment_blockers"):
        manager.wait_for_vrfs_delete_ready(
            {},
            _StandaloneStrategy(),
            ["BLUE"],
        )


def test_vrf_delete_wait_does_not_retry_name_only_without_switch_targets():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return []

        def _query_current_vrfs_by_names(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return [{"vrfName": "BLUE", "vrfStatus": "pending"}]

    manager = VrfAttachmentManager(coordinator=Coordinator())
    manager.delete_wait_base_timeout = 0
    manager.delete_wait_extra_chunk_timeout = 0
    manager.delete_wait_max_timeout = 0
    manager.delete_wait_delay = 0
    manager.undeploy_retry_attempts = 1
    deploy_payloads = []
    manager.deploy_vrf_attachments = lambda _module_args, _strategy, payload: deploy_payloads.append(payload)

    with pytest.raises(RuntimeError, match="Timed out waiting for VRFs"):
        manager.wait_for_vrfs_delete_ready(
            {},
            _StandaloneStrategy(),
            ["BLUE"],
        )

    assert deploy_payloads == []


@pytest.mark.parametrize(
    "source,status,switch_id",
    [
        ("attachment", "failed", "FDO123"),
        ("attachment", "outOfSync", "FDO123"),
        ("attachment", "failed", None),
        ("attachment", "outOfSync", None),
        ("vrf", "failed", None),
        ("vrf", "outOfSync", None),
    ],
)
def test_vrf_delete_wait_retries_and_blocks_failed_or_out_of_sync_status(source, status, switch_id):
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs)

    class Coordinator:
        module = Module()

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return [{"vrfName": "BLUE", "switchId": switch_id, "attach": False, "status": status}] if source == "attachment" else []

        def _query_current_vrfs_by_names(self, _module_args, _strategy, vrf_names):
            assert vrf_names == ["BLUE"]
            return [{"vrfName": "BLUE", "vrfStatus": status if source == "vrf" else "notApplicable"}]

    manager = VrfAttachmentManager(coordinator=Coordinator())
    manager.delete_wait_base_timeout = 0
    manager.delete_wait_extra_chunk_timeout = 0
    manager.delete_wait_max_timeout = 0
    manager.delete_wait_delay = 0
    manager.undeploy_retry_attempts = 1
    deploy_payloads = []
    manager.deploy_vrf_attachments = lambda _module_args, _strategy, payload: deploy_payloads.append(payload)

    with pytest.raises(RuntimeError, match="Timed out waiting for VRFs"):
        manager.wait_for_vrfs_delete_ready(
            {},
            _StandaloneStrategy(),
            ["BLUE"],
        )

    expected = [{"vrfNames": ["BLUE"], "switchIds": [switch_id]}] if switch_id else []
    assert deploy_payloads == expected


@pytest.mark.parametrize(
    "attachment,expected_status,blocks",
    [
        ({}, "", False),
        ({"attach": True}, "", True),
        ({"attach": "true"}, "", True),
        ({"attach": False, "configStatus": "notApplicable"}, "notApplicable", False),
        ({"attach": False, "status": "pending"}, "pending", True),
    ],
)
def test_vrf_delete_attachment_status_selection_and_blocking(attachment, expected_status, blocks):
    assert VrfAttachmentManager.attachment_status(attachment) == expected_status
    assert VrfAttachmentManager.attachment_blocks_delete(attachment) is blocks


def test_vrf_switch_resolution_skips_inventory_when_no_attachment_ips_are_requested():
    manager = VrfAttachmentManager(_StagedVrfAttachmentCoordinator())
    assert manager.resolve_switch_ids({}, _StandaloneStrategy(), [{"vrf_name": "BLUE", "attach": [{}]}]) == {}


def test_vrf_delete_wait_retries_duplicate_rows_only_once_per_poll():
    polls = []
    deployments = []

    class Coordinator:
        module = _Module({})

        @staticmethod
        def _current_attachment_details(_module_args, _strategy, _names):
            polls.append("poll")
            if len(polls) <= 2:
                row = {"vrfName": "BLUE", "switchId": "S1", "attach": False, "status": "pending"}
                return [row, dict(row)]
            return []

        @staticmethod
        def _query_current_vrfs_by_names(_module_args, _strategy, _names):
            return [{"vrfName": "BLUE", "vrfStatus": "notApplicable"}]

    manager = VrfAttachmentManager(Coordinator())
    manager.undeploy_retry_attempts = 2
    manager.delete_wait_delay = 0
    manager._delete_wait_deadline = lambda _count: (float("inf"), 1)
    manager.deploy_vrf_attachments = lambda _args, _strategy, payload: deployments.append(payload)
    with patch("ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_attachment_manager.time.sleep") as sleep:
        manager.wait_for_vrfs_delete_ready({}, _StandaloneStrategy(), ["BLUE"])
    assert polls == ["poll", "poll", "poll"]
    assert deployments == [{"vrfNames": ["BLUE"], "switchIds": ["S1"]}] * 2
    assert sleep.call_count == 2


def test_vrf_gathered_output_uses_public_config_shape():
    model = VrfDataModel.from_response(
        {
            "fabricName": "fab1",
            "vrfName": "BLUE_VRF",
            "vrfStatus": "deployed",
            "vrfId": 50001,
            "vlanId": 2001,
            "vrfType": "vxlan",
            "coreData": {
                "vrfVlanName": "BLUE_VLAN",
                "vrfInterfaceDescription": "blue vrf svi",
                "vrfDescription": "blue tenant vrf",
                "mtu": 9000,
                "routingTag": 12345,
                "vrfRouteMap": "FABRIC-RMAP-REDIST-SUBNET",
                "v6VrfRouteMap": "FABRIC-RMAP-REDIST-SUBNET",
                "maxBgpPaths": 2,
                "maxIbgpPaths": 3,
                "ipv6LinkLocal": True,
                "disableRtAuto": True,
                "routeTargetImport": ["65000:1"],
                "routeTargetExport": ["65000:2"],
                "evpnRouteTargetImport": ["65000:3"],
                "evpnRouteTargetExport": ["65000:4"],
            },
            "fabricData": {
                "l3VniWithoutVlan": False,
                "advertiseHostRoute": True,
                "advertiseDefaultRoute": False,
                "configureStaticDefaultRoute": False,
                "netflow": True,
                "netflowMonitor": "VRF_MON",
                "trmData": {
                    "ipv4Trm": True,
                    "v4RpAbsent": True,
                    "l3VniMulticastGroup": "239.1.1.21",
                    "trmOnBgw": True,
                    "mvpnRouteTargetImport": ["65000:5"],
                    "mvpnRouteTargetExport": ["65000:6"],
                },
            },
        }
    )
    output = NDOutput(output_level="normal", state="gathered")
    output.assign(
        after=NDConfigCollection(VrfDataModel, [model]),
        gathered_spec=VrfDataModel.get_argument_spec()["config"]["options"],
    )

    gathered = output.format()["gathered"][0]

    for internal_key in ("fabric_name", "vrf_status", "vrf_type", "core_data", "fabric_data"):
        assert internal_key not in gathered
    assert gathered["vrf_name"] == "BLUE_VRF"
    assert gathered["vrf_vlan_name"] == "BLUE_VLAN"
    assert gathered["vrf_intf_desc"] == "blue vrf svi"
    assert gathered["vrf_int_mtu"] == 9000
    assert gathered["nf_monitor"] == "VRF_MON"
    assert gathered["underlay_mcast_ip"] == "239.1.1.21"
    VrfConfigModel.from_config(gathered)


def test_vrf_attachment_query_missing_fallback_uses_unscoped_read():
    class Coordinator:
        def __init__(self):
            self.queried_names = []

        def _current_attachment_details(self, _module_args, _strategy, vrf_names):
            self.queried_names.append(vrf_names)
            if vrf_names == ["BLUE", "RED"]:
                raise Exception("VRF(s) not found in fabric")
            return [
                {"vrfName": "BLUE", "switchId": "SW1"},
                {"vrfName": "GREEN", "switchId": "SW2"},
            ]

        @staticmethod
        def _is_vrf_not_found_error(error):
            return VrfAttachmentManager.is_vrf_not_found_error(error)

    coordinator = Coordinator()
    manager = VrfAttachmentManager(coordinator=coordinator)

    result = manager.current_attachment_details_ignore_missing(
        {},
        _StandaloneStrategy(),
        ["BLUE", "RED"],
    )

    assert result == [{"vrfName": "BLUE", "switchId": "SW1"}]
    assert coordinator.queried_names == [["BLUE", "RED"], None]


def test_vrf_attachment_query_walks_paginated_results():
    strategy = _StandaloneStrategy()
    responses = [
        {
            "attachments": [{"vrfName": "BLUE", "switchId": "SW1"}],
            "meta": {"counts": {"remaining": 1, "total": 2}},
        },
        {
            "attachments": [{"vrfName": "BLUE", "switchId": "SW2"}],
            "meta": {"counts": {"remaining": 0, "total": 2}},
        },
    ]
    orchestrator = _AttachmentQueryOrchestrator(strategy, responses)
    orchestrator.rest_send.check_mode = True
    results = _Results()

    class Coordinator:
        def _new_vrf_orchestrator(self, _module_args, _strategy):
            return orchestrator, results

    manager = VrfAttachmentManager(coordinator=Coordinator())
    manager.attachment_query_page_size = 1

    assert manager.current_attachment_details({}, strategy, ["BLUE"]) == [
        {"vrfName": "BLUE", "switchId": "SW1"},
        {"vrfName": "BLUE", "switchId": "SW2"},
    ]
    assert orchestrator.requests[0]["path"].endswith("/vrfAttachments/query?offset=0&max=1&includeAll=true")
    assert orchestrator.requests[1]["path"].endswith("/vrfAttachments/query?offset=1&max=1&includeAll=true")
    assert orchestrator.requests[0]["data"] == {"vrfNames": ["BLUE"]}
    assert orchestrator.request_check_modes == [False, False]
    assert orchestrator.rest_send.check_mode is True
    assert results.finalized == 2


def test_vrf_attachment_query_restores_check_mode_after_failure():
    strategy = _StandaloneStrategy()
    orchestrator = _AttachmentQueryOrchestrator(strategy, [])
    orchestrator.rest_send.check_mode = True
    results = _Results()

    class Coordinator:
        def _new_vrf_orchestrator(self, _module_args, _strategy):
            return orchestrator, results

    with pytest.raises(IndexError):
        VrfAttachmentManager(Coordinator()).current_attachment_details({}, strategy, ["BLUE"])
    assert orchestrator.request_check_modes == [False]
    assert orchestrator.rest_send.check_mode is True
    assert results.finalized == 0


def test_vrf_workflow_coordinator_00001_arg_spec_blocks_invalid_child_suboptions():
    """
    # Summary

    Verify the wired parent config spec keeps child_fabric_config constrained
    to child-supported fields.
    """
    spec = vrf_parent_argument_spec()
    child_spec = spec["child_fabric_config"]["options"]

    assert "vlan_id" not in child_spec
    assert "attach" not in child_spec
    assert "deploy" not in child_spec
    assert "child_fabric_config" not in child_spec
    assert "default" not in spec["child_fabric_config"]


def test_vrf_workflow_coordinator_00002_standalone_rejects_child_fabric_config():
    """
    # Summary

    Verify parent-only child_fabric_config is blocked after fabric resolution
    when the target fabric is standalone.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "child_fabric_config": [{"fabric_name": "child"}],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_StandaloneStrategy(),
    )

    try:
        coordinator._validate_topology_argument_scope(module_args, "standalone")
    except AssertionError as exc:
        assert "child_fabric_config is only valid" in exc.args[0]["msg"]
    else:
        raise AssertionError("standalone child_fabric_config was not rejected")


def test_vrf_workflow_coordinator_00003_child_rejects_direct_attach():
    """
    # Summary

    Verify direct child-fabric tasks reject parent-level attachment input
    before workflow execution.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "gathered",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "attach": [{"ip_address": "192.0.2.10"}],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ChildStrategy(),
    )

    try:
        coordinator._validate_topology_argument_scope(module_args, "multisite_child")
    except AssertionError as exc:
        assert "attach is not valid" in exc.args[0]["msg"]
    else:
        raise AssertionError("child attach was not rejected")


def test_vrf_parent_rejects_child_only_fields_for_msd_and_mcfg():
    """Both parent topologies use the same typed ownership rule."""
    for strategy in (_ParentStrategy(), _McfgParentStrategy()):
        coordinator = VrfWorkflowCoordinator(_Module({}), strategy)
        with pytest.raises(AssertionError, match="must be set under child_fabric_config"):
            coordinator._parse_config(
                [{"vrf_name": "BLUE", "vrf_id": 50001, "adv_host_routes": True, "trm_enable": True, "netflow_enable": False}],
                VrfParentConfigModel,
                "merged",
            )


def test_vrf_workflow_coordinator_000038_attachment_match_treats_missing_extra_config_as_empty():
    """
    # Summary

    Verify attach idempotence is not broken when ND returns empty extraConfig
    but the playbook omitted freeform_config.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "extraConfig": "",
    }
    desired = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
    }

    assert VrfAttachmentManager.attachment_matches(existing, desired) is True


def test_vrf_workflow_coordinator_attachment_match_detects_vlan_id_change():
    """
    # Summary

    Verify VRF attachment idempotency treats vlanId as attachment intent.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "vlanId": 2001,
        "extraConfig": "",
    }
    desired = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "vlanId": 2002,
    }

    assert VrfAttachmentManager.attachment_matches(existing, desired) is False


def test_vrf_workflow_coordinator_planned_attach_payloads_includes_vlan_only_change():
    """
    # Summary

    Verify a changed vlanId schedules a new attachment payload.
    """
    manager = VrfAttachmentManager(_AttachmentCoordinator())
    current = {
        ("ansible-vrf", "FDO123"): {
            "vrfName": "ansible-vrf",
            "switchId": "FDO123",
            "attach": True,
            "vlanId": 2001,
            "extraConfig": "",
        }
    }
    desired = {
        ("ansible-vrf", "FDO123"): {
            "vrfName": "ansible-vrf",
            "switchId": "FDO123",
            "attach": True,
            "vlanId": 2002,
        }
    }

    assert manager.planned_attach_payloads(current, desired) == [desired[("ansible-vrf", "FDO123")]]


def test_vrf_workflow_coordinator_attachment_match_ignores_auto_vlan_when_vlan_unset():
    """
    # Summary

    Verify omitted vlan_id keeps ND auto-allocated VLAN idempotency.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "vlanId": 2301,
    }
    desired = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
    }

    assert VrfAttachmentManager.attachment_matches(existing, desired) is True


def test_vrf_workflow_coordinator_attachment_match_detects_l3vni_without_vlan_transition():
    """
    # Summary

    Verify l3vni_wo_vlan intent treats an existing attachment VLAN as drift.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "vlanId": 2301,
    }
    desired = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        VrfAttachmentManager.clear_vlan_id_intent_key: True,
    }

    assert VrfAttachmentManager.attachment_matches(existing, desired) is False


def test_vrf_workflow_coordinator_attachment_match_compares_extra_config_only_when_supplied():
    """
    # Summary

    Verify omitted freeform_config is not treated as an implicit clear.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "extraConfig": "interface loopback10\n description keep",
    }
    omitted = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
    }
    explicit_clear = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "extraConfig": "",
    }

    assert VrfAttachmentManager.attachment_matches(existing, omitted) is True
    assert VrfAttachmentManager.attachment_matches(existing, explicit_clear) is False


def test_vrf_workflow_coordinator_attachment_match_compares_complete_effective_options():
    """
    # Summary

    Verify the comparator recognizes cleared siblings in complete effective options.
    """
    existing = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "instanceValues": {
            "dpuSecure": True,
            "loopbackId": 10,
        },
    }
    omitted = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
    }
    explicit_clear = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "instanceValues": {},
    }
    explicit_subset = {
        "vrfName": "ansible-vrf",
        "switchId": "FDO123",
        "attach": True,
        "instanceValues": {
            "dpuSecure": True,
        },
    }

    assert VrfAttachmentManager.attachment_matches(existing, omitted) is True
    assert VrfAttachmentManager.attachment_matches(existing, explicit_clear) is False
    assert VrfAttachmentManager.attachment_matches(existing, explicit_subset) is False


def test_vrf_workflow_coordinator_00004_child_write_ignores_null_parser_defaults():
    """
    # Summary

    Verify parser-added null values for parent-scoped fields do not mask the
    direct-child write rejection message.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "vrf_id": 9008053,
                "child_fabric_config": None,
                "attach": None,
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ChildStrategy(),
    )

    try:
        coordinator.run()
    except AssertionError as exc:
        msg = exc.args[0]["msg"]
        assert "Only state='gathered' is allowed on child fabrics" in msg
        assert "child_fabric_config is only valid" not in msg
    else:
        raise AssertionError("child write was not rejected")


def test_vrf_workflow_coordinator_00005_attach_fields_map_to_api_payload():
    """
    # Summary

    Verify attachment_options DPU fields and attach-level freeform_config are
    mapped to the correct Manage API attachment payload locations.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "attach": [
                    {
                        "ip_address": "192.0.2.10",
                        "freeform_config": "interface loopback10\n description test",
                        "attachment_options": {
                            "dpu_secure": True,
                            "dpu_affinity": "dpu1",
                            "loopback_id": 10,
                            "loopback_ipv4_address": "10.10.10.10",
                            "import_vpn_rt": ["65000:10"],
                        },
                    }
                ],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_StandaloneStrategy(),
    )

    object.__setattr__(coordinator, "_resolve_switch_ids", lambda *_args: {"192.0.2.10": "FDO123"})

    desired = coordinator._desired_attachment_map(module_args, _StandaloneStrategy())
    payload = desired[("ansible-vrf", "FDO123")]

    assert payload["extraConfig"] == "interface loopback10\n description test"
    assert payload["instanceValues"]["dpuSecure"] is True
    assert payload["instanceValues"]["dpuAffinity"] == "dpu1"
    assert payload["instanceValues"]["loopbackId"] == 10
    assert payload["instanceValues"]["loopbackIpv4Address"] == "10.10.10.10"
    assert payload["instanceValues"]["routeTargetImport"] == ["65000:10"]


def test_vrf_workflow_coordinator_attachment_options_do_not_emit_dpu_secure_default():
    """
    # Summary

    Verify VRF attachment instanceValues do not emit the smart-switch
    dpuSecure default unless the user explicitly sets it.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "attach": [
                    {
                        "ip_address": "192.0.2.10",
                        "attachment_options": {
                            "loopback_id": 10,
                        },
                    }
                ],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_StandaloneStrategy(),
    )

    object.__setattr__(coordinator, "_resolve_switch_ids", lambda *_args: {"192.0.2.10": "FDO123"})

    desired = coordinator._desired_attachment_map(module_args, _StandaloneStrategy())

    assert desired[("ansible-vrf", "FDO123")]["instanceValues"] == {
        "loopbackId": 10,
    }


def test_vrf_workflow_coordinator_explicit_false_dpu_secure_is_preserved():
    """
    # Summary

    Verify explicit dpu_secure: false is still sent as user intent.
    """
    module_args = {
        "fabric_name": "AK-VXLAN",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "attach": [
                    {
                        "ip_address": "192.0.2.10",
                        "attachment_options": {
                            "dpu_secure": False,
                            "loopback_id": 10,
                        },
                    }
                ],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_StandaloneStrategy(),
    )

    object.__setattr__(coordinator, "_resolve_switch_ids", lambda *_args: {"192.0.2.10": "FDO123"})

    desired = coordinator._desired_attachment_map(module_args, _StandaloneStrategy())

    assert desired[("ansible-vrf", "FDO123")]["instanceValues"] == {
        "dpuSecure": False,
        "loopbackId": 10,
    }


def test_vrf_attachment_post_preserves_only_requested_dpu_secure():
    """
    # Summary

    Verify final VRF attachment POST omits unrequested dpuSecure and preserves
    explicit dpuSecure false.
    """
    calls = []

    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def _new_vrf_orchestrator(self, _module_args, _strategy):
            class Orchestrator:
                def _make_endpoint(self, endpoint_cls):
                    return endpoint_cls(fabric_name="fab1")

                def _request(self, **kwargs):
                    calls.append(kwargs)
                    return {"results": [{"status": "success"}]}

            return Orchestrator(), {}

        def _finalize_api_trace(self, _results, deploy_targets=None):
            return {"changed": True, "failed": False, "deploy_targets": deploy_targets or {}}

    manager = VrfAttachmentManager(Coordinator())
    payloads = [
        {
            "vrfName": "BLUE",
            "switchId": "SERIAL1",
            "attach": True,
            "instanceValues": {"routeTargetImport": ["65000:101"]},
        },
        {
            "vrfName": "GREEN",
            "switchId": "SERIAL2",
            "attach": True,
            "instanceValues": {"dpuSecure": False, "routeTargetImport": ["65000:102"]},
        },
    ]

    manager.post_vrf_attachments({}, _StandaloneStrategy(), payloads, {}, OperationType.CREATE)

    assert calls[0]["data"] == {
        "attachments": [
            {
                "vrfName": "BLUE",
                "switchId": "SERIAL1",
                "instanceValues": {"routeTargetImport": ["65000:101"]},
                "attach": True,
            },
            {
                "vrfName": "GREEN",
                "switchId": "SERIAL2",
                "instanceValues": {"dpuSecure": False, "routeTargetImport": ["65000:102"]},
                "attach": True,
            },
        ]
    }


def test_vrf_workflow_coordinator_00010_parent_child_results_keep_state_machine_shape():
    """
    # Summary

    Verify MSD/MCFG parent aggregation preserves the standalone-style
    state-machine result fields under parent_fabric and child_fabrics.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    parent_result = {
        "changed": False,
        "output_level": "debug",
        "before": [],
        "after": [{"vrf_name": "ansible-msd-vrf"}],
        "diff": [],
        "api_paths": ["/api/v1/manage/fabrics/msd_p/vrfs"],
        "api_verbs": ["GET"],
        "api_payload": [None],
        "api_response": [{"RETURN_CODE": 200}],
        "api_result": [{"success": True}],
        "api_diff": [],
        "api_metadata": [{}],
    }
    child_result = {
        "child_fabric": "AK-VXLAN",
        "fabric_type": "multisite_child",
        "changed": True,
        "output_level": "debug",
        "before": [],
        "after": [{"vrf_name": "ansible-msd-vrf"}],
        "diff": [],
        "api_paths": ["/api/v1/manage/fabrics/AK-VXLAN/vrfs/ansible-msd-vrf"],
        "api_verbs": ["PUT"],
        "api_payload": [{"vrfName": "ansible-msd-vrf"}],
        "api_response": [{"RETURN_CODE": 204}],
        "api_result": [{"success": True, "changed": True}],
        "api_diff": [],
        "api_metadata": [{}],
    }

    result = coordinator._build_structured_result(
        parent_result,
        [child_result],
        "msd_p",
        "multisite_parent",
        "multisite",
    )

    assert result["changed"] is True
    assert result["fabric_type"] == "multisite_parent"
    assert result["workflow"] == "Multisite Parent with Child Fabric Processing"

    parent = result["parent_fabric"]
    assert parent["fabric_name"] == "msd_p"
    assert parent["fabric_type"] == "multisite_parent"
    assert parent["after"] == parent_result["after"]
    assert parent["api_paths"] == parent_result["api_paths"]
    assert parent["api_response"] == parent_result["api_response"]
    assert "child_fabric" not in parent

    child = result["child_fabrics"][0]
    assert child["fabric_name"] == "AK-VXLAN"
    assert child["fabric_type"] == "multisite_child"
    assert child["after"] == child_result["after"]
    assert child["api_paths"] == child_result["api_paths"]
    assert child["api_payload"] == child_result["api_payload"]
    assert "child_fabric" not in child


@pytest.mark.parametrize("output_level", ["normal", "info", "debug"])
@pytest.mark.parametrize("with_child", [False, True])
def test_vrf_parent_result_keeps_top_level_output_level(output_level, with_child):
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    parent_result = {"changed": False, "failed": False, "output_level": output_level, "before": [], "after": []}
    child_results = [{"child_fabric": "CHILD", "changed": False, "failed": False, "output_level": output_level}] if with_child else []

    result = coordinator._build_structured_result(parent_result, child_results, "PARENT", "multisite_parent", "multisite")

    assert result["output_level"] == output_level
    if with_child:
        assert result["parent_fabric"]["output_level"] == output_level
        assert result["child_fabrics"][0]["output_level"] == output_level


def test_vrf_workflow_coordinator_00011_child_exception_returns_structured_failure():
    """
    # Summary

    Verify an exception raised while processing a child fabric is converted
    into a child-scoped failed result that parent aggregation can preserve.
    """
    coordinator = VrfWorkflowCoordinator(
        module=_Module({"output_level": "debug"}),
        strategy=_ParentStrategy(),
    )

    def raise_child(*_args, **_kwargs):
        raise RuntimeError("child route failed")

    object.__setattr__(coordinator, "_run_state_machine", raise_child)
    child_result = coordinator._run_child_task(
        {
            "module_args": {"config": [{"vrf_name": "ansible-msd-vrf"}]},
            "strategy": _ChildStrategy(),
        }
    )
    child_result["child_fabric"] = "AK-VXLAN"

    result = coordinator._build_structured_result(
        {"changed": True, "failed": False, "before": [], "after": [], "diff": []},
        [child_result],
        "msd_p",
        "multisite_parent",
        "multisite",
    )

    assert result["changed"] is True
    assert result["failed"] is True
    assert result["output_level"] == "debug"
    assert "AK-VXLAN" in result["msg"]
    child = result["child_fabrics"][0]
    assert child["fabric_name"] == "AK-VXLAN"
    assert child["fabric_type"] == "multisite_child"
    assert child["failed"] is True
    assert child["msg"] == "child route failed"
    assert child["exception"] == "RuntimeError"
    assert child["proposed"] == [{"vrf_name": "ansible-msd-vrf"}]
    assert child["workflow_trace"][-1]["event"] == "child_task_error"
    assert child["workflow_trace"][-1]["exception"] == "RuntimeError"


def test_vrf_workflow_coordinator_00020_parent_deploy_deferred_after_child_tasks():
    """
    # Summary

    Verify parent attach/deploy fields stay on the parent task, are stripped
    from child tasks, and the parent deploy runs after child processing.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "merged",
        "output_level": "debug",
        "config_actions": {"type": "switch"},
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
                "attach": [{"ip_address": "192.168.1.224"}],
                "child_fabric_config": [
                    {
                        "fabric_name": "AK-VXLAN",
                        "adv_default_routes": False,
                    }
                ],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    object.__setattr__(coordinator, "_preflight_child_feature_tasks", lambda *_args: call_order.append("preflight"))
    call_order = []

    def run_parent(args, defer_deploy=False):
        call_order.append("parent")
        parent_vrf = args["config"][0]
        assert defer_deploy is True
        assert parent_vrf["attach"] == [{"ip_address": "192.168.1.224"}]
        assert "child_fabric_config" not in parent_vrf
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
            "_deferred_deploy_payload": {
                "vrfNames": ["ansible-msd-vrf"],
                "switchIds": ["SERIAL1"],
            },
        }

    def run_child(child_task):
        call_order.append("child")
        child_vrf = child_task["module_args"]["config"][0]
        assert "attach" not in child_vrf
        assert "deploy" not in child_vrf
        assert child_vrf["vrf_name"] == "ansible-msd-vrf"
        assert child_vrf["adv_default_routes"] is False
        return {
            "changed": False,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
            "fabric_type": "multisite_child",
        }

    def deploy_parent(_args, _strategy, payload):
        call_order.append("deploy")
        assert payload == {"switchIds": ["SERIAL1"]}
        return {}

    object.__setattr__(coordinator, "_run_state_machine_with_attachments", run_parent)
    object.__setattr__(coordinator, "_run_child_task", run_child)
    object.__setattr__(coordinator, "_deploy_vrf_switches", deploy_parent)

    result = coordinator._handle_parent_workflow(dict(module_args), "multisite_parent")

    assert call_order == ["preflight", "parent", "child", "deploy"]
    assert result["changed"] is True
    assert result["output_level"] == "debug"
    assert result["fabric_type"] == "multisite_parent"
    assert result["parent_fabric"]["fabric_type"] == "multisite_parent"
    assert result["child_fabrics"][0]["fabric_type"] == "multisite_child"


def test_vrf_child_reuses_preflight_inventory_when_parent_is_unchanged():
    coordinator = VrfWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=_ParentStrategy())
    prepared = object()
    calls = []

    class StateMachineWrapper:
        @staticmethod
        def run_basic(module_args, strategy, prebuilt_sm):
            calls.append((module_args, strategy, prebuilt_sm))
            return {"changed": False, "failed": False}

    def unexpected_query(*_args, **_kwargs):
        raise AssertionError("second GET")

    object.__setattr__(coordinator, "_vrf_state_machine", StateMachineWrapper)
    object.__setattr__(coordinator, "_run_state_machine", unexpected_query)
    strategy = _ChildStrategy()
    module_args = {"state": "merged", "config": []}
    result = coordinator._run_child_task({"fabric": "CHILD", "strategy": strategy, "module_args": module_args, "preflight_state_machine": prepared})

    assert result["failed"] is False
    assert calls == [(module_args, strategy, prepared)]


def test_vrf_workflow_coordinator_00030_build_pending_vrf_deploy_payload():
    """
    # Summary

    Verify deploy=true can deploy an already-pending VRF even when no fresh
    attachment payload was generated during the current task.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator._current_attachment_details = lambda *_args, **_kwargs: [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": False,
        }
    ]
    payloads = coordinator._build_pending_vrf_deploy_payloads(
        {
            "after": [
                {
                    "vrf_name": "ansible-msd-vrf",
                    "vrf_status": "pending",
                },
                {
                    "vrf_name": "ansible-no-deploy",
                    "vrf_status": "pending",
                },
                {
                    "vrf_name": "ansible-deployed",
                    "vrf_status": "deployed",
                },
            ]
        },
        [
            {"vrf_name": "ansible-msd-vrf", "deploy": True},
            {"vrf_name": "ansible-no-deploy", "deploy": False},
            {"vrf_name": "ansible-deployed", "deploy": True},
        ],
        {"config": []},
        _ParentStrategy(),
    )

    assert payloads == [{"vrfNames": ["ansible-deployed", "ansible-msd-vrf"]}]


def test_vrf_workflow_coordinator_00031_build_pending_vrf_deploy_payload_for_pending_detach():
    """
    # Summary

    Verify deploy=true can deploy a pending detached attachment left behind by
    an earlier deploy=false attachment removal.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator._current_attachment_details = lambda *_args, **_kwargs: [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": False,
            "deploymentStatus": "pending",
        }
    ]

    payloads = coordinator._build_pending_vrf_deploy_payloads(
        {"after": [{"vrf_name": "ansible-msd-vrf", "vrf_status": "deployed"}]},
        [{"vrf_name": "ansible-msd-vrf", "deploy": True}],
        {"config": []},
        _ParentStrategy(),
    )

    assert payloads == [{"vrfNames": ["ansible-msd-vrf"], "switchIds": ["SERIAL1"]}]


def test_vrf_workflow_coordinator_00031a_build_pending_vrf_deploy_payload_for_pending_attach():
    """
    # Summary

    Verify deploy=true can recover an already-staged attached row that is still
    pending, even when the current task does not need another attach POST.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator._current_attachment_details = lambda *_args, **_kwargs: [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": True,
            "status": "pending",
        }
    ]

    payloads = coordinator._build_pending_vrf_deploy_payloads(
        {"after": [{"vrf_name": "ansible-msd-vrf", "vrf_status": "notApplicable"}]},
        [{"vrf_name": "ansible-msd-vrf", "deploy": True}],
        {"config": []},
        _ParentStrategy(),
    )

    assert payloads == [{"vrfNames": ["ansible-msd-vrf"], "switchIds": ["SERIAL1"]}]


def test_vrf_workflow_coordinator_00032_pending_detach_deploy_payload_honors_deploy_false():
    """
    # Summary

    Verify deploy=false still defers an already-pending detached attachment.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator._current_attachment_details = lambda *_args, **_kwargs: [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": False,
            "deploymentStatus": "pending",
        }
    ]

    payloads = coordinator._build_pending_vrf_deploy_payloads(
        {"after": [{"vrf_name": "ansible-msd-vrf", "vrf_status": "deployed"}]},
        [{"vrf_name": "ansible-msd-vrf", "deploy": False}],
        {"config": []},
        _ParentStrategy(),
    )

    assert payloads == []


def test_vrf_workflow_coordinator_00040_resource_scope_groups_names_by_switch_ids():
    """
    # Summary

    Verify resource scope groups VRFs by their exact target switches.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    payloads = coordinator._build_deploy_payloads(
        [
            {"vrf_name": "ansible-switch-scope"},
            {"vrf_name": "ansible-vrf-scope"},
        ],
        {
            "ansible-switch-scope": {"SERIAL1"},
            "ansible-vrf-scope": {"SERIAL2"},
        },
    )

    assert payloads == [
        {"vrfNames": ["ansible-switch-scope"], "switchIds": ["SERIAL1"]},
        {"vrfNames": ["ansible-vrf-scope"], "switchIds": ["SERIAL2"]},
    ]


def test_vrf_msd_parent_resource_scope_includes_attached_switch_targets():
    strategy = MultisiteParentVrfStrategy(fabric_name="MSD", fabric_data={"members": []})
    coordinator = VrfWorkflowCoordinator(
        module=_Module({"fabric_name": "MSD", "state": "merged", "config": []}),
        strategy=strategy,
    )
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=False)

    payloads = coordinator._build_deploy_payloads([{"vrf_name": "BLUE"}], {"BLUE": {"SERIAL1", "SERIAL2"}})

    assert payloads == [{"vrfNames": ["BLUE"], "switchIds": ["SERIAL1", "SERIAL2"]}]


def test_vrf_msd_parent_resource_scope_without_attachments_keeps_name_scope():
    strategy = MultisiteParentVrfStrategy(fabric_name="MSD", fabric_data={"members": []})
    coordinator = VrfWorkflowCoordinator(
        module=_Module({"fabric_name": "MSD", "state": "merged", "config": []}),
        strategy=strategy,
    )
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=False)

    payloads = coordinator._build_deploy_payloads([{"vrf_name": "BLUE"}], {"BLUE": set()})

    assert payloads == [{"vrfNames": ["BLUE"]}]


def test_vrf_workflow_coordinator_00045_build_switch_scope_deploy_payload_unions_switch_ids():
    """
    # Summary

    Verify switch-level deploy payloads target the union of affected switches.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="switch", provided=True)
    payloads = coordinator._build_deploy_payloads(
        [
            {"vrf_name": "ansible-vrf-a"},
            {"vrf_name": "ansible-vrf-b"},
            {"vrf_name": "ansible-vrf-c"},
            {"vrf_name": "ansible-vrf-d"},
        ],
        {
            "ansible-vrf-a": {"SERIAL1", "SERIAL2"},
            "ansible-vrf-b": {"SERIAL2", "SERIAL1"},
            "ansible-vrf-c": {"SERIAL3"},
            "ansible-vrf-d": {"SERIAL4"},
        },
    )

    assert payloads == [{"switchIds": ["SERIAL1", "SERIAL2", "SERIAL3", "SERIAL4"]}]


def test_vrf_workflow_coordinator_00050_deleted_ignores_child_fabric_config():
    """
    # Summary

    Verify state=deleted strips child_fabric_config and does not create or
    execute child fabric tasks.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
                "child_fabric_config": [{"fabric_name": "not-a-member"}],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    calls = []

    def run_parent(args, defer_deploy=False):
        calls.append("parent")
        assert defer_deploy is True
        parent_vrf = args["config"][0]
        assert parent_vrf["vrf_name"] == "ansible-msd-vrf"
        assert "child_fabric_config" not in parent_vrf
        assert "not-a-member" not in parent_vrf.values()
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
        }

    def fail_child(_child_task):
        raise AssertionError("deleted state must not execute child tasks")

    object.__setattr__(coordinator, "_run_state_machine_with_attachments", run_parent)
    object.__setattr__(coordinator, "_run_child_task", fail_child)

    result = coordinator._handle_parent_workflow(dict(module_args), "multisite_parent")

    assert calls == ["parent"]
    assert result["changed"] is True
    assert result["workflow"] == "Multisite Parent without Child Fabric Processing"


def test_vrf_workflow_coordinator_00060_deleted_detach_ignores_attach_and_deploy():
    """
    # Summary

    Verify state=deleted detaches current ND attachments and records deploy
    targets without honoring the playbook attach block or deploy=false.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    module_args = {
        "state": "deleted",
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
                "deploy": False,
                "attach": [{"ip_address": "192.0.2.10"}],
            }
        ],
    }
    posted = {}

    object.__setattr__(
        coordinator,
        "_current_attachment_details",
        lambda *_args, **_kwargs: [
            {
                "vrfName": "ansible-msd-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            },
            {
                "vrfName": "ansible-msd-vrf",
                "switchId": "SERIAL2",
                "attach": False,
            },
            {
                "vrfName": "ansible-msd-vrf",
                "switchId": "SERIAL3",
                "attach": False,
                "deploymentStatus": "pending",
            },
        ],
    )

    def post_attachments(_args, _strategy, payloads, deploy_targets, operation_type):
        posted["payloads"] = payloads
        posted["deploy_targets"] = deploy_targets
        posted["operation_type"] = operation_type
        return {"changed": True, "deploy_targets": deploy_targets}

    object.__setattr__(coordinator, "_post_vrf_attachments", post_attachments)

    trace = coordinator._apply_deleted_attachment_phase(module_args, _ParentStrategy())

    assert posted["payloads"] == [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": False,
        }
    ]
    assert posted["deploy_targets"] == {"ansible-msd-vrf": {"SERIAL1", "SERIAL3"}}
    assert trace["deploy_targets"] == {"ansible-msd-vrf": {"SERIAL1", "SERIAL3"}}


def test_vrf_workflow_coordinator_00065_deleted_ignores_absent_vrf_attachment_query():
    """
    # Summary

    Verify state=deleted treats ND's absent-VRF attachment query response as
    no attachments to detach instead of failing before idempotency handling.
    """
    coordinator = VrfWorkflowCoordinator.__new__(VrfWorkflowCoordinator)
    module_args = {
        "state": "deleted",
        "config": [{"vrf_name": "already-absent-vrf"}],
    }

    def missing_vrf(*_args, **_kwargs):
        raise Exception("Request failed (400): Bad Request: {'message': 'VRF(s) already-absent-vrf not found in fabric msd_p'}")

    object.__setattr__(coordinator, "_current_attachment_details", missing_vrf)

    trace = coordinator._apply_deleted_attachment_phase(module_args, _ParentStrategy())

    assert trace == {"deploy_targets": {}}


def test_vrf_workflow_coordinator_00070_deleted_deploys_before_delete():
    """
    # Summary

    Verify state=deleted runs detach, deploy, wait, then delete, and honors
    deploy_type=vrf while ignoring deploy=false.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
                "deploy": False,
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    call_order = []

    def detach(_args, _strategy, vrf_names=None):
        call_order.append("detach")
        assert vrf_names == ["ansible-msd-vrf"]
        return {"deploy_targets": {"ansible-msd-vrf": {"SERIAL1"}}}

    def deploy(_args, _strategy, payload):
        call_order.append("deploy")
        assert payload == {"vrfNames": ["ansible-msd-vrf"], "switchIds": ["SERIAL1"]}
        return {}

    def wait(_args, _strategy, vrf_names):
        call_order.append("wait")
        assert vrf_names == ["ansible-msd-vrf"]

    def delete(_args, strategy=None):
        call_order.append("delete")
        assert strategy is not None
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
        }

    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_deploy_vrf_attachments", deploy)
    object.__setattr__(coordinator, "_wait_for_vrfs_delete_ready", wait)
    object.__setattr__(coordinator, "_run_state_machine", delete)
    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)
    object.__setattr__(
        coordinator,
        "_query_current_vrfs",
        lambda *_args, **_kwargs: [{"vrfName": "ansible-msd-vrf"}],
    )

    result = coordinator._run_state_machine_with_attachments(
        dict(module_args),
        defer_deploy=True,
    )

    assert call_order == ["detach", "deploy", "wait", "delete"]
    assert result["changed"] is True
    assert "_deferred_deploy_payloads" not in result


def test_vrf_workflow_coordinator_deleted_absent_vrf_skips_detach_and_deploy():
    """
    # Summary

    Verify targeted state=deleted does not query attachments or deploy when
    every requested VRF is already absent.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [{"vrf_name": "already-absent-vrf"}],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    call_order = []

    def delete(_args, strategy=None):
        call_order.append("delete")
        assert strategy is not None
        return {
            "changed": False,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
        }

    object.__setattr__(coordinator, "_query_current_vrfs", lambda *_args, **_kwargs: [])
    object.__setattr__(
        coordinator,
        "_ensure_vrfs_have_no_networks",
        lambda *_args, **_kwargs: (_sentinel for _sentinel in ()).throw(AssertionError("absent VRF must not run dependency checks")),
    )
    object.__setattr__(
        coordinator,
        "_apply_deleted_attachment_phase",
        lambda *_args, **_kwargs: (_sentinel for _sentinel in ()).throw(AssertionError("absent VRF must not detach")),
    )
    object.__setattr__(
        coordinator,
        "_deploy_vrf_attachments",
        lambda *_args, **_kwargs: (_sentinel for _sentinel in ()).throw(AssertionError("absent VRF must not deploy")),
    )
    object.__setattr__(coordinator, "_run_state_machine", delete)

    result = coordinator._run_state_machine_with_attachments(dict(module_args))

    assert call_order == ["delete"]
    assert result["changed"] is False


def test_vrf_workflow_coordinator_00075_deleted_empty_config_deletes_state_machine_existing():
    """
    # Summary

    Verify state=deleted with config=[] uses the current VRFs already gathered
    by NDStateMachine initialization without running another current-state
    query or rewriting proposed config.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    call_order = []

    class FakeVrf:
        def __init__(self, vrf_name):
            self.vrf_name = vrf_name

        def get_identifier_value(self):
            return self.vrf_name, "msd_p"

    class FakeStateMachine:
        def __init__(self):
            self.existing = [
                FakeVrf("ansible-msd-a"),
                FakeVrf("ansible-msd-b"),
            ]
            self.deleted = []

        def _delete_items(self, items):
            call_order.append("delete_items")
            self.deleted = items

    def detach(args, _strategy, vrf_names=None):
        call_order.append("detach")
        assert args["config"] == [
            {"vrf_name": "ansible-msd-a"},
            {"vrf_name": "ansible-msd-b"},
        ]
        assert module_args["config"] == []
        assert vrf_names == ["ansible-msd-a", "ansible-msd-b"]
        return {"deploy_targets": {}}

    def new_state_machine(args, _strategy):
        call_order.append("state_machine_init")
        assert args["config"] == []
        return FakeStateMachine(), "original-config", "original-state"

    def query_current(*_args, **_kwargs):
        raise AssertionError("delete-all must use state-machine existing data, not another query")

    def format_output(sm):
        call_order.append("format")
        assert [item.vrf_name for item in sm.deleted] == ["ansible-msd-a", "ansible-msd-b"]
        return {
            "changed": True,
            "before": [
                {"vrf_name": "ansible-msd-a"},
                {"vrf_name": "ansible-msd-b"},
            ],
            "after": [],
            "invocation": {"module_args": dict(module_args)},
        }

    def restore(original_config, original_state):
        call_order.append("restore")
        assert original_config == "original-config"
        assert original_state == "original-state"

    object.__setattr__(coordinator, "_new_state_machine", new_state_machine)
    object.__setattr__(coordinator, "_query_current_vrfs", query_current)
    object.__setattr__(coordinator, "_query_current_vrfs_with_trace", query_current)
    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_format_state_machine_output", format_output)
    object.__setattr__(coordinator, "_restore_state_machine_params", restore)
    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)

    result = coordinator._run_deleted_state_machine_with_detach_deploy(
        dict(module_args),
        _ParentStrategy(),
    )

    assert call_order == ["state_machine_init", "detach", "delete_items", "format", "restore"]
    assert result["changed"] is True
    assert result["before"] == [
        {"vrf_name": "ansible-msd-a"},
        {"vrf_name": "ansible-msd-b"},
    ]
    assert result["after"] == []
    assert result["invocation"]["module_args"]["config"] == []


def test_vrf_workflow_coordinator_00080_overridden_deploys_omitted_detach_before_delete():
    """
    # Summary

    Verify overridden detaches and deploys omitted VRFs before the state
    machine deletes them, while leaving retained VRFs to the normal flow.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "overridden",
        "output_level": "debug",
        "config": [
            {
                "vrf_name": "ansible-keep-vrf",
                "attach": [{"ip_address": "192.0.2.10"}],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    call_order = []

    class FakeVrf:
        def __init__(self, vrf_name):
            self.vrf_name = vrf_name

        def get_identifier_value(self):
            return self.vrf_name, "msd_p"

    class FakeStateMachine:
        def __init__(self):
            self.existing = [
                FakeVrf("ansible-keep-vrf"),
                FakeVrf("ansible-delete-vrf"),
            ]

        def manage_state(self):
            call_order.append("state_machine")

    def attachment_details(_args, _strategy, vrf_names=None):
        call_order.append("query_attachments")
        assert vrf_names == ["ansible-keep-vrf", "ansible-delete-vrf"]
        return [
            {
                "vrfName": "ansible-keep-vrf",
                "switchId": "SERIAL2",
                "attach": True,
            },
            {
                "vrfName": "ansible-delete-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            },
        ]

    def detach(_args, _strategy, vrf_names=None, attachment_details=None):
        call_order.append("detach")
        assert vrf_names == ["ansible-delete-vrf"]
        assert attachment_details == [
            {
                "vrfName": "ansible-delete-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            }
        ]
        return {"deploy_targets": {"ansible-delete-vrf": {"SERIAL1"}}}

    def deploy(_args, _strategy, payload):
        call_order.append("deploy")
        assert payload == {
            "vrfNames": ["ansible-delete-vrf"],
            "switchIds": ["SERIAL1"],
        }
        return {}

    def wait(_args, _strategy, vrf_names=None):
        call_order.append("wait")
        assert vrf_names == ["ansible-delete-vrf"]

    def attachment_phase(_args, _strategy, phase, **kwargs):
        call_order.append(f"{phase}_attach")
        assert kwargs["current_vrf_names"] == ["ansible-keep-vrf"]
        return {}

    def new_state_machine(args, strategy=None):
        assert args["config"] == module_args["config"]
        assert strategy is not None
        return FakeStateMachine(), "original-config", "original-state"

    def format_output(_sm):
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
        }

    object.__setattr__(
        coordinator,
        "_query_current_vrfs",
        lambda *_args, **_kwargs: (_sentinel for _sentinel in ()).throw(AssertionError("overridden must use state-machine existing data")),
    )
    object.__setattr__(coordinator, "_new_state_machine", new_state_machine)
    object.__setattr__(coordinator, "_current_attachment_details_ignore_missing", attachment_details)
    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_deploy_vrf_attachments", deploy)
    object.__setattr__(coordinator, "_wait_for_vrfs_delete_ready", wait)
    object.__setattr__(coordinator, "_apply_attachment_phase", attachment_phase)
    object.__setattr__(coordinator, "_desired_attachment_map", lambda *_args: {})
    object.__setattr__(coordinator, "_preflight_fabric_features", lambda *_args, **_kwargs: None)
    object.__setattr__(coordinator, "_format_state_machine_output", format_output)
    object.__setattr__(coordinator, "_restore_state_machine_params", lambda *_args: None)
    object.__setattr__(coordinator, "_build_pending_vrf_deploy_payloads", lambda *_args: [])
    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)

    result = coordinator._run_state_machine_with_attachments(dict(module_args))

    assert call_order == [
        "query_attachments",
        "detach",
        "deploy",
        "wait",
        "pre_attach",
        "state_machine",
        "post_attach",
    ]
    assert result["changed"] is True


def test_vrf_workflow_coordinator_overridden_omitted_delete_keeps_switch_scope_on_standalone():
    """
    # Summary

    Verify the parent-scope overridden-delete fix does not change standalone
    omitted VRF deletes, which still use switch-level deploy by default.
    """
    module_args = {
        "fabric_name": "nacfab",
        "state": "overridden",
        "output_level": "debug",
        "config": [],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_StandaloneStrategy(),
    )

    deploy_payloads = []

    def detach(_args, _strategy, vrf_names=None, attachment_details=None):
        assert vrf_names == ["ansible-delete-vrf"]
        assert attachment_details == [
            {
                "vrfName": "ansible-delete-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            }
        ]
        return {"deploy_targets": {"ansible-delete-vrf": {"SERIAL1"}}}

    def deploy(_args, _strategy, payload):
        deploy_payloads.append(payload)
        return {}

    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)
    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_deploy_vrf_attachments", deploy)
    object.__setattr__(coordinator, "_wait_for_vrfs_delete_ready", lambda *_args, **_kwargs: None)

    traces = coordinator._vrf_state_machine()._prepare_overridden_deletions(
        module_args,
        _StandaloneStrategy(),
        ["ansible-delete-vrf"],
        [
            {
                "vrfName": "ansible-delete-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            }
        ],
    )

    assert deploy_payloads == [{"vrfNames": ["ansible-delete-vrf"], "switchIds": ["SERIAL1"]}]
    assert traces == [{"deploy_targets": {"ansible-delete-vrf": {"SERIAL1"}}}, {}]


def test_vrf_workflow_coordinator_check_mode_deleted_skips_deploy_and_wait():
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
            }
        ],
    }
    module = _Module(dict(module_args))
    module.check_mode = True
    coordinator = VrfWorkflowCoordinator(
        module=module,
        strategy=_ParentStrategy(),
    )
    call_order = []

    def detach(_args, _strategy, vrf_names=None):
        call_order.append("detach")
        assert vrf_names == ["ansible-msd-vrf"]
        return {"deploy_targets": {"ansible-msd-vrf": {"SERIAL1"}}}

    def deploy(*_args):
        raise AssertionError("check mode must not deploy")

    def wait(*_args):
        raise AssertionError("check mode must not wait for delete readiness")

    def delete(_args, strategy=None):
        call_order.append("delete")
        assert strategy is not None
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
        }

    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_deploy_vrf_attachments", deploy)
    object.__setattr__(coordinator, "_wait_for_vrfs_delete_ready", wait)
    object.__setattr__(coordinator, "_run_state_machine", delete)
    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)
    object.__setattr__(
        coordinator,
        "_query_current_vrfs",
        lambda *_args, **_kwargs: [{"vrfName": "ansible-msd-vrf"}],
    )

    result = coordinator._run_state_machine_with_attachments(dict(module_args))

    assert call_order == ["detach", "delete"]
    assert result["changed"] is True
    assert result["check_mode_deploy_payloads"] == [{"vrfNames": ["ansible-msd-vrf"], "switchIds": ["SERIAL1"]}]


@pytest.mark.parametrize("strategy_cls", [_StandaloneStrategy, _ParentStrategy, _McfgParentStrategy])
@pytest.mark.parametrize("named", [False, True], ids=["delete-all", "named"])
def test_mixed_vrf_delete_waits_only_for_deployed_cleanup(monkeypatch, strategy_cls, named):
    strategy = strategy_cls()
    names = ["BLUE", "GREEN", "RED"]
    module_args = {
        "fabric_name": strategy.fabric_name,
        "state": "deleted",
        "config": [{"vrf_name": name} for name in names] if named else [],
    }
    coordinator = VrfWorkflowCoordinator(module=_Module(dict(module_args)), strategy=strategy)
    call_order = []

    class FakeVrf:
        def __init__(self, name):
            self.vrf_name = name

    class FakeStateMachine:
        existing = [FakeVrf(name) for name in names]

        def _delete_items(self, items):
            call_order.append(("remove", [item.vrf_name for item in items]))

    def attachments(_args, _strategy, vrf_names):
        call_order.append(("attachments", vrf_names))
        if vrf_names == names:
            return [
                {"vrfName": "BLUE", "switchId": "S1", "attach": True},
                {"vrfName": "GREEN", "switchId": "S1", "attach": False, "status": "notApplicable"},
                {"vrfName": "RED", "switchId": "S2", "attach": False, "status": "pending"},
            ]
        return []

    def post_attachments(_args, _strategy, payloads, targets, operation_type):
        assert operation_type is OperationType.DELETE
        call_order.append(("detach", payloads))
        return {"deploy_targets": targets}

    def deploy(_args, _strategy, payload):
        call_order.append(("deploy", payload))
        return {}

    def read_statuses(_args, _strategy, vrf_names):
        assert vrf_names == ["BLUE", "RED"]
        call_order.append(("readiness", vrf_names))
        return [{"vrfName": name, "vrfStatus": "pending" if name == "GREEN" else "notApplicable"} for name in names]

    def delete_named(args, strategy):
        assert strategy is coordinator.strategy
        call_order.append(("remove", [entry["vrf_name"] for entry in args["config"]]))
        return {"changed": True}

    monkeypatch.setattr(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args: None)
    monkeypatch.setattr(coordinator, "_query_current_vrfs", lambda *_args: [{"vrfName": name} for name in names])
    monkeypatch.setattr(coordinator, "_query_current_vrfs_by_names", read_statuses)
    monkeypatch.setattr(coordinator, "_current_attachment_details", attachments)
    monkeypatch.setattr(coordinator, "_post_vrf_attachments", post_attachments)
    monkeypatch.setattr(coordinator, "_deploy_vrf_attachments", deploy)
    monkeypatch.setattr(coordinator, "_run_state_machine", delete_named)
    monkeypatch.setattr(coordinator, "_new_state_machine", lambda *_args: (FakeStateMachine(), None, None))
    monkeypatch.setattr(coordinator, "_format_state_machine_output", lambda _sm: {"changed": True})
    monkeypatch.setattr(coordinator, "_restore_state_machine_params", lambda *_args: None)

    result = coordinator._run_deleted_state_machine_with_detach_deploy(module_args, strategy)

    assert result["changed"] is True
    assert call_order == [
        ("attachments", names),
        ("detach", [{"vrfName": "BLUE", "switchId": "S1", "attach": False}]),
        ("deploy", {"vrfNames": ["BLUE"], "switchIds": ["S1"]}),
        ("deploy", {"vrfNames": ["RED"], "switchIds": ["S2"]}),
        ("attachments", ["BLUE", "RED"]),
        ("readiness", ["BLUE", "RED"]),
        ("remove", names),
    ]


def test_vrf_workflow_coordinator_mcfg_parent_uses_manage_deploy_endpoint():
    strategy = MulticlusterParentVrfStrategy(
        fabric_name="MCFG_C",
        fabric_data={},
    )
    endpoint = strategy.vrf_actions_deploy_post_cls()(fabric_name="MCFG_C")

    assert endpoint.path == "/api/v1/oneManage/manage/fabrics/MCFG_C/vrfActions/deploy"


@pytest.mark.parametrize(
    "strategy,expected_path",
    [
        (
            StandaloneVrfStrategy(fabric_name="AK-VXLAN", fabric_data={"managementType": "vxlanIbgp"}),
            "/api/v1/manage/fabrics/AK-VXLAN/switchActions/deploy?forceShowRun=false",
        ),
        (
            MultisiteParentVrfStrategy(fabric_name="MSD_FAB", fabric_data={"managementType": "vxlanIbgp"}),
            "/api/v1/manage/fabrics/MSD_FAB/switchActions/deploy?forceShowRun=false",
        ),
        (
            MulticlusterParentVrfStrategy(fabric_name="MCFG_FAB", fabric_data={"managementType": "vxlanIbgp"}),
            "/api/v1/oneManage/manage/fabrics/MCFG_FAB/switchActions/deploy?forceShowRun=false",
        ),
    ],
)
def test_vrf_switch_scope_uses_switch_actions_endpoint(strategy, expected_path):
    class Coordinator:
        def __init__(self):
            self.requests = []

        def _new_vrf_orchestrator(self, _module_args, _strategy):
            coordinator = self

            class FakeOrchestrator:
                def _make_endpoint(self, endpoint_cls):
                    endpoint = endpoint_cls()
                    endpoint.fabric_name = strategy.fabric_name
                    strategy.configure_endpoint(endpoint)
                    return endpoint

                def _request(self, **kwargs):
                    coordinator.requests.append(kwargs)
                    return {"status": "accepted"}

            return FakeOrchestrator(), object()

        def _finalize_api_trace(self, _results):
            return {"changed": True, "failed": False}

        def _trace(self, _event, **_details):
            pass

    coordinator = Coordinator()
    manager = VrfAttachmentManager(coordinator)

    manager.deploy_vrf_switches(
        {"config": []},
        strategy,
        {"switchIds": ["983U3ECVGVA", "96TF3333WAO"]},
    )

    assert coordinator.requests == [
        {
            "path": expected_path,
            "verb": HttpVerbEnum.POST,
            "data": {"switchIds": ["983U3ECVGVA", "96TF3333WAO"]},
            "operation_type": OperationType.UPDATE,
        }
    ]


def test_vrf_workflow_coordinator_check_mode_attachment_phase_returns_planned_payload():
    module_args = {
        "fabric_name": "msd_p",
        "state": "merged",
        "config": [
            {
                "vrf_name": "ansible-msd-vrf",
                "attach": [{"ip_address": "10.1.1.11"}],
            }
        ],
    }
    module = _Module(dict(module_args))
    module.check_mode = True
    coordinator = VrfWorkflowCoordinator(
        module=module,
        strategy=_ParentStrategy(),
    )

    def post_vrf_attachments(*_args, **_kwargs):
        raise AssertionError("check mode must not post VRF attachments")

    coordinator.attachments.post_vrf_attachments = post_vrf_attachments
    desired = {
        ("ansible-msd-vrf", "SERIAL1"): {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": True,
        }
    }

    trace = coordinator._apply_attachment_phase(
        module_args,
        _ParentStrategy(),
        phase="post",
        desired=desired,
        current={},
    )

    assert trace["changed"] is True
    assert trace["deploy_targets"] == {"ansible-msd-vrf": {"SERIAL1"}}
    assert trace["check_mode_attachment_payloads"] == [
        {
            "vrfName": "ansible-msd-vrf",
            "switchId": "SERIAL1",
            "attach": True,
        }
    ]


def test_vrf_workflow_coordinator_attachment_payload_includes_vrf_vlan_id():
    """Verify VRF attach payloads inherit the VRF VLAN ID."""

    class Coordinator:
        @staticmethod
        def _resolve_switch_ids(_module_args, _strategy, _config):
            return {"10.1.1.11": "SERIAL1"}

        @staticmethod
        def _attachment_instance_values(_attachment):
            return {}

    manager = VrfAttachmentManager(Coordinator())
    module_args = {
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "vlan_id": 3701,
                "attach": [{"ip_address": "10.1.1.11"}],
            }
        ]
    }

    desired = manager.desired_attachment_map(module_args, _StandaloneStrategy())

    assert desired[("ansible-vrf", "SERIAL1")] == {
        "vrfName": "ansible-vrf",
        "switchId": "SERIAL1",
        "vlanId": 3701,
        "attach": True,
    }


def test_vrf_workflow_coordinator_l3vni_without_vlan_attachment_intent_omits_api_vlan_id():
    """Verify l3vni_wo_vlan marks VLAN-clear intent without sending vlanId to ND."""

    class Coordinator:
        @staticmethod
        def _resolve_switch_ids(_module_args, _strategy, _config):
            return {"10.1.1.11": "SERIAL1"}

        @staticmethod
        def _attachment_instance_values(_attachment):
            return {}

    manager = VrfAttachmentManager(Coordinator())
    module_args = {
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "l3vni_wo_vlan": True,
                "attach": [{"ip_address": "10.1.1.11"}],
            }
        ]
    }

    desired = manager.desired_attachment_map(module_args, _StandaloneStrategy())

    assert desired[("ansible-vrf", "SERIAL1")] == {
        "vrfName": "ansible-vrf",
        "switchId": "SERIAL1",
        "attach": True,
        VrfAttachmentManager.clear_vlan_id_intent_key: True,
    }
    assert manager.api_attachment_payloads([desired[("ansible-vrf", "SERIAL1")]]) == [
        {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL1",
            "attach": True,
        }
    ]


def test_vrf_workflow_coordinator_explicit_empty_attachment_options_is_preserved():
    """Verify attachment_options: {} is explicit intent, unlike omitted attachment_options."""

    class Coordinator:
        @staticmethod
        def _resolve_switch_ids(_module_args, _strategy, _config):
            return {"10.1.1.11": "SERIAL1"}

        @staticmethod
        def _attachment_instance_values(attachment):
            return VrfAttachmentManager.attachment_instance_values(attachment)

    manager = VrfAttachmentManager(Coordinator())
    module_args = {
        "config": [
            {
                "vrf_name": "ansible-vrf",
                "attach": [
                    {
                        "ip_address": "10.1.1.11",
                        "attachment_options": {},
                    }
                ],
            }
        ]
    }

    desired = manager.desired_attachment_map(module_args, _StandaloneStrategy())

    assert desired[("ansible-vrf", "SERIAL1")] == {
        "vrfName": "ansible-vrf",
        "switchId": "SERIAL1",
        "attach": True,
        "instanceValues": {},
    }


def test_vrf_workflow_coordinator_expands_vpc_peer_from_existing_attachment_query():
    """Verify peerSwitchId from the existing attachment query expands desired attachments."""

    desired = {
        ("ansible-vrf", "SERIAL1"): {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL1",
            "vlanId": 3701,
            "attach": True,
        }
    }
    attachment_details = [
        {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL1",
            "peerSwitchId": "SERIAL2",
            "attach": False,
            "status": "notApplicable",
        },
        {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL2",
            "peerSwitchId": "SERIAL1",
            "attach": False,
            "status": "notApplicable",
        },
    ]

    expanded = VrfAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, attachment_details)

    assert expanded == {
        ("ansible-vrf", "SERIAL1"): {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL1",
            "vlanId": 3701,
            "attach": True,
        },
        ("ansible-vrf", "SERIAL2"): {
            "vrfName": "ansible-vrf",
            "switchId": "SERIAL2",
            "vlanId": 3701,
            "attach": True,
        },
    }


def test_vrf_workflow_coordinator_attachment_207_failure_fails_fast():
    """Verify per-switch attachment failures are surfaced instead of entering deploy wait loops."""

    module = _Module({})

    class Coordinator:
        def __init__(self):
            self.module = module

    manager = VrfAttachmentManager(Coordinator())
    response = {
        "results": [
            {
                "status": "failed",
                "switchId": "SERIAL1",
                "vrfName": "ansible-vrf",
                "message": "Attach Response : Failed : VPC details not found",
            }
        ]
    }

    with pytest.raises(AssertionError, match="VRF attachment failed"):
        manager._raise_on_attachment_failures(response)


def test_vrf_workflow_coordinator_00085_overridden_new_vrf_queries_attachments_after_create():
    """
    # Summary

    Verify overridden can replace old VRFs with a brand-new attached VRF
    without querying attachments for the new VRF before it exists on ND, then
    query after CRUD to preserve vPC peer expansion metadata.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "overridden",
        "output_level": "debug",
        "config": [
            {
                "vrf_name": "ansible-new-vrf",
                "deploy": False,
                "attach": [{"ip_address": "192.0.2.10"}],
            }
        ],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    call_order = []
    posted = {}

    class FakeVrf:
        def __init__(self, vrf_name):
            self.vrf_name = vrf_name

        def get_identifier_value(self):
            return self.vrf_name, "msd_p"

    class FakeStateMachine:
        def __init__(self):
            self.existing = [FakeVrf("ansible-old-vrf")]

        def manage_state(self):
            call_order.append("state_machine")

    def attachment_details(_args, _strategy, vrf_names=None):
        call_order.append("query_attachments")
        assert vrf_names == ["ansible-old-vrf"]
        return []

    def new_attachment_details(_args, _strategy, vrf_names=None):
        call_order.append("query_new_attachments")
        assert vrf_names == ["ansible-new-vrf"]
        return _unattached_vpc_attachment_rows("ansible-new-vrf", "SERIAL1", "SERIAL2")

    def detach(_args, _strategy, vrf_names=None, attachment_details=None):
        call_order.append("detach")
        assert vrf_names == ["ansible-old-vrf"]
        assert attachment_details == []
        return {"deploy_targets": {}}

    def fail_current_attachment_query(*_args, **_kwargs):
        raise AssertionError("new overridden VRF attachments must not be queried before create")

    def post_attachments(_args, _strategy, payloads, deploy_targets, operation_type):
        call_order.append("post_attach")
        posted["payloads"] = payloads
        posted["deploy_targets"] = deploy_targets
        posted["operation_type"] = operation_type
        return {"changed": True, "deploy_targets": deploy_targets}

    def new_state_machine(args, strategy=None):
        assert args["config"] == module_args["config"]
        assert strategy is not None
        return FakeStateMachine(), "original-config", "original-state"

    def format_output(_sm):
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [{"vrf_name": "ansible-new-vrf"}],
            "diff": [],
        }

    object.__setattr__(
        coordinator,
        "_query_current_vrfs",
        lambda *_args, **_kwargs: (_sentinel for _sentinel in ()).throw(AssertionError("overridden must use state-machine existing data")),
    )
    object.__setattr__(coordinator, "_new_state_machine", new_state_machine)
    object.__setattr__(coordinator, "_current_attachment_details_ignore_missing", attachment_details)
    object.__setattr__(coordinator, "_current_attachment_details", new_attachment_details)
    object.__setattr__(coordinator, "_apply_deleted_attachment_phase", detach)
    object.__setattr__(coordinator, "_preflight_fabric_features", lambda *_args, **_kwargs: None)
    object.__setattr__(coordinator, "_current_attachment_map", fail_current_attachment_query)
    object.__setattr__(
        coordinator,
        "_desired_attachment_map",
        lambda *_args: {
            ("ansible-new-vrf", "SERIAL1"): {
                "vrfName": "ansible-new-vrf",
                "switchId": "SERIAL1",
                "attach": True,
            }
        },
    )
    object.__setattr__(coordinator, "_post_vrf_attachments", post_attachments)
    object.__setattr__(coordinator, "_format_state_machine_output", format_output)
    object.__setattr__(coordinator, "_restore_state_machine_params", lambda *_args: None)
    object.__setattr__(coordinator, "_build_pending_vrf_deploy_payloads", lambda *_args: [])
    object.__setattr__(coordinator, "_ensure_vrfs_have_no_networks", lambda *_args, **_kwargs: None)

    result = coordinator._run_state_machine_with_attachments(dict(module_args))

    assert call_order == ["query_attachments", "detach", "state_machine", "query_new_attachments", "post_attach"]
    assert posted["payloads"] == [
        {
            "vrfName": "ansible-new-vrf",
            "switchId": "SERIAL1",
            "attach": True,
        },
    ]
    assert posted["deploy_targets"] == {}
    assert result["changed"] is True


def test_vrf_workflow_coordinator_00090_delete_precheck_blocks_network_references():
    """
    # Summary

    Verify VRF delete fails before detach/delete when networks still reference
    the target VRF.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [{"vrf_name": "ansible-msd-vrf"}],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )

    object.__setattr__(
        coordinator,
        "_current_networks_for_vrfs",
        lambda *_args, **_kwargs: [
            {
                "vrfName": "ansible-msd-vrf",
                "networkName": "ansible-net-a",
            }
        ],
    )

    with pytest.raises(AssertionError) as exc:
        coordinator._ensure_vrfs_have_no_networks(
            module_args,
            _ParentStrategy(),
            ["ansible-msd-vrf"],
        )

    assert "Cannot delete VRF" in str(exc.value)
    assert "ansible-net-a" in str(exc.value)


def test_vrf_workflow_coordinator_delete_dependency_check_batches_network_query():
    """
    # Summary

    Verify network dependency checks issue one filtered query for all target
    VRFs instead of one GET per VRF.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "deleted",
        "output_level": "debug",
        "config": [],
    }
    coordinator = VrfWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    vrf_names = [f"ansible-vrf-{idx}" for idx in range(50)]
    calls = []

    def query(_module_args, _strategy, queried_vrf_names, use_filter):
        calls.append((list(queried_vrf_names), use_filter))
        return [
            {
                "vrfName": "ansible-vrf-17",
                "networkName": "ansible-net-17",
            }
        ]

    object.__setattr__(coordinator, "_query_networks_for_vrfs", query)

    networks = coordinator._current_networks_for_vrfs(
        module_args,
        _ParentStrategy(),
        vrf_names,
    )

    assert calls == [(vrf_names, True)]
    assert networks == [
        {
            "vrfName": "ansible-vrf-17",
            "networkName": "ansible-net-17",
        }
    ]


@pytest.mark.parametrize(
    "response,expected",
    [
        ([{"vrfName": "BLUE"}], [{"vrfName": "BLUE"}]),
        ({"vrfs": [{"vrfName": "BLUE"}]}, [{"vrfName": "BLUE"}]),
        ({"items": [{"vrfName": "BLUE"}]}, [{"vrfName": "BLUE"}]),
        ({"unexpected": 1}, []),
        (None, []),
    ],
)
def test_vrf_scoped_query_result_shapes(response, expected):
    coordinator = VrfWorkflowCoordinator(_Module({"state": "deleted", "config": []}), _StandaloneStrategy())

    class Orchestrator:
        def query_by_names(self, names):
            assert names == ["BLUE"]
            return response

    coordinator._new_vrf_orchestrator = lambda *_args: (Orchestrator(), None)
    assert coordinator._query_current_vrfs_by_names({"state": "deleted"}, coordinator.strategy, ["BLUE"]) == expected


@pytest.mark.parametrize("state", ["merged", "gathered"])
def test_vrf_orchestrator_creation_keeps_parent_queries_at_parent_scope(state, monkeypatch):
    from types import SimpleNamespace

    coordinator = VrfWorkflowCoordinator(_Module({"state": "original", "config": [{"vrf_name": "ORIGINAL"}]}), _StandaloneStrategy())
    calls = []

    class Orchestrator:
        def __init__(self, **kwargs):
            assert "enrich_mcfg_parent_from_children" not in kwargs
            calls.append(kwargs["strategy"])

        @staticmethod
        def prepare_config_data(config):
            return config

    monkeypatch.setattr(coordinator_mod, "NDVrfOrchestrator", Orchestrator)
    monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
    coordinator._new_vrf_orchestrator({"state": state, "config": []}, coordinator.strategy)
    snapshot = SimpleNamespace(existing={}, proposed={})
    monkeypatch.setattr(coordinator_mod, "NDStateMachine", lambda **_kwargs: snapshot)
    sm, original_config, original_state = coordinator._new_state_machine({"state": state, "config": []})
    assert sm is snapshot
    coordinator._restore_state_machine_params(original_config, original_state)
    assert calls == [coordinator.strategy, coordinator.strategy]
    assert coordinator.module.params == {"state": "original", "config": [{"vrf_name": "ORIGINAL"}]}


@pytest.mark.parametrize(
    ("state", "existing", "explicit_v6", "expect_fallback"),
    [
        ("merged", False, False, True),
        ("merged", True, False, True),
        ("merged", True, True, True),
        ("replaced", True, False, True),
        ("overridden", True, False, True),
    ],
)
def test_vrf_sparse_ipv4_map_preserves_existing_ipv6_override(monkeypatch, state, existing, explicit_v6, expect_fallback):
    coordinator = VrfWorkflowCoordinator(_Module({"state": "original", "config": []}), _StandaloneStrategy())
    existing_models = (
        [
            VrfDataModel.from_response(
                {
                    "fabricName": "AK-VXLAN",
                    "vrfName": "BLUE",
                    "coreData": {
                        "vrfRouteMap": "OLD-V4",
                        "v6VrfRouteMap": "CUSTOM-V6",
                    },
                }
            )
        ]
        if existing
        else []
    )

    class Orchestrator:
        configure_write_models = coordinator_mod.NDVrfOrchestrator.configure_write_models

        def __init__(self, **_kwargs):
            self.write_capabilities = VrfWriteCapabilities("4.3.1.175")

        @staticmethod
        def prepare_config_data(config):
            return [
                {
                    "fabric_name": "AK-VXLAN",
                    "vrf_name": "BLUE",
                    "core_data": {
                        "vrfRouteMap": "NEW-V4",
                        **({"v6VrfRouteMap": "CUSTOM-V6"} if explicit_v6 else {}),
                    },
                }
            ]

    class StateMachine:
        def __init__(self, module, model_orchestrator):
            self.model_orchestrator = model_orchestrator
            self.existing = NDConfigCollection(VrfDataModel, existing_models)
            self.proposed = NDConfigCollection.from_ansible_config(module.params["config"], VrfDataModel)

    monkeypatch.setattr(coordinator_mod, "NDVrfOrchestrator", Orchestrator)
    monkeypatch.setattr(coordinator_mod, "NDStateMachine", StateMachine)
    monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
    entry = {"vrf_name": "BLUE", "redist_direct_rmap": "NEW-V4"}
    if explicit_v6:
        entry["v6_redist_direct_rmap"] = "CUSTOM-V6"
    sm, original_config, original_state = coordinator._new_state_machine({"state": state, "config": [entry]})
    try:
        proposed = sm.proposed.get(("BLUE", "AK-VXLAN"))
        assert ("v6VrfRouteMap" in proposed.core_data) is (expect_fallback and (state != "merged" or not existing or explicit_v6))
        if existing:
            assert sm.existing.get_diff_config(proposed, exclude_unset=state == "merged") == "changed"
        if existing and state == "merged" and not explicit_v6:
            merged = sm.existing.merge(proposed)
            assert merged.core_data["v6VrfRouteMap"] == "CUSTOM-V6"
            assert merged.to_payload()["coreData"] == {
                "vrfRouteMap": "NEW-V4",
                "v6VrfRouteMap": "CUSTOM-V6",
            }
    finally:
        coordinator._restore_state_machine_params(original_config, original_state)


def test_standalone_effective_validation_failure_restores_module_params(monkeypatch):
    original = {"state": "original", "config": []}
    coordinator = VrfWorkflowCoordinator(_Module(original.copy()), _StandaloneStrategy())

    class Orchestrator:
        configure_write_models = coordinator_mod.NDVrfOrchestrator.configure_write_models

        def __init__(self, **_kwargs):
            self.write_capabilities = VrfWriteCapabilities("4.3.1.175")

        @staticmethod
        def prepare_config_data(_config):
            return [{"fabric_name": "AK-VXLAN", "vrf_name": "BLUE", "fabric_data": {"trmData": {"v4RpAddress": "192.0.2.9"}}}]

    class StateMachine:
        def __init__(self, module, model_orchestrator):
            self.model_orchestrator = model_orchestrator
            self.existing = NDConfigCollection(VrfDataModel)
            self.proposed = NDConfigCollection.from_ansible_config(module.params["config"], VrfDataModel)

    monkeypatch.setattr(coordinator_mod, "NDVrfOrchestrator", Orchestrator)
    monkeypatch.setattr(coordinator_mod, "NDStateMachine", StateMachine)
    monkeypatch.setattr(coordinator, "_new_rest_send", RestSend)
    with pytest.raises(ValidationError, match="require trm_enable=True"):
        coordinator._new_state_machine({"state": "merged", "config": [{"vrf_name": "BLUE", "rp_address": "192.0.2.9"}]})
    assert coordinator.module.params == original


def test_vrf_parent_skips_child_task_when_only_fabric_name_is_given(monkeypatch):
    coordinator = VrfWorkflowCoordinator(_Module({"fabric_name": "MSD", "state": "merged", "config": []}), _ParentStrategy())
    monkeypatch.setattr(coordinator, "_parse_config", lambda config, *_args: config)
    monkeypatch.setattr(coordinator, "_run_state_machine_with_attachments", lambda *_args, **_kwargs: {"changed": False, "failed": False})
    monkeypatch.setattr(coordinator, "_collect_deferred_deploy_payloads", lambda *_args: [])
    monkeypatch.setattr(coordinator, "_build_structured_result", lambda *_args: {"changed": False, "failed": False})
    result = coordinator._handle_parent_workflow(
        {"fabric_name": "MSD", "state": "merged", "config": [{"vrf_name": "BLUE", "child_fabric_config": [{"fabric_name": "AK-VXLAN"}]}]},
        "multisite_parent",
    )
    assert result == {"changed": False, "failed": False}
    assert any(entry["event"] == "child_task_skipped_without_child_options" for entry in coordinator.workflow_trace)


@pytest.mark.parametrize("child_value", [False, True])
def test_mcfg_child_l3vni_override_reaches_child(monkeypatch, child_value):
    """MCFG routes explicit no-VLAN intent through the child path."""
    coordinator = VrfWorkflowCoordinator(_Module({"fabric_name": "MCFG_C", "state": "merged", "config": []}), _McfgParentStrategy())
    monkeypatch.setattr(coordinator.strategy, "child_fabric_members", lambda: ["nacfab"])
    monkeypatch.setattr(coordinator, "_parse_config", lambda config, *_args: config)
    monkeypatch.setattr(coordinator, "_preflight_child_feature_tasks", lambda *_args: None)
    monkeypatch.setattr(coordinator, "_run_state_machine_with_attachments", lambda *_args, **_kwargs: {"changed": False, "failed": False})
    monkeypatch.setattr(coordinator, "_collect_deferred_deploy_payloads", lambda *_args: [])
    monkeypatch.setattr(coordinator, "_build_structured_result", lambda *_args: {"changed": False, "failed": False})
    child_tasks = []
    monkeypatch.setattr(coordinator, "_run_child_task", lambda task: (child_tasks.append(task) or {"changed": False, "failed": False}))
    child = {"fabric_name": "nacfab", "l3vni_wo_vlan": child_value}
    module_args = {
        "fabric_name": "MCFG_C",
        "state": "merged",
        "config": [{"vrf_name": "BLUE", "child_fabric_config": [child]}],
    }
    coordinator._handle_parent_workflow(module_args, "multicluster_parent")
    assert child_tasks[0]["module_args"]["config"][0]["l3vni_wo_vlan"] is child_value
