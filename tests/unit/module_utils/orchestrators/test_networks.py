# -*- coding: utf-8 -*-

"""Unit tests for network config and payload orchestration."""

from __future__ import annotations

from copy import deepcopy

import pytest

from types import SimpleNamespace
from unittest.mock import patch
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator

from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.types import ConfigActions
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.config_models import (
    NETWORK_DEFINITION_INTENT_FIELDS,
    NetworkConfigModel,
    NetworkParentConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.enums import (
    ConfigurationStatus,
    VlanNetworkType,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_argument_specs import (
    network_base_argument_spec,
    network_module_argument_spec,
    network_parent_argument_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_attachment_manager import (
    NetworkAttachmentManager,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_config_utils import (
    network_name_filter,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_fabric_resolver import NetworkFabricResolver
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.networks import (
    NDNetworkOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_workflow_coordinator import (
    NetworkWorkflowCoordinator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators import network_workflow_coordinator as coordinator_mod
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_state_machine import (
    NetworkStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.staged_state_helpers import crud_module_args
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.standalone_network import (
    StandaloneNetworkStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.child_network import (
    ChildNetworkStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multicluster_parent_network import (
    MulticlusterParentNetworkStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multisite_parent_network import (
    MultisiteParentNetworkStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError


class _Module:
    def __init__(self, params):
        self.params = params
        self.check_mode = False
        self._verbosity = 3

    def fail_json(self, **kwargs):
        raise AssertionError(kwargs)


class _NetworkAttachmentCoordinator:
    def __init__(self):
        self.traces = []

    def _trace(self, event, **details):
        self.traces.append((event, details))


class _RecordingNetworkAttachmentManager(NetworkAttachmentManager):
    def __init__(self, coordinator):
        super().__init__(coordinator)
        self.posts = []

    def post_network_attachments(self, _module_args, _strategy, payloads, deploy_targets, operation_type):
        self.posts.append((payloads, deploy_targets, operation_type))
        return {"changed": True, "payloads": payloads, "deploy_targets": deploy_targets}


class _ParentStrategy:
    config_model_cls = NetworkParentConfigModel
    fabric_data = {"members": [{"fabricName": "child1"}]}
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
        return ["child1"]

    def get_argument_spec(self):
        return network_parent_argument_spec()

    def build_child_task_args(self, child_fabric_name, network_configs, state):
        return {
            "fabric_name": child_fabric_name,
            "state": state,
            "config": network_configs,
        }


class _FakeStateMachine:
    existing = []

    def __init__(self, calls, existing=None):
        self.calls = calls
        self.existing = existing or []
        self.state = None

    def manage_state(self):
        self.calls.append(("manage_state", self.state))


class _MergedNetworkCoordinatorStub:
    """Adapt focused merged-flow doubles to the single pre-CRUD inventory query."""

    @property
    def attachments(self):
        return NetworkAttachmentManager(self)

    def _new_state_machine(self, module_args, strategy):
        coordinator = self

        class StateMachine:
            existing = [_ExistingNetwork("BLUE_NET")]
            before = {"BLUE_NET": object()}

            def manage_state(self):
                self.result = coordinator._run_state_machine(module_args, strategy)

        return StateMachine(), None, None

    @staticmethod
    def _configured_network_names(config):
        return [item["network_name"] for item in config]

    @staticmethod
    def _current_attachment_details_ignore_missing(*_args):
        return []

    @staticmethod
    def _attachment_map_from_details(*_args):
        return {}

    @staticmethod
    def _preflight_fabric_features(*_args, **_kwargs):
        pass

    @staticmethod
    def _format_state_machine_output(sm):
        return sm.result

    @staticmethod
    def _restore_state_machine_params(*_args):
        pass


class _ExistingNetwork:
    def __init__(self, network_name):
        self.network_name = network_name


class _ReplacedNetworkCoordinator:
    def __init__(self):
        self.module = _Module({"state": "replaced"})
        self.attachments = NetworkAttachmentManager(self)
        self.calls = []
        self.state_machine = _FakeStateMachine(self.calls)
        self.post_attachment_details = [
            {
                "networkName": "BLUE_NET",
                "switchId": "SW1",
                "peerSwitchId": "SW2",
                "attach": False,
            },
            {
                "networkName": "BLUE_NET",
                "switchId": "SW2",
                "peerSwitchId": "SW1",
                "attach": False,
            },
        ]

    @staticmethod
    def _desired_attachment_map(_module_args, _strategy):
        return {("BLUE_NET", "SW1"): {"networkName": "BLUE_NET", "switchId": "SW1", "attach": True}}

    @staticmethod
    def _configured_network_names(_config):
        return ["BLUE_NET"]

    @staticmethod
    def _deploy_enabled_by_network(_config):
        return {"BLUE_NET": True}

    def _new_state_machine(self, module_args, _strategy):
        self.state_machine.state = module_args["state"]
        self.calls.append(("new_state_machine",))
        return self.state_machine, "original-config", "original-state"

    @staticmethod
    def _preflight_fabric_features(*_args, **_kwargs):
        pass

    def _current_attachment_details_ignore_missing(self, *_args, **_kwargs):
        raise AssertionError("first-create replaced must not query missing Network attachments")

    @staticmethod
    def _attachment_map_from_details(attachments, network_names=None):
        return NetworkAttachmentManager.attachment_map_from_details(attachments, network_names)

    def _current_attachment_details(self, _module_args, _strategy, network_names):
        self.calls.append(("post_query", network_names))
        return list(self.post_attachment_details)

    def _apply_attachment_phase(
        self,
        _module_args,
        _strategy,
        phase,
        desired=None,
        current_network_names=None,
        current=None,
        attachment_details=None,
        **_kwargs,
    ):
        self.calls.append((phase, current_network_names, current, attachment_details))
        if phase == "pre":
            assert current_network_names == []
            assert current == {}
            assert attachment_details == []
            return {"current": current, "payloads": [], "desired": desired, "deploy_targets": {}}
        assert phase == "post"
        assert current_network_names == ["BLUE_NET"]
        assert current == {}
        assert attachment_details == self.post_attachment_details
        desired = NetworkAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, attachment_details)
        return {
            "payloads": [desired[("BLUE_NET", "SW1")], desired[("BLUE_NET", "SW2")]],
            "deploy_targets": {"BLUE_NET": {"SW1", "SW2"}},
        }

    @staticmethod
    def _format_state_machine_output(_state_machine):
        return {"changed": True, "failed": False, "after": [{"network_name": "BLUE_NET"}]}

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
    def _build_pending_network_deploy_payloads(_result, _config, _module_args, _strategy, _existing_names=None):
        return []

    def _restore_state_machine_params(self, original_config, original_state):
        self.calls.append(("restore", original_config, original_state))

    def _trace(self, event, **_details):
        self.calls.append(("trace", event))


class _StagedNetworkCoordinator:
    def __init__(self):
        self.module = _Module({"state": "staged"})
        self.attachments = NetworkAttachmentManager(self)
        self.calls = []
        self.state_machine = _FakeStateMachine(self.calls, existing=[_ExistingNetwork("BLUE_NET"), _ExistingNetwork("OMIT_NET")])
        self.current_attachment_details = [
            {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True},
            {"networkName": "BLUE_NET", "switchId": "SERIAL2", "attach": True},
            {"networkName": "OMIT_NET", "switchId": "SERIAL3", "attach": True},
        ]

    @staticmethod
    def _desired_attachment_map(_module_args, _strategy):
        return {("BLUE_NET", "SERIAL1"): {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True}}

    @staticmethod
    def _configured_network_names(config):
        return [network["network_name"] for network in config]

    @staticmethod
    def _deploy_enabled_by_network(config):
        return {network["network_name"]: network.get("deploy", True) for network in config}

    def _new_state_machine(self, module_args, _strategy):
        self.state_machine.state = module_args["state"]
        self.calls.append(("new_state_machine", module_args["state"], list(module_args.get("config") or [])))
        return self.state_machine, "original-config", "original-state"

    @staticmethod
    def _preflight_fabric_features(*_args, **_kwargs):
        pass

    def _current_attachment_details_ignore_missing(self, _module_args, _strategy, network_names):
        self.calls.append(("attachment_query", network_names))
        return list(self.current_attachment_details)

    @staticmethod
    def _attachment_map_from_details(attachments, network_names=None):
        return NetworkAttachmentManager.attachment_map_from_details(attachments, network_names)

    @staticmethod
    def _filter_attachment_details_by_network(attachments, network_names):
        return NetworkAttachmentManager.filter_attachment_details_by_network(attachments, network_names)

    def _ensure_networks_have_no_networks(self, _module_args, _strategy, network_names):
        raise AssertionError(f"staged must not run Network deletion dependency checks: {network_names}")

    def _apply_deleted_attachment_phase(self, _module_args, _strategy, network_names, attachment_details=None):
        self.calls.append(("omitted_detach", network_names, attachment_details))
        return {"changed": True, "payloads": [{"networkName": network_names[0], "switchId": "SERIAL3", "attach": False}], "deploy_targets": {}}

    def _apply_attachment_phase(
        self,
        module_args,
        _strategy,
        phase,
        desired=None,
        current_network_names=None,
        current=None,
        attachment_details=None,
        **_kwargs,
    ):
        self.calls.append(("attachment_phase", phase, module_args["state"], current_network_names, current, attachment_details))
        if phase == "pre":
            return {
                "changed": True,
                "payloads": NetworkAttachmentManager(self).planned_detach_payloads(
                    module_args["state"],
                    module_args.get("config") or [],
                    current,
                    desired,
                ),
                "current": current,
                "desired": desired,
                "deploy_targets": {},
            }
        return {"changed": False, "payloads": [], "current": current, "desired": desired, "deploy_targets": {}}

    @staticmethod
    def _format_state_machine_output(_state_machine):
        return {"changed": True, "failed": False, "after": [{"network_name": "BLUE_NET"}]}

    @staticmethod
    def _merge_api_trace(result, trace, prepend=False):
        if prepend:
            result.setdefault("prepended", []).append(trace)
        if trace.get("changed"):
            result["changed"] = True

    @staticmethod
    def _build_delete_deploy_payloads(*_target_maps):
        raise AssertionError("staged must not build delete deploy payloads")

    @staticmethod
    def _build_deploy_payloads(_config, *_target_maps):
        raise AssertionError("staged must not build deploy payloads")

    @staticmethod
    def _build_pending_network_deploy_payloads(_result, _config, _module_args, _strategy, _existing_names=None):
        raise AssertionError("staged must not build pending deploy payloads")

    def _query_current_networks_with_trace(self, *_args):
        raise AssertionError("staged test should not need the fallback pending Network query")

    def _wait_for_network_attachments_delete_ready(self, _module_args, _strategy, network_names):
        raise AssertionError(f"staged must not wait for attachment delete readiness: {network_names}")

    def _wait_for_networks_delete_ready(self, _module_args, _strategy, network_names):
        raise AssertionError(f"staged must not wait for Network delete readiness: {network_names}")

    def _restore_state_machine_params(self, original_config, original_state):
        self.calls.append(("restore", original_config, original_state))

    def _trace(self, event, **_details):
        self.calls.append(("trace", event))


def _orchestrator():
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    return NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )


def _validated_network_config(config):
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_module_argument_spec()}})
    result = validator.validate({"config": config})
    assert not result.error_messages
    return result.validated_parameters["config"]


def test_network_payload_model_defaults_exposed_false_flags_for_standalone_vxlan():
    orchestrator = _orchestrator()

    payload_data = orchestrator._transform_config_to_payload_model_data(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer3",
            "network_id": 30001,
            "vlan_id": 2301,
            "vrf_name": "BLUE_VRF",
        },
        "fab1",
    )

    model = orchestrator.model_class.from_config(payload_data)
    payload = orchestrator._create_or_update_payload(model)
    assert payload["l2Data"]["xConnect"] is False
    assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is False
    assert payload["l3Data"]["fabricData"]["ipv4Trm"] is False
    assert payload["l3Data"]["fabricData"]["ipv6Trm"] is False


def test_network_attachment_manager_staged_detaches_like_overridden():
    manager = NetworkAttachmentManager(coordinator=object())
    current = {
        ("BLUE_NET", "SERIAL1"): {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True},
        ("BLUE_NET", "SERIAL2"): {"networkName": "BLUE_NET", "switchId": "SERIAL2", "attach": True},
    }
    desired = {("BLUE_NET", "SERIAL1"): {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True}}

    assert manager.planned_detach_payloads("staged", [{"network_name": "BLUE_NET"}], current, desired) == [
        {"networkName": "BLUE_NET", "switchId": "SERIAL2", "attach": False}
    ]


def test_network_attachment_manager_staged_pre_phase_posts_detach():
    coordinator = _NetworkAttachmentCoordinator()
    manager = _RecordingNetworkAttachmentManager(coordinator)

    trace = manager.apply_phase(
        {"state": "staged", "config": [{"network_name": "BLUE_NET"}]},
        StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
        phase="pre",
        desired={},
        current_network_names=["BLUE_NET"],
        current={("BLUE_NET", "SERIAL1"): {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True, "vlanId": 100}},
        attachment_details=[{"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True, "vlanId": 100}],
    )

    assert trace["payloads"] == [{"networkName": "BLUE_NET", "switchId": "SERIAL1", "vlanId": 100, "attach": False}]
    assert manager.posts[0][0] == trace["payloads"]
    assert ("network_attachment_phase_skip", {"phase": "pre", "reason": "state_not_pre_detach"}) not in coordinator.traces


def test_network_attachment_manager_staged_post_phase_posts_attach():
    coordinator = _NetworkAttachmentCoordinator()
    manager = _RecordingNetworkAttachmentManager(coordinator)
    desired = {
        ("BLUE_NET", "SERIAL1"): {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "interfaces": [{"interfaceRange": "Ethernet1/1", "mode": "trunk"}],
            "attach": True,
        }
    }

    trace = manager.apply_phase(
        {"state": "staged", "config": [{"network_name": "BLUE_NET", "attach": [{"switch_id": "SERIAL1"}]}]},
        StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
        phase="post",
        desired=desired,
        current_network_names=["BLUE_NET"],
        current={},
        attachment_details=[{"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": False}],
    )

    assert trace["payloads"] == [desired[("BLUE_NET", "SERIAL1")]]
    assert manager.posts[0][0] == trace["payloads"]
    assert ("network_attachment_phase_skip", {"phase": "post", "reason": "state_not_post_attach"}) not in coordinator.traces


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_network_staged_detaches_omitted_networks_without_running_overridden_crud_delete(strategy_cls):
    coordinator = _StagedNetworkCoordinator()
    state_machine = NetworkStateMachine(coordinator)

    config = [{"network_name": "BLUE_NET", "attach": [{"switch_id": "SERIAL1"}]}]

    result = state_machine.run({"state": "staged", "config": config}, strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}))

    assert result["changed"] is True
    assert coordinator.calls.count(("new_state_machine", "staged", config)) == 1
    assert not any(call[0] == "new_state_machine" and call[1] == "overridden" for call in coordinator.calls)
    assert not any(call[0] == "new_state_machine" and call[1] == "replaced" for call in coordinator.calls)
    assert ("manage_state", "replaced") in coordinator.calls
    assert ("attachment_query", ["BLUE_NET", "OMIT_NET"]) in coordinator.calls
    assert (
        "omitted_detach",
        ["OMIT_NET"],
        [{"networkName": "OMIT_NET", "switchId": "SERIAL3", "attach": True}],
    ) in coordinator.calls


def test_network_replaced_first_create_with_attachment_skips_missing_pre_query():
    """
    # Summary

    Verify first-create state=replaced does not query attachments for a Network
    that is absent before CRUD creation.
    """
    coordinator = _ReplacedNetworkCoordinator()
    state_machine = NetworkStateMachine(coordinator)

    result = state_machine.run(
        {
            "state": "replaced",
            "config": [
                {
                    "network_name": "BLUE_NET",
                    "attach": [
                        {
                            "ip_address": "192.0.2.10",
                            "interfaces": [{"interface_range": "Ethernet1/1", "mode": "trunk"}],
                        }
                    ],
                }
            ],
        },
        StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
    )

    assert result["changed"] is True
    assert ("pre", [], {}, []) in coordinator.calls
    assert ("manage_state", "replaced") in coordinator.calls
    assert ("post_query", ["BLUE_NET"]) in coordinator.calls
    assert ("post", ["BLUE_NET"], {}, coordinator.post_attachment_details) in coordinator.calls


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_feature_preflight_rejects_before_replaced_attachment_or_crud(check_mode):
    coordinator = _ReplacedNetworkCoordinator()
    coordinator.module.check_mode = check_mode

    def reject_feature(*_args, **_kwargs):
        raise ValueError("fabric feature disabled")

    coordinator._preflight_fabric_features = reject_feature

    with pytest.raises(ValueError, match="fabric feature disabled"):
        NetworkStateMachine(coordinator).run(
            {"state": "replaced", "config": [{"network_name": "BLUE_NET", "attach": [{"switch_id": "SW1"}]}]},
            StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
        )

    assert not any(call[0] in ("pre", "post", "manage_state") for call in coordinator.calls)


def test_network_attachment_manager_expands_desired_vpc_peer_with_empty_interfaces():
    desired = {
        ("BLUE_NET", "SW1"): {
            "networkName": "BLUE_NET",
            "switchId": "SW1",
            "vlanId": 3001,
            "interfaces": [{"interfaceRange": "Ethernet1/29", "mode": "trunk"}],
            "attach": True,
        },
        ("BLUE_NET", "SW3"): {
            "networkName": "BLUE_NET",
            "switchId": "SW3",
            "vlanId": 3001,
            "interfaces": [{"interfaceRange": "Ethernet1/29", "mode": "trunk"}],
            "attach": True,
        },
    }
    attachment_details = [
        {"networkName": "BLUE_NET", "switchId": "SW1", "peerSwitchId": "SW2", "attach": False},
        {"networkName": "BLUE_NET", "switchId": "SW2", "peerSwitchId": "SW1", "attach": False},
        {"networkName": "BLUE_NET", "switchId": "SW3", "attach": False},
    ]

    expanded = NetworkAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, attachment_details)

    assert sorted(expanded) == [
        ("BLUE_NET", "SW1"),
        ("BLUE_NET", "SW2"),
        ("BLUE_NET", "SW3"),
    ]
    assert expanded[("BLUE_NET", "SW2")] == {
        "networkName": "BLUE_NET",
        "switchId": "SW2",
        "interfaces": [],
        "attach": True,
    }


def test_network_attachment_replaced_pre_phase_keeps_controller_added_vpc_peer():
    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def __init__(self):
            self.posted_payloads = []

        @staticmethod
        def _new_network_orchestrator(_module_args, _strategy):
            raise AssertionError("idempotent pre-phase must not post attachments")

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    current = {
        ("BLUE_NET", "SW1"): {"networkName": "BLUE_NET", "switchId": "SW1", "peerSwitchId": "SW2", "attach": True},
        ("BLUE_NET", "SW2"): {"networkName": "BLUE_NET", "switchId": "SW2", "peerSwitchId": "SW1", "attach": True},
        ("BLUE_NET", "SW3"): {"networkName": "BLUE_NET", "switchId": "SW3", "attach": True},
    }
    desired = {
        ("BLUE_NET", "SW1"): {"networkName": "BLUE_NET", "switchId": "SW1", "attach": True},
        ("BLUE_NET", "SW3"): {"networkName": "BLUE_NET", "switchId": "SW3", "attach": True},
    }
    attachment_details = list(current.values())

    trace = manager.apply_phase(
        {
            "state": "replaced",
            "config": [{"network_name": "BLUE_NET"}],
        },
        StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
        phase="pre",
        desired=desired,
        current_network_names=["BLUE_NET"],
        current=current,
        attachment_details=attachment_details,
    )

    assert trace == {"current": current}


def test_network_workflow_coordinator_resolves_strategy_with_gen3_restsend():
    events = []
    module = _Module({"fabric_name": "fab1", "state": "gathered", "config": []})
    module.check_mode = True

    class FakeResolver:
        def __init__(self, rest_send, fabric_name):
            events.append(("NetworkFabricResolver", rest_send, fabric_name))
            self.workflow_trace = [{"event": "fabric_resolver_start"}]

        def resolve(self):
            events.append(("resolve",))
            return StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})

    with patch.object(coordinator_mod, "NetworkFabricResolver", FakeResolver):
        coordinator = NetworkWorkflowCoordinator(module=module)
        strategy = coordinator._resolve_strategy(dict(module.params))

    resolver_rest_send = events[0][1]
    assert strategy.fabric_type == "standalone"
    assert resolver_rest_send.params["check_mode"] is False
    assert resolver_rest_send.timeout == 1
    assert resolver_rest_send.send_interval == 1
    assert events == [("NetworkFabricResolver", resolver_rest_send, "fab1"), ("resolve",)]
    assert coordinator.workflow_trace[0]["event"] == "fabric_resolver_start"


def _mcfg_parent_orchestrator():
    strategy = MulticlusterParentNetworkStrategy(
        fabric_name="MCFG_FAB",
        fabric_data={
            "managementType": "vxlan",
            "onemanageProxyPath": "/onemanage",
            "manageFabricDetails": {
                "management": {
                    "networkTemplate": "Default_Network_Universal",
                    "networkExtensionTemplate": "Default_Network_Extension_Universal",
                }
            },
        },
    )
    return NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )


def test_network_config_model_preserves_missing_attachment_interfaces():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer2",
            "vlan_id": 2301,
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                }
            ],
        }
    )

    assert "interfaces" not in model.to_config()["attach"][0]


def test_network_parent_child_task_args_follow_property_state_without_child_deletion():
    """
    # Summary

    Verify merged child intent stays sparse, while authoritative parent states
    replace named child definitions without using child-wide deletion scope.
    """
    strategy = MulticlusterParentNetworkStrategy(
        fabric_name="MCFG_R",
        fabric_data={"members": [{"fabricName": "AK-VXLAN", "clusterName": "ND42-REL"}]},
    )

    for state in ("merged", "replaced", "overridden"):
        args = strategy.build_child_task_args(
            child_fabric_name="AK-VXLAN",
            network_configs=[{"network_name": "BLUE_NET", "multicast_group_address": "239.1.1.10"}],
            state=state,
        )
        assert args["state"] == ("merged" if state == "merged" else "replaced")

    args = strategy.build_child_task_args(
        child_fabric_name="AK-VXLAN",
        network_configs=[{"network_name": "BLUE_NET"}],
        state="gathered",
    )
    assert args["state"] == "gathered"


def test_network_parent_argument_spec_includes_child_config():
    spec = network_parent_argument_spec()
    child_spec = spec["child_fabric_config"]["options"]

    assert "child_fabric_config" in spec
    assert spec["attach"]["options"]["interfaces"]["options"]["mode"]["choices"]
    assert spec["attach"]["options"]["interfaces"]["options"]["mode"]["required"] is True
    assert spec["attach"]["options"]["interfaces"]["options"]["interface_range"]["required"] is True
    assert "default" not in spec["attach"]["options"]["interfaces"]
    assert spec["attach"]["options"]["deploy"]["default"] is True
    assert "ports" not in spec["attach"]["options"]
    assert "tor_ports" not in spec["attach"]["options"]
    assert "attachment_options" in spec["attach"]["options"]
    assert spec["attach"]["options"]["attachment_options"]["options"]["svi_enabled"]["type"] == "bool"
    assert spec["attach"]["options"]["attachment_options"]["options"]["dpu_affinity"]["choices"] == ["dynamic", "dpu1", "dpu2", "dpu3", "dpu4"]
    assert spec["attach"]["options"]["attachment_options"]["options"]["switch_route_target_import"]["elements"] == "str"
    assert "instance_values" not in spec["attach"]["options"]
    assert "freeform_config" in spec["attach"]["options"]
    assert "extra_config" not in spec["attach"]["options"]
    assert "net_name" not in spec
    assert "net_id" not in spec
    assert "network_type" not in spec
    assert "l2_fabric_data" not in spec
    assert "gw_ip_subnet" not in spec
    assert "config_actions" not in spec
    assert spec["vlan_network_type"]["choices"] == ["normal", "primary", "community", "isolated"]
    assert "network_id" not in child_spec
    assert child_spec["x_connect"] == network_module_argument_spec()["x_connect"]
    for field in (
        "gateway_ipv4_address",
        "gateway_ipv6_address",
        "secondary_gateway_ipv6_collection",
        "vlan_intf_desc",
        "mtu",
        "routing_tag",
    ):
        assert field in spec
        assert field not in child_spec
    assert "ds_vni" not in spec
    assert "ds_vni" not in child_spec
    assert "vrf_name" not in child_spec
    assert "network_mode" not in child_spec
    assert "network_name" not in child_spec
    assert "vlan_id" not in child_spec
    assert "vlan_name" not in child_spec
    assert "secondary_gateway_ipv4_collection" not in child_spec
    assert "arp_suppression" not in child_spec
    assert "attach" not in child_spec
    assert "enable_ir" not in child_spec
    assert "l2_fabric_data" not in child_spec
    assert "netflow_enable" in child_spec
    assert "gateway_on_border" in child_spec


@pytest.mark.parametrize(
    "field,value",
    [
        ("network_name", "OTHER"),
        ("network_mode", "layer2"),
        ("vrf_name", "OTHER"),
        ("network_id", 901031),
        ("vlan_id", 3131),
        ("vlan_name", "CHILD_VLAN"),
        ("secondary_gateway_ipv4_collection", ["192.0.2.2/24"]),
        ("arp_suppression", True),
        ("gateway_ipv4_address", "192.0.2.1/24"),
        ("gateway_ipv6_address", "2001:db8::1/64"),
        ("secondary_gateway_ipv6_collection", ["2001:db8::2/64"]),
        ("vlan_intf_desc", "Child SVI"),
        ("mtu", 9000),
        ("routing_tag", 77),
        ("route_target_both", True),
        ("route_target_both", False),
    ],
)
def test_network_child_argument_spec_rejects_parent_owned_fields(field, value):
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_parent_argument_spec()}})
    result = validator.validate({"config": [{"network_name": "BLUE_NET", "child_fabric_config": [{"fabric_name": "child1", field: value}]}]})
    assert result.error_messages
    assert field in str(result.error_messages)


def test_network_downstream_vni_is_not_in_argument_spec():
    standalone = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_base_argument_spec()}})
    rejected = standalone.validate({"config": [{"network_name": "BLUE_NET", "ds_vni": 901031}]})
    assert rejected.error_messages
    assert "ds_vni" in str(rejected.error_messages)

    parent = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_parent_argument_spec()}})
    rejected = parent.validate({"config": [{"network_name": "BLUE_NET", "ds_vni": 901031}]})
    assert rejected.error_messages
    assert "ds_vni" in str(rejected.error_messages)
    rejected = parent.validate({"config": [{"network_name": "BLUE_NET", "child_fabric_config": [{"fabric_name": "child1", "ds_vni": 901031}]}]})
    assert rejected.error_messages
    assert "ds_vni" in str(rejected.error_messages)


def test_network_config_model_accepts_user_facing_pvlan_types_only():
    primary = NetworkConfigModel.from_config({"network_name": "PVLAN_PRIMARY", "vlan_network_type": "primary"})
    community = NetworkConfigModel.from_config(
        {
            "network_name": "PVLAN_COMMUNITY",
            "vlan_network_type": "community",
            "primary_network_id": 50100,
        }
    )
    isolated = NetworkConfigModel.from_config(
        {
            "network_name": "PVLAN_ISOLATED",
            "vlan_network_type": "isolated",
            "primary_network_id": 50100,
        }
    )

    assert primary.vlan_network_type == "privatePrimary"
    assert community.vlan_network_type == "privateSecondaryCommunity"
    assert isolated.vlan_network_type == "privateSecondaryIsolated"

    with pytest.raises(ValueError, match="vlan_network_type must be one of"):
        NetworkConfigModel.from_config({"network_name": "OLD_PRIMARY", "vlan_network_type": "private_primary"})


@pytest.mark.parametrize("vlan_network_type", ["community", "isolated"])
def test_private_secondary_network_requires_primary_id_and_rejects_l3_fields(vlan_network_type):
    with pytest.raises(ValueError, match="requires primary_network_id"):
        NetworkConfigModel.from_config({"network_name": "PVLAN_SECONDARY", "vlan_network_type": vlan_network_type})

    with pytest.raises(ValueError, match="do not support layer3 intent"):
        NetworkConfigModel.from_config(
            {
                "network_name": "PVLAN_COMMUNITY",
                "vlan_network_type": vlan_network_type,
                "primary_network_id": 50100,
                "network_mode": "layer3",
                "vrf_name": "VRF_BLUE",
            }
        )

    with pytest.raises(ValueError, match="support only PVLAN secondary fields"):
        NetworkConfigModel.from_config(
            {
                "network_name": "PVLAN_COMMUNITY",
                "vlan_network_type": vlan_network_type,
                "primary_network_id": 50100,
                "gateway_ipv4_address": "192.0.2.1/24",
            }
        )


def test_private_secondary_network_payload_is_generated_from_primary_id():
    orchestrator = _orchestrator()
    orchestrator.strategy.fabric_data["manageFabricDetails"] = {"management": {"replicationMode": "multicast"}}
    transformed = orchestrator.prepare_config_data(
        _validated_network_config(
            [
                {
                    "network_name": "PVLAN_COMMUNITY",
                    "network_id": 50101,
                    "vlan_id": 2101,
                    "vlan_network_type": "community",
                    "primary_network_id": 50100,
                    "multicast_group_address": "239.1.1.101",
                    "vlan_name": "PVLAN_COMMUNITY_VLAN",
                    "route_target_both": True,
                }
            ]
        )
    )[0]
    model = orchestrator.model_class.from_config(transformed)
    payload = orchestrator._create_or_update_payload(model)

    assert payload["networkType"] == "userDefined"
    assert payload["vlanNetworkType"] == "privateSecondaryCommunity"
    assert payload["primaryNetworkId"] == 50100
    assert "primaryNetworkName" not in payload
    assert "vlanId" not in payload
    assert payload["networkTemplateName"] == "Pvlan_Secondary_Network"
    assert payload["networkExtensionTemplateName"] == "Pvlan_Secondary_Network"
    assert payload["networkTemplateConfig"] == {
        "isLayer2Only": "true",
        "networkMode": "layer2",
        "networkName": "PVLAN_COMMUNITY",
        "networkType": "userDefined",
        "nveId": "1",
        "rtBothAuto": "true",
        "segmentId": "50101",
        "type": "Community",
        "vlanId": "2101",
        "vrfName": "NA",
        "vlanName": "PVLAN_COMMUNITY_VLAN",
        "mcastGroup": "239.1.1.101",
    }
    assert "l2Data" not in payload
    assert "l3Data" not in payload
    assert model.to_config()["vlan_network_type"] == "community"


def test_private_secondary_readback_is_idempotent_after_template_defaults():
    orchestrator = _orchestrator()
    orchestrator.strategy.fabric_data["manageFabricDetails"] = {"management": {"replicationMode": "ingress"}}

    existing = orchestrator.model_class.from_response(
        orchestrator._normalize_query_network_item(
            {
                "networkName": "PVLAN_COMMUNITY",
                "displayName": "PVLAN_COMMUNITY",
                "networkType": "userDefined",
                "vlanNetworkType": "privateSecondaryCommunity",
                "vrfName": "NA",
                "primaryNetworkId": 50100,
                "primaryNetworkName": "PVLAN_PRIMARY",
                "networkTemplateName": "Pvlan_Secondary_Network",
                "networkExtensionTemplateName": "Pvlan_Secondary_Network",
                "networkTemplateConfig": {
                    "networkMode": "layer2",
                    "isLayer2Only": "true",
                    "vlanId": "2101",
                    "segmentId": "50101",
                    "networkName": "PVLAN_COMMUNITY",
                    "vlanName": "PVLAN_COMMUNITY_VLAN",
                    "type": "Community",
                    "networkType": "userDefined",
                    "enableIR": "true",
                    "nveId": "1",
                    "vrfName": "NA",
                },
            }
        )
    )
    proposed = orchestrator.model_class.from_config(
        orchestrator.prepare_config_data(
            [
                {
                    "network_name": "PVLAN_COMMUNITY",
                    "display_name": "PVLAN_COMMUNITY",
                    "network_id": 50101,
                    "vlan_id": 2101,
                    "vlan_network_type": "community",
                    "primary_network_id": 50100,
                    "vlan_name": "PVLAN_COMMUNITY_VLAN",
                }
            ]
        )[0]
    )

    assert existing.get_diff(proposed, exclude_unset=True) is True
    assert existing.get_diff(proposed, exclude_unset=False) is True
    payload = orchestrator._create_or_update_payload(proposed)
    assert "vlanId" not in payload
    assert "l2Data" not in payload
    assert payload["networkTemplateConfig"]["vlanId"] == "2101"
    assert "enableIR" not in payload["networkTemplateConfig"]


def test_private_primary_l2_readback_defaults_do_not_force_update():
    orchestrator = _orchestrator()

    existing = orchestrator.model_class.from_response(
        orchestrator._normalize_query_network_item(
            {
                "displayName": "PVLAN_PRIMARY",
                "fabricName": "fab1",
                "l2Data": {
                    "disableRtAuto": False,
                    "fabricData": {"enableIr": True},
                    "vlanName": "PVLAN_PRIMARY_VLAN",
                    "xConnect": False,
                },
                "l3Data": {
                    "arpSuppression": False,
                    "fabricData": {
                        "gatewayOnBorder": False,
                        "ipv4Trm": False,
                        "ipv6Trm": False,
                        "netflow": False,
                    },
                },
                "networkId": 50100,
                "networkMode": "layer2",
                "networkName": "PVLAN_PRIMARY",
                "networkStatus": "notApplicable",
                "networkType": "vxlanIbgp",
                "vlanId": 2100,
                "vlanNetworkType": "privatePrimary",
                "vrfName": "NA",
            }
        )
    )
    proposed = orchestrator.model_class.from_config(
        orchestrator.prepare_config_data(
            [
                {
                    "network_name": "PVLAN_PRIMARY",
                    "display_name": "PVLAN_PRIMARY",
                    "network_id": 50100,
                    "vlan_id": 2100,
                    "vlan_network_type": "primary",
                    "vlan_name": "PVLAN_PRIMARY_VLAN",
                    "network_mode": "layer2",
                }
            ]
        )[0]
    )

    assert existing.get_diff(proposed, exclude_unset=True) is True
    assert existing.get_diff(proposed, exclude_unset=False) is True


def test_private_secondary_query_infers_vlan_type_from_template_config_for_manage_read():
    orchestrator = _orchestrator()

    normalized = orchestrator._normalize_query_network_item(
        {
            "networkName": "PVLAN_COMMUNITY",
            "networkTemplateConfig": '{"segmentId":"50101","vlanId":"2101","isLayer2Only":"true","type":"Community"}',
        }
    )

    assert normalized["vlanNetworkType"] == "privateSecondaryCommunity"
    assert normalized["networkId"] == 50101
    assert normalized["vlanId"] == 2101
    assert orchestrator.model_class.from_response(normalized).to_config()["vlan_network_type"] == "community"


@pytest.mark.parametrize("spec_factory", [network_base_argument_spec, network_parent_argument_spec])
@pytest.mark.parametrize("model_cls", [NetworkConfigModel, NetworkParentConfigModel])
@pytest.mark.parametrize(
    "field,value",
    [
        ("network_template_name", "Custom_Network"),
        ("networkTemplateName", "Custom_Network"),
        ("network_extension_template_name", "Custom_Extension"),
        ("networkExtensionTemplateName", "Custom_Extension"),
        ("service_network_template_name", "Custom_Service"),
        ("serviceNetworkTemplateName", "Custom_Service"),
        ("network_template_config", {"segmentId": "50100"}),
        ("networkTemplateConfig", {"segmentId": "50100"}),
    ],
)
def test_custom_template_fields_are_not_public_network_options(spec_factory, model_cls, field, value):
    spec = spec_factory()
    assert field not in spec
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": spec}})
    rejected = validator.validate({"config": [{"network_name": "N", field: value}]})
    assert rejected.error_messages
    assert field in str(rejected.error_messages)

    model = model_cls.from_config({"network_name": "N", field: value})
    assert model.network_type is None
    assert model.network_mode is None
    assert field not in model.to_config(exclude_unset=True)


def test_l2_fabric_data_raw_override_is_not_supported():
    with pytest.raises(ValueError):
        NetworkConfigModel.from_config(
            {
                "network_name": "RAW_L2_OVERRIDE",
                "network_mode": "layer2",
                "l2_fabric_data": {"customL2Key": "custom-l2-value"},
            }
        )


def test_parent_config_accepts_child_fabric_overrides():
    model = NetworkParentConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer2",
            "child_fabric_config": [
                {
                    "fabric_name": "child1",
                    "multicast_group_address": "239.1.1.53",
                    "x_connect": True,
                }
            ],
        }
    )

    assert model.to_config()["child_fabric_config"][0]["fabric_name"] == "child1"
    assert model.to_config()["child_fabric_config"][0]["multicast_group_address"] == "239.1.1.53"
    assert model.to_config()["child_fabric_config"][0]["x_connect"] is True


def test_child_task_inherits_parent_network_name_and_layer_context():
    orchestrator = _mcfg_parent_orchestrator()
    coordinator = NetworkWorkflowCoordinator(module=object(), strategy=orchestrator.strategy)

    child_tasks = coordinator._accumulate_child_task(
        parent_network={
            "network_name": "BLUE_NET",
            "network_id": 901030,
            "vlan_id": 3130,
            "vlan_name": "BLUE_VLAN",
            "vrf_name": "NA",
            "network_mode": "layer2",
        },
        child_cfg={"fabric_name": "child1"},
        child_tasks_dict={},
        child_fabric_data={"fabricName": "child1", "fabricState": "member", "clusterName": "cluster1"},
        state="merged",
    )

    child_config = child_tasks["child1"]["module_args"]["config"][0]
    assert child_config["network_name"] == "BLUE_NET"
    assert child_config["network_mode"] == "layer2"
    assert "network_id" not in child_config
    assert "vlan_id" not in child_config
    assert "vlan_name" not in child_config
    assert "vrf_name" not in child_config


@pytest.mark.parametrize("network_type", ["vxlanIbgp", "vxlanCampus"])
def test_child_override_preserves_read_back_parent_owned_identity(network_type):
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=ChildNetworkStrategy(fabric_name="child1", fabric_data={"fabricType": network_type, "fabricState": "member"}),
    )
    desired = orchestrator.model_class.from_config(
        orchestrator.prepare_config_data([{"network_name": "BLUE_NET", "network_mode": "layer3", "multicast_group_address": "239.1.1.53"}])[0]
    )
    current = orchestrator.model_class.from_response(
        {
            "fabricName": "child1",
            "networkName": "BLUE_NET",
            "networkType": network_type,
            "networkMode": "layer3",
            "networkId": 901030,
            "vrfName": "BLUE_VRF",
            "vlanId": 3130,
            "l2Data": {"vlanName": "PARENT_VLAN", "fabricData": {"multicastGroup": "239.1.1.0", "dsVni": 60050}},
            "l3Data": {"arpSuppression": True, "secondaryGatewayIpv4Collection": ["192.0.2.2/24"]},
        }
    )
    payload = orchestrator._create_or_update_payload(current.merge(desired))
    assert payload["networkType"] == network_type
    assert payload["networkId"] == 901030
    assert payload["vrfName"] == "BLUE_VRF"
    assert payload["networkMode"] == "layer3"
    assert payload["vlanId"] == 3130
    assert payload["l3Data"]["arpSuppression"] is True
    assert payload["l3Data"]["secondaryGatewayIpv4Collection"] == ["192.0.2.2/24"]
    assert payload["l2Data"]["vlanName"] == "PARENT_VLAN"
    assert payload["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.53"
    assert payload["l2Data"]["fabricData"]["dsVni"] == 60050


@pytest.mark.parametrize(
    "fabric_data,expected",
    [
        ({"fabricType": "MSD"}, "vxlanIbgp"),
        ({"fabricType": "vxlanCampus"}, "vxlanCampus"),
        ({"type": "vxlanEbgp"}, "vxlanEbgp"),
        ({"fabricType": "vxlanCampus", "managementType": "vxlanIbgp"}, "vxlanIbgp"),
    ],
)
def test_network_default_type_uses_valid_member_discriminator(fabric_data, expected):
    assert NDNetworkOrchestrator.default_network_type(fabric_data) == expected


@pytest.mark.parametrize("parent_type", ["msd", "mcfg"])
def test_parent_child_network_ui_overrides_reach_child_manage_payload(parent_type):
    parent = {
        "network_name": "BLUE_NET",
        "network_mode": "layer3",
        "vrf_name": "BLUE_VRF",
        "network_id": 901030,
        "vlan_id": 3130,
        "arp_suppression": True,
        "gateway_ipv4_address": "192.0.2.1/24",
        "gateway_ipv6_address": "2001:db8::1/64",
        "secondary_gateway_ipv6_collection": ["2001:db8::2/64"],
        "vlan_intf_desc": "Parent SVI",
        "mtu": 9000,
        "routing_tag": 77,
        "route_target_both": True,
        "child_fabric_config": [
            {
                "fabric_name": "child1",
                "multicast_group_address": "239.1.1.53",
                "dhcp_servers": [{"server_address": "198.51.100.1", "server_vrf": "management"}],
                "loopback_id": 101,
                "igmp_version": 3,
                "trm_enable": True,
                "ipv6_trm": True,
                "netflow_enable": True,
                "vlan_netflow_monitor": "VLAN_MON",
                "interface_netflow_monitor": "INTF_MON",
                "gateway_on_border": True,
            }
        ],
    }
    validated = _validated_network_config([parent])[0]
    strategy = _ParentStrategy()
    if parent_type == "mcfg":
        strategy = MulticlusterParentNetworkStrategy(
            fabric_name="MCFG_P",
            fabric_data={"members": [{"fabricName": "child1", "clusterName": "cluster1"}]},
        )
    coordinator = NetworkWorkflowCoordinator(_Module({"state": "merged", "config": [validated]}), strategy)
    parsed = coordinator._parse_config([validated], NetworkParentConfigModel, "merged")[0]
    parent_strategy = strategy if parent_type == "mcfg" else MultisiteParentNetworkStrategy(fabric_name="msd_p", fabric_data={"managementType": "vxlanIbgp"})
    parent_orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "replaced"}), strategy=parent_strategy)
    parent_model = parent_orchestrator.model_class.from_config(parent_orchestrator.prepare_config_data([parsed])[0])
    parent_requests = []
    object.__setattr__(parent_orchestrator, "_request", lambda **kwargs: parent_requests.append(kwargs) or {})
    parent_orchestrator.create_bulk([parent_model])
    parent_payload = parent_requests[0]["data"]["networks"][0]
    expected_prefix = "/api/v1/oneManage/manage" if parent_type == "mcfg" else "/api/v1/manage"
    assert parent_requests[0]["path"].startswith(expected_prefix)
    assert "xConnect" not in parent_payload.get("l2Data", {})
    assert parent_payload["l2Data"]["rtAuto"] is True
    assert "multicastGroup" not in parent_payload.get("l2Data", {}).get("fabricData", {})
    assert "fabricData" not in parent_payload.get("l3Data", {})
    for field in ("gateway_ipv4_address", "gateway_ipv6_address", "secondary_gateway_ipv6_collection", "vlan_intf_desc", "mtu", "routing_tag"):
        assert parsed[field] == parent[field]
    child = parsed["child_fabric_config"][0]
    assert not {"gateway_ipv4_address", "gateway_ipv6_address", "secondary_gateway_ipv6_collection", "vlan_intf_desc", "mtu", "routing_tag"} & child.keys()
    tasks = coordinator._accumulate_child_task(
        parsed,
        child,
        {},
        {"fabricName": "child1", "fabricState": "member", "clusterName": "cluster1", "fabricType": "vxlanCampus"},
        "merged",
    )
    child_task = tasks["child1"]
    assert child_task["module_args"]["state"] == "merged"
    child_config = child_task["module_args"]["config"][0]
    assert not {"network_id", "vrf_name", "vlan_id", "secondary_gateway_ipv4_collection", "arp_suppression", "attach", "deploy"} & child_config.keys()
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=ChildNetworkStrategy(fabric_name="child1", fabric_data={"fabricType": "vxlanCampus", "fabricState": "member"}),
    )
    prepared = orchestrator.prepare_config_data([child_config])[0]
    child_requests = []
    object.__setattr__(orchestrator, "_request", lambda **kwargs: child_requests.append(kwargs) or {})
    orchestrator.update(orchestrator.model_class.from_config(prepared))
    payload = child_requests[0]["data"]
    assert child_requests[0]["path"].startswith("/api/v1/manage/")
    assert payload["networkType"] == "vxlanCampus"
    assert "vlanName" not in payload.get("l2Data", {})
    assert "rtAuto" not in payload["l2Data"]
    assert payload["l2Data"]["fabricData"] == {"multicastGroup": "239.1.1.53"}
    assert payload["l3Data"]["fabricData"] == {
        "dhcpServers": [{"serverAddress": "198.51.100.1", "serverVrf": "management"}],
        "loopbackId": 101,
        "igmpVersion": 3,
        "ipv4Trm": True,
        "ipv6Trm": True,
        "netflow": True,
        "l2NetflowMonitor": "VLAN_MON",
        "l3NetflowMonitor": "INTF_MON",
        "gatewayOnBorder": True,
    }


def test_msd_parent_owned_network_fields_remain_in_parent_manage_payload():
    strategy = MultisiteParentNetworkStrategy(fabric_name="msd_p", fabric_data={"managementType": "vxlanIbgp"})
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}), strategy=strategy)
    config = {
        "network_name": "BLUE_NET",
        "network_mode": "layer3",
        "vrf_name": "BLUE_VRF",
        "network_id": 901030,
        "gateway_ipv4_address": "192.0.2.1/24",
        "gateway_ipv6_address": "2001:db8::1/64",
        "secondary_gateway_ipv6_collection": ["2001:db8::2/64"],
        "vlan_intf_desc": "Parent SVI",
        "mtu": 9000,
        "routing_tag": 77,
    }
    parent = NetworkParentConfigModel.from_config(config).to_config(exclude_unset=True)
    prepared = orchestrator.prepare_config_data([parent])[0]
    payload = orchestrator._create_or_update_payload(orchestrator.model_class.from_config(prepared))

    assert "dsVni" not in payload.get("l2Data", {}).get("fabricData", {})
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert payload["l3Data"]["gatewayIpv6Address"] == "2001:db8::1/64"
    assert payload["l3Data"]["secondaryGatewayIpv6Collection"] == ["2001:db8::2/64"]
    assert payload["l3Data"]["vlanInterfaceDescription"] == "Parent SVI"
    assert payload["l3Data"]["mtu"] == 9000
    assert payload["l3Data"]["routingTag"] == 77


def test_parent_child_network_explicit_clears_remain_in_sparse_payload():
    parent = NetworkParentConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer3",
            "vrf_name": "BLUE_VRF",
            "arp_suppression": False,
            "child_fabric_config": [
                {
                    "fabric_name": "child1",
                    "netflow_enable": False,
                    "dhcp_servers": [],
                }
            ],
        }
    )
    child = parent.to_config(exclude_unset=True)["child_fabric_config"][0]
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=ChildNetworkStrategy(fabric_name="child1", fabric_data={"managementType": "vxlanIbgp"}),
    )
    child["network_name"] = "BLUE_NET"
    child["network_mode"] = "layer3"
    child.pop("fabric_name")
    prepared = orchestrator.prepare_config_data([child])[0]
    payload = orchestrator._create_or_update_payload(orchestrator.model_class.from_config(prepared))
    assert payload["l3Data"]["fabricData"]["netflow"] is False
    assert payload["l3Data"]["fabricData"]["dhcpServers"] == []


def test_sparse_parent_child_override_validates_against_cached_child_mode(monkeypatch):
    coordinator = NetworkWorkflowCoordinator(_Module({"state": "merged", "config": []}), _ParentStrategy())
    child_task = {
        "fabric": "child1",
        "module_args": {"config": [{"network_name": "BLUE_NET", "dhcp_servers": [{"server_address": "192.0.2.10"}]}]},
    }

    def use_cached_snapshot(tasks, *_args):
        tasks["child1"]["preflight_state_machine"] = SimpleNamespace(existing={"BLUE_NET": SimpleNamespace(network_mode="layer2")})

    monkeypatch.setattr(coordinator_mod, "preflight_child_feature_tasks", use_cached_snapshot)
    with pytest.raises(NDStateMachineError, match=r"child_fabric_config\[child1\] layer2 networks do not support L3 properties"):
        coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")


@pytest.fixture
def child_network_feature_fabric_data():
    return {
        "managementType": "vxlanIbgp",
        "manageFabricDetails": {"management": {"type": "vxlanIbgp", "tenantRoutedMulticast": True, "netflowSettings": {"netflow": True}}},
    }


@pytest.mark.parametrize("strategy_cls", [MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "prerequisite,dependent,value",
    [
        ("trm_enable", "igmp_version", 3),
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON"),
    ],
)
def test_sparse_parent_child_feature_preflight_uses_cached_effective_state(
    monkeypatch, strategy_cls, check_mode, prerequisite, dependent, value, child_network_feature_fabric_data
):
    strategy = strategy_cls(fabric_name="parent", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": "merged", "config": [], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    parent_entry = {"network_name": "N", "child_fabric_config": [{"fabric_name": "child1", dependent: value}]}
    parsed = coordinator._parse_config([parent_entry], strategy.config_model_cls, "merged")
    assert parsed[0]["child_fabric_config"][0] == parent_entry["child_fabric_config"][0]

    child_entry = {"network_name": "N", dependent: value}
    child_strategy = ChildNetworkStrategy(
        fabric_name="child1", fabric_data=child_network_feature_fabric_data, cluster_name="cluster1" if strategy.is_multicluster else None
    )
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "merged"}), strategy=child_strategy)
    existing_config = {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", prerequisite: True}
    existing = orchestrator.model_class.from_config(orchestrator.prepare_config_data([existing_config])[0])
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([child_entry])[0])
    sm = SimpleNamespace(
        existing=NDConfigCollection(orchestrator.model_class, [existing]),
        proposed=NDConfigCollection(orchestrator.model_class, [proposed]),
    )
    child_task = {"fabric": "child1", "module_args": {"state": "merged", "config": [child_entry]}, "strategy": child_strategy}
    monkeypatch.setattr(coordinator, "_new_state_machine", lambda *_args: (sm, [], "merged"))
    coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")
    coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")
    assert sm.existing.get("N").l3_data.fabric_data.igmp_version is None

    setattr(existing.l3_data.fabric_data, "ipv4_trm" if prerequisite == "trm_enable" else "netflow", False)
    with pytest.raises(NDStateMachineError, match=f"{dependent} requires {prerequisite}=true|netflow monitor fields require {prerequisite}=true"):
        coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")
    sm.existing = NDConfigCollection(orchestrator.model_class)
    with pytest.raises(NDStateMachineError, match=f"{dependent} requires {prerequisite}=true|netflow monitor fields require {prerequisite}=true"):
        coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")


@pytest.mark.parametrize("parent_state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("prerequisite,dependent,value", [("trm_enable", "igmp_version", 3), ("netflow_enable", "vlan_netflow_monitor", "MON")])
def test_child_feature_disable_allows_unrequested_inactive_dependency(
    monkeypatch, parent_state, prerequisite, dependent, value, child_network_feature_fabric_data
):
    strategy = MultisiteParentNetworkStrategy(fabric_name="parent", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(_Module({"state": parent_state, "config": [], "output_level": "normal"}), strategy)
    parent_entry = {"network_name": "N", "child_fabric_config": [{"fabric_name": "child1", prerequisite: False}]}
    coordinator._parse_config([parent_entry], strategy.config_model_cls, parent_state)
    child_strategy = ChildNetworkStrategy(fabric_name="child1", fabric_data=child_network_feature_fabric_data)
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "merged"}), strategy=child_strategy)
    existing_config = {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", prerequisite: True, dependent: value}
    existing = orchestrator.model_class.from_config(orchestrator.prepare_config_data([existing_config])[0])
    entry = {"network_name": "N", prerequisite: False}
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([entry])[0])
    sm = SimpleNamespace(
        existing=NDConfigCollection(orchestrator.model_class, [existing]),
        proposed=NDConfigCollection(orchestrator.model_class, [proposed]),
    )
    child_task = {"fabric": "child1", "module_args": {"state": "merged", "config": [entry]}, "strategy": child_strategy}
    monkeypatch.setattr(coordinator, "_new_state_machine", lambda *_args: (sm, [], parent_state))
    coordinator._preflight_child_feature_tasks({"child1": child_task}, parent_state)
    assert getattr(existing.l3_data.fabric_data, "ipv4_trm" if prerequisite == "trm_enable" else "netflow") is True


@pytest.mark.parametrize("strategy_cls", [MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("prerequisite,dependent,value", [("trm_enable", "igmp_version", 3), ("netflow_enable", "vlan_netflow_monitor", "MON")])
def test_sparse_parent_child_feature_update_converges(
    monkeypatch, strategy_cls, check_mode, prerequisite, dependent, value, child_network_feature_fabric_data
):
    parent_strategy = strategy_cls(fabric_name="parent", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": "merged", "config": [], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module, parent_strategy)
    child_strategy = ChildNetworkStrategy(
        fabric_name="child1", fabric_data=child_network_feature_fabric_data, cluster_name="cluster1" if parent_strategy.is_multicluster else None
    )
    entry = {"network_name": "N", dependent: value}
    readback_orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "merged"}), strategy=child_strategy)
    current = readback_orchestrator.model_class.from_config(
        readback_orchestrator.prepare_config_data([{"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", prerequisite: True}])[0]
    )
    inventory = [readback_orchestrator._create_or_update_payload(current)]
    child_task = {"fabric": "child1", "module_args": {"state": "merged", "config": [entry]}, "strategy": child_strategy}
    monkeypatch.setattr(coordinator, "_new_state_machine", lambda *_args: (sm, [], "merged"))
    for run in range(2):
        orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": "merged"}), strategy=child_strategy, inventory=inventory)
        sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data([entry]))
        coordinator._preflight_child_feature_tasks({"child1": child_task}, "merged")
        sm.manage_state()
        assert sm.output.format()["changed"] is (run == 0)
        assert len(orchestrator.written_payloads) == (1 if run == 0 and not check_mode else 0)
        if run == 0:
            inventory = [orchestrator._create_or_update_payload(sm.sent.get("N"))]


def test_child_network_config_without_fabric_options_does_not_require_child_task():
    assert NetworkWorkflowCoordinator._has_child_network_options({"fabric_name": "child1"}) is False
    assert NetworkWorkflowCoordinator._has_child_network_options({"fabric_name": "child1", "multicast_group_address": "239.1.1.53"}) is True


@pytest.mark.parametrize("undeploy", [False, True])
def test_network_workflow_coordinator_parent_deploy_deferred_after_child_tasks(undeploy):
    """
    Verify parent attach/deploy fields stay on the parent task, are stripped
    from child tasks, and parent deploy runs after child processing.
    """
    module_args = {
        "fabric_name": "msd_p",
        "state": "merged",
        "output_level": "debug",
        "config": [
            {
                "network_name": "ansible-msd-net",
                "network_id": 30101,
                "vlan_id": 2301,
                "network_mode": "layer3",
                "vrf_name": "ansible-msd-vrf",
                "deploy": True,
                "attach": [
                    {
                        "ip_address": "192.168.1.224",
                        "interfaces": [{"interface_range": "Ethernet1/1", "mode": "trunk"}],
                    }
                ],
                "child_fabric_config": [
                    {
                        "fabric_name": "child1",
                        "multicast_group_address": "239.1.1.53",
                    }
                ],
            }
        ],
    }
    coordinator = NetworkWorkflowCoordinator(
        module=_Module(dict(module_args)),
        strategy=_ParentStrategy(),
    )
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="switch", provided=True)
    object.__setattr__(coordinator, "_preflight_child_feature_tasks", lambda *_args: call_order.append("preflight"))
    call_order = []

    def run_parent(args, defer_deploy=False):
        call_order.append("parent")
        parent_network = args["config"][0]
        assert defer_deploy is True
        assert parent_network["attach"][0]["ip_address"] == "192.168.1.224"
        assert parent_network["attach"][0]["interfaces"][0]["interface_range"] == "Ethernet1/1"
        assert parent_network["attach"][0]["interfaces"][0]["mode"] == "trunk"
        assert parent_network["deploy"] is True
        assert "child_fabric_config" not in parent_network
        return {
            "changed": True,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
            "_deferred_deploy_payload": {
                **({"_undeploy": True} if undeploy else {}),
                "networkNames": ["ansible-msd-net"],
                "switchIds": ["SERIAL1"],
            },
        }

    def run_child(child_task):
        call_order.append("child")
        child_network = child_task["module_args"]["config"][0]
        assert "attach" not in child_network
        assert "deploy" not in child_network
        assert "deploy_type" not in child_network
        assert child_network["network_name"] == "ansible-msd-net"
        assert child_network["multicast_group_address"] == "239.1.1.53"
        return {
            "changed": False,
            "output_level": "debug",
            "before": [],
            "after": [],
            "diff": [],
            "fabric_type": "multisite_child",
        }

    def deploy_parent(_args, _strategy, payload, undeploy=False):
        call_order.append("deploy")
        assert undeploy is expected_undeploy
        expected_payload = {"networkNames": ["ansible-msd-net"], "switchIds": ["SERIAL1"]} if undeploy else {"switchIds": ["SERIAL1"]}
        assert payload == expected_payload
        return {}

    expected_undeploy = undeploy
    object.__setattr__(coordinator, "_run_state_machine_with_attachments", run_parent)
    object.__setattr__(coordinator, "_run_child_task", run_child)
    object.__setattr__(coordinator, "_deploy_network_attachments", deploy_parent)
    object.__setattr__(coordinator, "_deploy_network_switches", deploy_parent)

    result = coordinator._handle_parent_workflow(dict(module_args), "multisite_parent")

    assert call_order == ["preflight", "parent", "child", "deploy"]
    assert result["changed"] is True
    assert result["output_level"] == "debug"
    assert result["fabric_type"] == "multisite_parent"


def test_network_child_reuses_preflight_inventory_when_parent_is_unchanged():
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=_ParentStrategy())
    prepared = object()
    calls = []

    class StateMachineWrapper:
        @staticmethod
        def run_basic(module_args, strategy, prebuilt_sm):
            calls.append((module_args, strategy, prebuilt_sm))
            return {"changed": False, "failed": False}

    def unexpected_query(*_args, **_kwargs):
        raise AssertionError("second GET")

    object.__setattr__(coordinator, "_network_state_machine", StateMachineWrapper)
    object.__setattr__(coordinator, "_run_state_machine", unexpected_query)
    strategy = ChildNetworkStrategy(fabric_name="CHILD", fabric_data={})
    module_args = {"state": "merged", "config": []}
    result = coordinator._run_child_task({"fabric": "CHILD", "strategy": strategy, "module_args": module_args, "preflight_state_machine": prepared})

    assert result["failed"] is False
    assert calls == [(module_args, strategy, prepared)]


def test_child_network_update_payload_is_limited_to_fabric_instance_data():
    strategy = ChildNetworkStrategy(
        fabric_name="child1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_id": 901030,
                "vlan_id": 3130,
                "vlan_name": "BLUE_VLAN",
                "vrf_name": "VRF_BLUE",
                "network_mode": "layer3",
                "gateway_ipv4_address": "192.0.2.1/24",
                "routing_tag": 12345,
                "multicast_group_address": "239.1.1.1",
                "gateway_on_border": True,
            }
        ]
    )[0]
    model = orchestrator.model_class.from_config(transformed)

    payload = orchestrator._create_or_update_payload(model)

    assert payload["fabricName"] == "child1"
    assert payload["networkName"] == "BLUE_NET"
    assert payload["displayName"] == "BLUE_NET"
    assert payload["networkType"] == "vxlanIbgp"
    assert payload["networkMode"] == "layer3"
    assert payload["vlanNetworkType"] == "normal"
    assert payload["networkId"] == 901030
    assert payload["vlanId"] == 3130
    assert payload["vrfName"] == "VRF_BLUE"
    assert payload["l2Data"]["vlanName"] == "BLUE_VLAN"
    assert "enableIr" not in payload["l2Data"]["fabricData"]
    assert payload["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.1"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert payload["l3Data"]["routingTag"] == 12345
    assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is True


def test_child_network_update_payload_uses_manage_schema_for_sparse_child_options():
    strategy = ChildNetworkStrategy(
        fabric_name="child1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer3",
                "multicast_group_address": "239.1.1.1",
            }
        ]
    )[0]
    model = orchestrator.model_class.from_config(transformed)

    payload = orchestrator._create_or_update_payload(model)

    assert payload["fabricName"] == "child1"
    assert payload["networkName"] == "BLUE_NET"
    assert payload["displayName"] == "BLUE_NET"
    assert payload["networkType"] == "vxlanIbgp"
    assert payload["networkMode"] == "layer3"
    assert payload["vlanNetworkType"] == "normal"
    assert "network_mode" not in payload
    assert payload["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.1"


def test_layer2_with_vrf_requires_vrf_name():
    with pytest.raises(ValueError, match="vrf_name is required for layer3 and layer2WithVrf networks"):
        NetworkConfigModel.from_config(
            {
                "network_name": "SHARED_SERVICES",
                "network_mode": "layer2WithVrf",
                "network_id": 50001,
                "vlan_id": 1001,
            }
        )


def test_layer2_with_vrf_payload_includes_vrf_name():
    orchestrator = _orchestrator()
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "SHARED_SERVICES",
                "network_mode": "layer2WithVrf",
                "vrf_name": "TENANT_BLUE",
                "network_id": 50001,
                "vlan_id": 1001,
            }
        ]
    )[0]
    model = orchestrator.model_class.from_config(transformed)

    payload = orchestrator._create_or_update_payload(model)

    assert payload["networkMode"] == "layer2WithVrf"
    assert payload["vrfName"] == "TENANT_BLUE"


def test_layer2_with_vrf_payload_includes_l3_data():
    orchestrator = _orchestrator()
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "SHARED_SERVICES",
                "network_mode": "layer2WithVrf",
                "vrf_name": "TENANT_BLUE",
                "network_id": 50001,
                "vlan_id": 1001,
                "gateway_ipv4_address": "192.0.2.21/24",
                "gateway_ipv6_address": "2001:db8:622:8::1/64",
                "secondary_gateway_ipv4_collection": ["192.0.2.22/24"],
                "secondary_gateway_ipv6_collection": ["2001:db8:622:8::2/64"],
                "vlan_intf_desc": "layer2-with-vrf-svi",
                "mtu": 9100,
                "arp_suppression": True,
                "routing_tag": 12346,
                "dhcp_servers": [{"server_address": "198.51.100.10", "server_vrf": "TENANT_BLUE"}],
                "loopback_id": 101,
                "gateway_on_border": True,
            }
        ]
    )[0]
    model = orchestrator.model_class.from_config(transformed)

    payload = orchestrator._create_or_update_payload(model)

    assert payload["networkMode"] == "layer2WithVrf"
    assert payload["vrfName"] == "TENANT_BLUE"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.21/24"
    assert payload["l3Data"]["gatewayIpv6Address"] == "2001:db8:622:8::1/64"
    assert payload["l3Data"]["secondaryGatewayIpv4Collection"] == ["192.0.2.22/24"]
    assert payload["l3Data"]["secondaryGatewayIpv6Collection"] == ["2001:db8:622:8::2/64"]
    assert payload["l3Data"]["vlanInterfaceDescription"] == "layer2-with-vrf-svi"
    assert payload["l3Data"]["mtu"] == 9100
    assert payload["l3Data"]["arpSuppression"] is True
    assert payload["l3Data"]["routingTag"] == 12346
    assert payload["l3Data"]["fabricData"]["dhcpServers"] == [{"serverAddress": "198.51.100.10", "serverVrf": "TENANT_BLUE"}]
    assert payload["l3Data"]["fabricData"]["loopbackId"] == 101
    assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is True


def test_child_network_update_payload_maps_all_child_fabric_options_to_manage_schema():
    strategy = ChildNetworkStrategy(
        fabric_name="child1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer3",
                "multicast_group_address": "239.1.1.53",
                "dhcp_servers": [{"server_address": "192.0.2.10", "server_vrf": "management"}],
                "loopback_id": 101,
                "igmp_version": 3,
                "trm_enable": True,
                "ipv6_trm": True,
                "netflow_enable": True,
                "gateway_on_border": True,
            }
        ]
    )[0]
    model = orchestrator.model_class.from_config(transformed)

    payload = orchestrator._create_or_update_payload(model)

    assert payload["networkMode"] == "layer3"
    assert "network_mode" not in payload
    assert payload["l2Data"]["fabricData"] == {"multicastGroup": "239.1.1.53"}
    assert payload["l3Data"]["fabricData"] == {
        "dhcpServers": [{"serverAddress": "192.0.2.10", "serverVrf": "management"}],
        "loopbackId": 101,
        "igmpVersion": 3,
        "netflow": True,
        "gatewayOnBorder": True,
        "ipv4Trm": True,
        "ipv6Trm": True,
    }


def test_child_network_update_payload_uses_sparse_source_after_state_machine_merge():
    strategy = ChildNetworkStrategy(
        fabric_name="child1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy,
    )
    transformed = orchestrator.prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer2",
                "multicast_group_address": "239.1.1.1",
            }
        ]
    )[0]
    proposed = orchestrator.model_class.from_config(transformed)
    existing = orchestrator.model_class.from_response(
        {
            "fabricName": "child1",
            "networkName": "BLUE_NET",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "vrfName": "NA",
            "l2Data": {
                "vlanName": "BLUE_VLAN",
                "fabricData": {
                    "enableIr": False,
                    "multicastGroup": "239.1.1.0",
                },
            },
            "l3Data": {
                "fabricData": {
                    "gatewayOnBorder": False,
                    "ipv4Trm": False,
                    "ipv6Trm": False,
                    "netflow": False,
                }
            },
        }
    )
    merged = existing.merge(proposed)

    payload = orchestrator._create_or_update_payload(merged)

    assert payload["fabricName"] == "child1"
    assert payload["networkName"] == "BLUE_NET"
    assert payload["displayName"] == "BLUE_NET"
    assert payload["networkType"] == "vxlanIbgp"
    assert payload["networkMode"] == "layer2"
    assert payload["vlanNetworkType"] == "normal"
    assert payload["vrfName"] == "NA"
    assert "network_mode" not in payload
    assert payload["l2Data"]["vlanName"] == "BLUE_VLAN"
    assert "enableIr" not in payload["l2Data"]["fabricData"]
    assert payload["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.1"
    assert payload["l3Data"] == {"fabricData": {"netflow": False}}


def test_attachment_only_network_config_does_not_generate_definition_defaults():
    orchestrator = _orchestrator()

    transformed = orchestrator.prepare_config_data(
        _validated_network_config(
            [
                {
                    "network_name": "BLUE_NET",
                    "deploy": True,
                    "attach": [
                        {
                            "ip_address": "192.0.2.11",
                            "vlan_id": 2300,
                            "interfaces": [{"interface_range": "Ethernet1/1", "mode": "trunk"}],
                        }
                    ],
                }
            ]
        )
    )[0]

    assert transformed == {
        "fabric_name": "fab1",
        "network_name": "BLUE_NET",
    }


def test_parse_config_preserves_attachment_only_shape_before_transform():
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)

    parsed = coordinator._parse_config(
        _validated_network_config(
            [
                {
                    "network_name": "BLUE_NET",
                    "deploy": True,
                    "attach": [
                        {
                            "ip_address": "192.0.2.11",
                            "vlan_id": 2300,
                            "interfaces": [{"interface_range": "Ethernet1/1", "mode": "trunk"}],
                        }
                    ],
                }
            ]
        ),
        strategy.config_model_cls,
        "merged",
    )

    assert parsed == [
        {
            "network_name": "BLUE_NET",
            "attach": [
                {
                    "ip_address": "192.0.2.11",
                    "vlan_id": 2300,
                    "interfaces": [
                        {
                            "mode": "trunk",
                            "interface_range": "Ethernet1/1",
                            "native_vlan": False,
                        }
                    ],
                    "deploy": True,
                }
            ],
            "deploy": True,
        }
    ]


def test_parse_config_defers_layer_for_sparse_merged_l2_update():
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)

    parsed = coordinator._parse_config(
        [{"network_name": "USERS", "vlan_name": "USERS_NEW"}],
        strategy.config_model_cls,
        "merged",
    )

    assert parsed == [{"network_name": "USERS", "vlan_name": "USERS_NEW"}]


def test_prepare_config_data_defers_layer_for_sparse_merged_update():
    orchestrator = _orchestrator()

    prepared = orchestrator.prepare_config_data([{"network_name": "USERS", "vlan_name": "USERS_NEW"}])[0]

    assert prepared["network_name"] == "USERS"
    assert prepared["l2_data"]["vlanName"] == "USERS_NEW"
    assert "network_mode" not in prepared
    assert "vrf_name" not in prepared


def test_sparse_merged_update_inherits_existing_network_mode_before_payload():
    orchestrator = _orchestrator()
    existing = NDNetworkOrchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "vrfName": "NA",
            "vlanId": 100,
            "l2Data": {"vlanName": "USERS_OLD"},
        }
    )
    proposed = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data([{"network_name": "USERS", "vlan_name": "USERS_NEW"}])[0],
        context={"state": "merged"},
    )

    merged = existing.merge(proposed)
    payload = orchestrator._create_or_update_payload(merged)

    assert payload["networkMode"] == "layer2"
    assert payload["vrfName"] == "NA"
    assert payload["l2Data"]["vlanName"] == "USERS_NEW"
    assert "l3Data" not in payload


@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize(
    "field_name,value,payload_field",
    [
        ("gateway_ipv4_address", "192.0.2.9/24", "gatewayIpv4Address"),
        ("mtu", 9000, "mtu"),
        ("routing_tag", 77, "routingTag"),
        ("secondary_gateway_ipv4_collection", [], "secondaryGatewayIpv4Collection"),
    ],
)
def test_sparse_merged_l3_update_inherits_existing_network_mode_before_payload(network_mode, strategy_cls, field_name, value, payload_field):
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged", "config": [], "check_mode": False}),
        strategy=strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
    )
    existing = NDNetworkOrchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": network_mode,
            "vrfName": "Tenant_A",
            "vlanId": 100,
            "l2Data": {"vlanName": "USERS_OLD"},
            "l3Data": {
                "gatewayIpv4Address": "192.0.2.1/24",
                "mtu": 9216,
                "routingTag": 12345,
                "arpSuppression": True,
                "secondaryGatewayIpv4Collection": ["198.51.100.1/24"],
                "fabricData": {"netflow": True, "ipv4Trm": True, "gatewayOnBorder": True},
            },
        }
    )
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=orchestrator.strategy)
    parsed = coordinator._parse_config([{"network_name": "USERS", field_name: value}], orchestrator.strategy.config_model_cls, "merged")
    proposed = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data(parsed)[0],
        context={"state": "merged"},
    )

    assert not existing.get_diff(proposed, exclude_unset=True)
    merged = existing.merge(proposed)
    payload = orchestrator._create_or_update_payload(merged)

    assert payload["networkMode"] == network_mode
    assert payload["vrfName"] == "Tenant_A"
    if not orchestrator.strategy.is_multicluster:
        assert payload["l2Data"]["vlanName"] == "USERS_OLD"
    assert payload["l3Data"][payload_field] == value
    if orchestrator.strategy.is_parent:
        assert "fabricData" not in payload["l3Data"]
    else:
        assert payload["l3Data"]["fabricData"]["netflow"] is True
        assert payload["l3Data"]["fabricData"]["ipv4Trm"] is True
        assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is True
    if field_name != "mtu":
        assert payload["l3Data"]["mtu"] == 9216
    assert payload["l3Data"]["arpSuppression"] is True
    assert merged.get_diff(proposed, exclude_unset=True)


def test_sparse_merged_l3_update_preserves_explicit_false_and_nested_fields():
    orchestrator = _orchestrator()
    existing = orchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": "layer3",
            "vrfName": "Tenant_A",
            "l3Data": {
                "gatewayIpv4Address": "192.0.2.1/24",
                "mtu": 9000,
                "arpSuppression": True,
                "fabricData": {"netflow": True, "ipv4Trm": True},
            },
        }
    )
    prepared = orchestrator.prepare_config_data(
        [{"network_name": "USERS", "gateway_ipv4_address": "192.0.2.9/24", "arp_suppression": False, "netflow_enable": False}]
    )[0]
    assert prepared["l3_data"] == {"gatewayIpv4Address": "192.0.2.9/24", "arpSuppression": False, "fabricData": {"netflow": False}}
    proposed = orchestrator.model_class.from_config(prepared, context={"state": "merged"})
    assert not existing.get_diff(proposed, exclude_unset=True)
    merged = existing.merge(proposed)
    payload = orchestrator._create_or_update_payload(merged)
    assert payload["l3Data"]["mtu"] == 9000
    assert payload["l3Data"]["arpSuppression"] is False
    assert payload["l3Data"]["fabricData"]["netflow"] is False
    assert payload["l3Data"]["fabricData"]["ipv4Trm"] is True
    assert merged.get_diff(proposed, exclude_unset=True)


def test_sparse_merged_create_without_layer_is_rejected():
    orchestrator = _orchestrator()
    model = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data([{"network_name": "USERS", "vlan_name": "USERS_NEW"}])[0],
        context={"state": "merged"},
    )

    with pytest.raises(ValueError, match="network_mode is required when creating new networks: USERS"):
        orchestrator.preflight_create([model])


@pytest.mark.parametrize(
    "strategy_cls,field,value,payload_field",
    [
        (strategy_cls, field, value, payload_field)
        for strategy_cls in (StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy)
        for field, value, payload_field in (
            ("arp_suppression", False, "arpSuppression"),
            ("mtu", 9216, "mtu"),
            ("netflow_enable", False, "netflow"),
            ("secondary_gateway_ipv4_collection", [], "secondaryGatewayIpv4Collection"),
            ("dhcp_servers", [], "dhcpServers"),
        )
        if strategy_cls is StandaloneNetworkStrategy or field not in ("netflow_enable", "dhcp_servers")
    ],
)
def test_explicit_definition_defaults_and_empty_lists_reconcile_existing_network(strategy_cls, field, value, payload_field):
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": "merged"}), strategy=strategy)
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=strategy)
    validated = _validated_network_config([{"network_name": "USERS", field: value}])
    parsed = coordinator._parse_config(validated, strategy.config_model_cls, "merged")
    assert parsed[0][field] == value
    assert "network_mode" not in parsed[0]
    prepared = orchestrator.prepare_config_data(parsed)[0]
    proposed = orchestrator.model_class.from_config(prepared, context={"state": "merged"})
    existing = orchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": "layer3",
            "vrfName": "Tenant_A",
            "l3Data": {
                "gatewayIpv4Address": "192.0.2.1/24",
                "mtu": 9000,
                "arpSuppression": True,
                "secondaryGatewayIpv4Collection": ["198.51.100.1/24"],
                "fabricData": {
                    "netflow": True,
                    "ipv4Trm": True,
                    "dhcpServers": [{"serverAddress": "192.0.2.10", "serverVrf": "management"}],
                },
            },
        }
    )
    assert not existing.get_diff(proposed, exclude_unset=True)
    payload = orchestrator._create_or_update_payload(existing.merge(proposed))
    l3_data = payload["l3Data"]
    target = l3_data["fabricData"] if field in ("netflow_enable", "dhcp_servers") else l3_data
    assert target[payload_field] == value
    assert l3_data["gatewayIpv4Address"] == "192.0.2.1/24"
    if orchestrator.strategy.is_parent:
        assert "fabricData" not in l3_data
    else:
        assert l3_data["fabricData"]["ipv4Trm"] is True
    if field != "mtu":
        assert l3_data["mtu"] == 9000
    if field != "arp_suppression":
        assert l3_data["arpSuppression"] is True
    if field != "netflow_enable" and not orchestrator.strategy.is_parent:
        assert l3_data["fabricData"]["netflow"] is True
    assert orchestrator.model_class.from_response(payload).get_diff(proposed, exclude_unset=True)


@pytest.mark.parametrize("explicit_network_mode", [False, True])
def test_merged_omitted_definition_defaults_preserve_existing_values(explicit_network_mode):
    orchestrator = _orchestrator()
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=orchestrator.strategy)
    config = {"network_name": "USERS", "vlan_name": "USERS_NEW"}
    if explicit_network_mode:
        config.update(network_mode="layer3", vrf_name="Tenant_A")
    parsed = coordinator._parse_config(_validated_network_config([config]), orchestrator.strategy.config_model_cls, "merged")
    for field in ("arp_suppression", "mtu", "netflow_enable", "dhcp_servers"):
        assert field not in parsed[0]
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data(parsed)[0])
    existing = orchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": "layer3",
            "vrfName": "Tenant_A",
            "l2Data": {"vlanName": "USERS_OLD", "xConnect": True},
            "l3Data": {"mtu": 9000, "arpSuppression": True, "fabricData": {"netflow": True}},
        }
    )
    assert not existing.get_diff(proposed, exclude_unset=True)
    payload = orchestrator._create_or_update_payload(existing.merge(proposed))
    assert payload["l2Data"]["vlanName"] == "USERS_NEW"
    assert payload["l2Data"]["xConnect"] is True
    assert payload["l3Data"]["mtu"] == 9000
    assert payload["l3Data"]["arpSuppression"] is True
    assert payload["l3Data"]["fabricData"]["netflow"] is True
    assert existing.get_diff(proposed, exclude_unset=True)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_creation_and_authoritative_network_defaults_are_owned_by_models(state):
    args = crud_module_args({"state": state})
    orchestrator = _orchestrator()
    orchestrator.rest_send.params["state"] = args["state"]
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=orchestrator.strategy)
    config = _validated_network_config([{"network_name": "USERS", "network_mode": "layer3", "vrf_name": "Tenant_A", "network_id": 30001}])
    parsed = coordinator._parse_config(config, orchestrator.strategy.config_model_cls, state)
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data(parsed)[0], context={"state": args["state"]})
    orchestrator.preflight_create([proposed])
    payload = orchestrator._create_or_update_payload(proposed)
    assert payload["l2Data"]["xConnect"] is False
    assert payload["l3Data"]["mtu"] == 9216
    assert payload["l3Data"]["arpSuppression"] is False
    assert payload["l3Data"]["fabricData"]["netflow"] is False
    readback = orchestrator.model_class.from_response(payload)
    assert readback.get_diff(proposed, exclude_unset=state == "merged")
    if state != "merged":
        existing_payload = dict(payload)
        existing_payload["l3Data"] = {"mtu": 9000, "arpSuppression": True, "fabricData": {"netflow": True}}
        existing = orchestrator.model_class.from_response(existing_payload)
        assert not existing.get_diff(proposed, exclude_unset=False)


def test_sparse_merged_identity_update_defers_layer_until_existing_merge():
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)

    parsed = coordinator._parse_config(
        [
            {
                "network_name": "BLUE_NET",
                "network_id": 30001,
                "vlan_id": 2301,
            }
        ],
        strategy.config_model_cls,
        "merged",
    )

    assert parsed == [{"network_name": "BLUE_NET", "network_id": 30001, "vlan_id": 2301}]


@pytest.mark.parametrize("state", ["deleted", "gathered"])
@pytest.mark.parametrize("field_name, value", [("network_id", 30001), ("vlan_id", 2301), ("arp_suppression", False), ("mtu", 9216)])
def test_parse_config_defers_omitted_layer_for_non_write_states(state, field_name, value):
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)

    parsed = coordinator._parse_config(
        _validated_network_config([{"network_name": "BLUE_NET", field_name: value}]),
        strategy.config_model_cls,
        state,
    )

    assert parsed[0][field_name] == value
    assert "network_mode" not in parsed[0]
    for default_field in {"mtu", "arp_suppression", "netflow_enable"} - {field_name}:
        assert default_field not in parsed[0]


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize(
    "strategy",
    [
        StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}),
        _mcfg_parent_orchestrator().strategy,
    ],
)
def test_new_authoritative_network_requires_vrf_for_default_layer3(check_mode, strategy, state):
    module = _Module({"state": state, "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config([{"network_name": "BLUE_NET", "network_id": 30001, "vlan_id": 2301}], strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": state}), strategy=strategy)
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
    with pytest.raises(ValueError, match="vrf_name is required for layer3 and layer2WithVrf networks"):
        coordinator._resolve_proposed_networks(sm, parsed, state, strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("explicit_network_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy])
def test_primary_network_l3_fields_survive_validation_and_payload(state, explicit_network_mode, strategy_cls):
    args = crud_module_args({"state": state})
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": args["state"]}), strategy=strategy)
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=strategy)
    config = {
        "network_name": "PVLAN_PRIMARY",
        "network_id": 30001,
        "vlan_id": 2301,
        "vlan_network_type": "primary",
        "vrf_name": "Tenant_A",
        "gateway_ipv4_address": "192.0.2.1/24",
        "gateway_ipv6_address": "2001:db8::1/64",
        "mtu": 9000,
    }
    if explicit_network_mode:
        config["network_mode"] = "layer3"
    parsed = coordinator._parse_config(_validated_network_config([config]), strategy.config_model_cls, state)
    assert parsed[0].get("network_mode") == ("layer3" if explicit_network_mode else None)
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data(parsed)[0], context={"state": args["state"]})

    class Snapshot:
        existing = NDConfigCollection(model_class=orchestrator.model_class)
        proposed = NDConfigCollection(model_class=orchestrator.model_class)

    snapshot = Snapshot()
    snapshot.proposed.add(proposed)
    coordinator._resolve_proposed_networks(snapshot, parsed, state, strategy)
    orchestrator.preflight_create([proposed])
    payload = orchestrator._create_or_update_payload(proposed)
    assert payload["vlanNetworkType"] == "privatePrimary"
    assert payload["networkMode"] == "layer3"
    assert payload["vrfName"] == "Tenant_A"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert payload["l3Data"]["gatewayIpv6Address"] == "2001:db8::1/64"
    assert payload["l3Data"]["mtu"] == 9000
    assert orchestrator.model_class.from_response(payload).get_diff(proposed, exclude_unset=state == "merged")


def test_primary_network_l2_definition_without_l3_intent_derives_layer2():
    config = NetworkConfigModel.from_config({"network_name": "PVLAN_PRIMARY", "vlan_network_type": "primary", "network_id": 30001})
    assert config.network_mode == "layer2"
    orchestrator = _orchestrator()
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([config.to_config(exclude_unset=True)])[0])
    payload = orchestrator._create_or_update_payload(proposed)
    assert payload["networkMode"] == "layer2"
    assert payload["vrfName"] == "NA"
    assert "l3Data" not in payload


@pytest.mark.parametrize("explicit_network_mode", [False, True])
def test_primary_network_with_l3_requires_vrf(explicit_network_mode):
    config = {
        "network_name": "PVLAN_PRIMARY",
        "network_id": 30001,
        "vlan_id": 2301,
        "vlan_network_type": "primary",
        "gateway_ipv4_address": "192.0.2.1/24",
    }
    if explicit_network_mode:
        config["network_mode"] = "layer3"
    with pytest.raises(ValueError, match="vrf_name is required for layer3"):
        NetworkConfigModel.from_config(config)


def test_primary_network_sparse_l3_update_inherits_existing_network_mode_and_vrf():
    orchestrator = _orchestrator()
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=orchestrator.strategy)
    config = [{"network_name": "PVLAN_PRIMARY", "vlan_network_type": "primary", "gateway_ipv4_address": "192.0.2.9/24"}]
    parsed = coordinator._parse_config(_validated_network_config(config), orchestrator.strategy.config_model_cls, "merged")
    assert "network_mode" not in parsed[0]
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data(parsed)[0])
    existing = orchestrator.model_class.from_response(
        {
            "networkName": "PVLAN_PRIMARY",
            "networkType": "vxlanIbgp",
            "networkMode": "layer3",
            "vlanNetworkType": "privatePrimary",
            "vrfName": "Tenant_A",
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9000},
        }
    )
    assert not existing.get_diff(proposed, exclude_unset=True)
    payload = orchestrator._create_or_update_payload(existing.merge(proposed))
    assert payload["networkMode"] == "layer3"
    assert payload["vrfName"] == "Tenant_A"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.9/24"
    assert payload["l3Data"]["mtu"] == 9000
    assert orchestrator.model_class.from_response(payload).get_diff(proposed, exclude_unset=True)


def test_sparse_merged_network_keeps_existing_pvlan_type_when_omitted():
    orchestrator = _orchestrator()
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([{"network_name": "PVLAN_PRIMARY", "display_name": "UPDATED"}])[0])
    existing = orchestrator.model_class.from_response(
        {"networkName": "PVLAN_PRIMARY", "networkType": "vxlanIbgp", "vlanNetworkType": "privatePrimary", "networkMode": "layer2", "vrfName": "NA"}
    )

    assert "vlan_network_type" not in proposed.model_fields_set
    assert existing.model_copy(deep=True).merge(proposed).vlan_network_type == VlanNetworkType.PRIVATE_PRIMARY


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
def test_sparse_primary_vlan_name_update_preserves_omitted_pvlan_type(check_mode, strategy_cls, network_mode):
    inventory = [
        {
            "fabricName": "fab1",
            "networkName": "PRIMARY",
            "networkType": "vxlanIbgp",
            "networkMode": network_mode,
            "vlanNetworkType": "privatePrimary",
            "vrfName": "T" if network_mode == "layer3" else "NA",
            "networkId": 30001,
            "l2Data": {"vlanName": "OLD"},
        }
    ]
    config = [{"network_name": "PRIMARY", "vlan_name": "NEW"}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, inventory, check_mode, strategy_cls)
    assert "vlan_network_type" not in parsed[0]
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert "vlan_network_type" not in sm.proposed.get("PRIMARY").model_fields_set
    sm.manage_state()

    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    payload = orchestrator._create_or_update_payload(sm.sent.get("PRIMARY"))
    assert payload["vlanNetworkType"] == "privatePrimary"
    assert payload["l2Data"]["vlanName"] == "NEW"
    assert payload["networkMode"] == network_mode

    repeat_coordinator, repeat_sm, repeat_parsed, repeat_orchestrator = _network_mode_validation_state_machine(config, [payload], check_mode, strategy_cls)
    repeat_coordinator._resolve_proposed_networks(repeat_sm, repeat_parsed, "merged", repeat_orchestrator.strategy)
    repeat_sm.manage_state()
    assert repeat_sm.output.format()["changed"] is False
    assert repeat_orchestrator.written_payloads == []


class _LayerValidationNetworkOrchestrator(NDNetworkOrchestrator):
    """Exercise real state-machine planning with an in-memory controller boundary."""

    inventory: list[dict] = []
    query_count: int = 0
    written_payloads: list[dict] = []

    def query_all(self, **kwargs):
        self.query_count += 1
        return self.inventory

    def update(self, model_instance, **kwargs):
        self.written_payloads.append(self._network_put_payload(model_instance))
        return {}

    def create_bulk(self, model_instances, **kwargs):
        self.written_payloads.extend(self._create_or_update_payload(model) for model in model_instances)
        return {}


def _network_mode_validation_state_machine(
    config, inventory, check_mode, strategy_cls=StandaloneNetworkStrategy, network_type="vxlanIbgp", state="merged", *, management=None
):
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": network_type})
    if management is not None:
        strategy.fabric_data["manageFabricDetails"] = {"management": management}
    module = _Module({"state": state, "config": config, "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config(config), strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": state}), strategy=strategy, inventory=inventory)
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
    return coordinator, sm, parsed, orchestrator


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("explicit_role", [False, True])
@pytest.mark.parametrize(
    "strategy_cls,network_type,role,network_mode",
    [
        (strategy, network_type, role, network_mode)
        for strategy, network_type in (
            (StandaloneNetworkStrategy, "vxlanIbgp"),
            (MultisiteParentNetworkStrategy, "vxlan"),
            (MulticlusterParentNetworkStrategy, "vxlan"),
        )
        for role, network_mode in (
            ("normal", "layer2"),
            ("normal", "layer3"),
            ("normal", "layer2WithVrf"),
            ("primary", "layer2"),
            ("primary", "layer3"),
        )
        if strategy is not MulticlusterParentNetworkStrategy or role == "normal"
    ],
)
def test_omitted_existing_network_mode_and_vrf_survive_every_write_state(state, check_mode, explicit_role, strategy_cls, network_type, role, network_mode):
    seed = {
        "network_name": "N",
        "network_id": 30001,
        "vlan_id": 2301,
        "vlan_name": "OLD",
        "vlan_network_type": role,
        "network_mode": network_mode,
    }
    if network_mode != "layer2":
        seed.update(vrf_name="BLUE", gateway_ipv4_address="192.0.2.1/24", mtu=9000)
    baseline, seed_sm, seed_parsed, seed_orchestrator = _network_mode_validation_state_machine([seed], [], False, strategy_cls, network_type, "replaced")
    baseline._resolve_proposed_networks(seed_sm, seed_parsed, "replaced", seed_orchestrator.strategy)
    inventory = [seed_orchestrator._create_or_update_payload(seed_sm.proposed.get("N"))]
    entry = {"network_name": "N", "display_name" if strategy_cls is MulticlusterParentNetworkStrategy else "vlan_name": "NEW"}
    if explicit_role:
        entry["vlan_network_type"] = role
    original_entry = deepcopy(entry)

    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, network_type, state)
        original_before = sm.before.get("N").to_payload()
        assert "network_mode" not in parsed[0]
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        assert sm.proposed.get("N").network_mode == network_mode
        sm.state = crud_module_args({"state": state})["state"]
        sm.manage_state()
        assert sm.output.format()["changed"] is (not repeat)
        assert len(orchestrator.written_payloads) == (0 if check_mode or repeat else 1)
        assert orchestrator.query_count == 1
        assert entry == original_entry
        assert sm.before.get("N").to_payload() == original_before
        if not repeat:
            payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
            assert payload["networkMode"] == network_mode
            assert payload["vrfName"] == ("NA" if network_mode == "layer2" else "BLUE")
            assert payload["vlanNetworkType"] == ("normal" if role == "normal" else "privatePrimary")
            if strategy_cls is not MulticlusterParentNetworkStrategy:
                assert payload["networkId"] == 30001
                assert payload["vlanId"] == 2301
                assert payload["l2Data"]["vlanName"] == "NEW"
            else:
                assert payload["displayName"] == "NEW"
            if network_mode == "layer2":
                assert payload.get("l3Data", {}).get("mtu") is None
                assert not payload.get("l3Data", {}).get("gatewayIpv4Address")
            else:
                assert payload["l3Data"]["mtu"] == (9000 if state == "merged" else 9216)
                assert payload["l3Data"].get("gatewayIpv4Address") == ("192.0.2.1/24" if state == "merged" else None)
            inventory = [orchestrator._normalize_query_network_item(payload)]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_unknown_existing_network_mode_requires_explicit_network_mode_for_definition_updates(state, check_mode, strategy_cls):
    inventory = [{"networkName": "N", "networkType": "vxlanIbgp"}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", "vlan_name": "NEW", "vrf_name": "BLUE"}], inventory, check_mode, strategy_cls, state=state
    )
    assert sm.existing.get("N").network_mode is None
    with pytest.raises(NDStateMachineError, match="specify network_mode explicitly"):
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_unknown_existing_network_mode_still_allows_operational_only_entries(state, check_mode):
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", "deploy": False}], [{"networkName": "N", "networkType": "vxlanIbgp"}], check_mode, state=state
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.state = crud_module_args({"state": state})["state"]
    sm.manage_state()
    assert sm.output.format()["changed"] is False
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("update", [{"vrf_name": "BLUE"}, {"gateway_ipv4_address": "192.0.2.9/24", "vrf_name": "BLUE"}])
def test_omitted_layer_does_not_convert_existing_l2_from_l3_intent(state, check_mode, update):
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", **update}],
        [{"networkName": "N", "networkType": "vxlanIbgp", "networkMode": "layer2", "vrfName": "NA"}],
        check_mode,
        state=state,
    )
    with pytest.raises(ValueError, match="layer2 networks do not support L3 properties"):
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("existing_network_mode", [None, "layer2"])
def test_explicit_network_mode_and_vrf_override_observed_mode(state, check_mode, existing_network_mode):
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", "gateway_ipv4_address": "192.0.2.1/24"}],
        [{"networkName": "N", "networkType": "vxlanIbgp", "networkMode": existing_network_mode, "vrfName": "NA"}],
        check_mode,
        state=state,
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.state = crud_module_args({"state": state})["state"]
    sm.manage_state()
    payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
    assert payload["networkMode"] == "layer3"
    assert payload["vrfName"] == "BLUE"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("role", ["community", "isolated"])
def test_secondary_role_does_not_implicitly_convert_an_existing_network_mode3_network(state, check_mode, role):
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", "vlan_network_type": role, "primary_network_id": 30000}],
        [{"networkName": "N", "networkType": "vxlanIbgp", "networkMode": "layer3", "vrfName": "BLUE"}],
        check_mode,
        state=state,
    )
    assert "network_mode" not in parsed[0]
    with pytest.raises(ValueError, match="networks do not support layer3 intent"):
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


def _secondary_pvlan_readback(role, *, multicast=False):
    orchestrator = _orchestrator()
    entry = {
        "network_name": "SECONDARY",
        "display_name": "STORED",
        "network_id": 30102,
        "vlan_id": 2102,
        "vlan_network_type": role,
        "primary_network_id": 30101,
        "vlan_name": "OLD",
    }
    if multicast:
        entry["multicast_group_address"] = "239.1.1.102"
    model = orchestrator.model_class.from_config(orchestrator.prepare_config_data([entry])[0])
    return orchestrator._normalize_query_network_item(orchestrator._create_or_update_payload(model))


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("readback_fabric_data", [None, {}, {"netflow": False}, {"netflow": True, "ipv4Trm": True}])
def test_parent_l3_absent_or_child_fabric_data_converges_without_hiding_gateway_updates(
    state, strategy_cls, check_mode, controller_version, readback_fabric_data
):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", "gateway_ipv4_address": "192.0.2.1/24", "deploy": False}
    inventory = [
        {
            "fabricName": "fab1",
            "networkName": "N",
            "networkType": "vxlan",
            "networkMode": "layer3",
            "vrfName": "BLUE",
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9216, "arpSuppression": False},
        }
    ]
    if readback_fabric_data is not None:
        inventory[0]["l3Data"]["fabricData"] = readback_fabric_data
    for change in (False, True):
        if change:
            entry["gateway_ipv4_address"] = "192.0.2.9/24"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, "vxlan", state)
            orchestrator.rest_send.controller_version = controller_version
            original_intent = deepcopy(parsed)
            original_before = sm.before.get("N").to_payload()
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
            sm.manage_state()
            changed = change and not repeat
            assert sm.output.format()["changed"] is changed
            assert parsed == original_intent
            assert sm.before.get("N").to_payload() == original_before
            assert orchestrator.query_count == 1
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            if changed:
                payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
                assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.9/24"
                assert "fabricData" not in payload["l3Data"]
                inventory[0]["l3Data"]["gatewayIpv4Address"] = "192.0.2.9/24"


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize(
    "role,mode",
    [
        ("primary", "promiscuous"),
        ("primary", "trunk_promiscuous"),
        ("community", "pvlan_host"),
        ("community", "trunk_secondary"),
        ("isolated", "pvlan_host"),
        ("isolated", "trunk_secondary"),
    ],
)
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
def test_pvlan_omitted_role_attachment_only_preserves_definition(state, strategy_cls, network_type, role, mode, check_mode, controller_version):
    entry = {"network_name": "N", "deploy": False, "attach": [{"ip_address": "192.0.2.1", "interfaces": [{"mode": mode, "interface_range": "Ethernet1/1"}]}]}
    if role == "primary":
        readback = {"networkName": "N", "networkType": network_type, "networkMode": "layer2", "vlanNetworkType": "privatePrimary", "vrfName": "NA"}
    else:
        readback = {**_secondary_pvlan_readback(role), "networkName": "N"}
    current_attachments = {}
    for repeat in (False, True):
        crud_state = crud_module_args({"state": state})["state"]
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], check_mode, strategy_cls, network_type, crud_state)
        orchestrator.rest_send.controller_version = controller_version
        original_intent = deepcopy(parsed)
        before = sm.before.get("N").to_payload()
        coordinator._resolve_proposed_networks(sm, parsed, crud_state, orchestrator.strategy)
        assert parsed == original_intent
        assert "vlan_network_type" not in parsed[0]
        assert parsed[0]["attach"][0]["interfaces"][0]["mode"] == mode
        assert sm.before.get("N").to_payload() == before
        assert sm.proposed.get("N").to_payload() == sm.existing.get("N").to_payload()
        sm.manage_state()
        assert sm.output.format()["changed"] is False
        assert orchestrator.written_payloads == []
        assert orchestrator.query_count == 1
        assert not list(sm.sent)
        manager = NetworkAttachmentManager(coordinator)
        manager.resolve_switch_ids = lambda *_args: {"192.0.2.1": "SW1"}
        desired = manager.desired_attachment_map({"config": parsed}, orchestrator.strategy)
        payloads = manager.planned_attach_payloads(current_attachments, desired, state=state)
        assert len(payloads) == (0 if repeat else 1)
        assert manager.planned_detach_payloads(state, parsed, current_attachments, desired) == []
        current_attachments = desired


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("role", ["primary", "community", "isolated"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
def test_pvlan_omitted_role_definition_update_converges(state, strategy_cls, network_type, role, check_mode, controller_version):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "display_name": "STORED", "vlan_name": "NEW"}
    if role == "primary":
        inventory = [
            {
                "networkName": "N",
                "networkType": network_type,
                "networkMode": "layer2",
                "vlanNetworkType": "privatePrimary",
                "vrfName": "NA",
                "networkId": 30102,
                "vlanId": 2102,
                "displayName": "STORED",
                "l2Data": {"vlanName": "OLD"},
            }
        ]
    else:
        inventory = [{**_secondary_pvlan_readback(role), "networkName": "N"}]
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, network_type, state)
        orchestrator.rest_send.controller_version = controller_version
        original_intent = deepcopy(parsed)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()
        assert parsed == original_intent
        assert "vlan_network_type" not in parsed[0]
        assert sm.output.format()["changed"] is not repeat
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        assert orchestrator.query_count == 1
        model = sm.existing.get("N") if repeat else sm.sent.get("N")
        payload = orchestrator._create_or_update_payload(model)
        assert payload["vlanNetworkType"] == inventory[0]["vlanNetworkType"]
        assert payload["networkId"] == 30102
        if role == "primary":
            assert payload["vlanId"] == 2102
            assert payload["l2Data"]["vlanName"] == "NEW"
        else:
            assert payload["primaryNetworkId"] == 30101
            assert payload["networkTemplateConfig"]["vlanId"] == "2102"
            assert payload["networkTemplateConfig"]["vlanName"] == "NEW"
        inventory = [orchestrator._normalize_query_network_item(payload)]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("check_mode", [False, True])
def test_pvlan_omitted_primary_role_retains_explicit_l3_definition(state, strategy_cls, network_type, check_mode):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "PRIMARY", "vrf_name": "BLUE", "gateway_ipv4_address": "192.0.2.9/24"}
    inventory = [
        {
            "networkName": "PRIMARY",
            "networkType": network_type,
            "networkMode": "layer3",
            "vlanNetworkType": "privatePrimary",
            "vrfName": "BLUE",
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24"},
        }
    ]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, network_type, state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    assert sm.output.format()["changed"] is True
    payload = orchestrator._create_or_update_payload(sm.sent.get("PRIMARY"))
    assert payload["vlanNetworkType"] == "privatePrimary"
    assert payload["networkMode"] == "layer3"
    assert payload["vrfName"] == "BLUE"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.9/24"
    assert orchestrator.query_count == 1
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    coordinator, repeat, parsed, orchestrator = _network_mode_validation_state_machine(
        [entry], [orchestrator._normalize_query_network_item(payload)], check_mode, strategy_cls, network_type, state
    )
    coordinator._resolve_proposed_networks(repeat, parsed, state, orchestrator.strategy)
    repeat.manage_state()
    assert repeat.output.format()["changed"] is False
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("role", ["primary", "community", "isolated", "normal", "new"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_pvlan_omitted_role_rejects_incompatible_attachment_mode(state, role, check_mode):
    state = crud_module_args({"state": state})["state"]
    mode = "pvlan_host" if role in ("primary", "normal", "new") else "promiscuous"
    entry = {"network_name": "N", "attach": [{"ip_address": "192.0.2.1", "interfaces": [{"mode": mode, "interface_range": "Ethernet1/1"}]}]}
    if role == "new":
        entry.update(network_mode="layer2", vlan_name="NEW")
        inventory = []
    elif role in ("primary", "normal"):
        inventory = [
            {"networkName": "N", "networkType": "vxlanIbgp", "networkMode": "layer2", "vlanNetworkType": "privatePrimary" if role == "primary" else "normal"}
        ]
    else:
        inventory = [{**_secondary_pvlan_readback(role), "networkName": "N"}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, state=state)
    with pytest.raises(ValueError, match="is not valid for vlan_network_type="):
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_pvlan_omitted_role_keeps_authoritative_resets_and_explicit_binding(state, role, check_mode):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "SECONDARY", "display_name": "STORED", "primary_network_id": 30103}
    inventory = [_secondary_pvlan_readback(role)]
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, state=state)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()
        assert sm.output.format()["changed"] is not repeat
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        payload = orchestrator._create_or_update_payload(sm.existing.get("SECONDARY") if repeat else sm.sent.get("SECONDARY"))
        assert payload["primaryNetworkId"] == 30103
        assert payload["networkTemplateConfig"]["vlanName"] == ("OLD" if state == "merged" else "")
        inventory = [orchestrator._normalize_query_network_item(payload)]
        assert orchestrator.query_count == 1


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("explicit_role", [False, True])
@pytest.mark.parametrize("change", [False, True])
def test_secondary_pvlan_sparse_merged_preserves_template_fields_and_converges(
    role, strategy_cls, network_type, check_mode, controller_version, explicit_role, change
):
    inventory = [_secondary_pvlan_readback(role, multicast=True)]
    inventory[0]["networkTemplateConfig"]["controllerField"] = "retained"
    entry = {"network_name": "SECONDARY", "vlan_name": "NEW" if change else "OLD"}
    if explicit_role:
        entry.update(vlan_network_type=role, primary_network_id=30101)
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, network_type)
    orchestrator.rest_send.controller_version = controller_version
    original_intent = deepcopy(parsed)
    original_before = sm.before.get("SECONDARY").to_payload()
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert parsed == original_intent
    assert sm.before.get("SECONDARY").to_payload() == original_before
    sm.manage_state()

    assert sm.output.format()["changed"] is change
    assert len(orchestrator.written_payloads) == (1 if change and not check_mode else 0)
    assert orchestrator.query_count == 1
    if not change:
        assert not list(sm.sent)
        return
    payload = orchestrator._create_or_update_payload(sm.sent.get("SECONDARY"))
    assert payload["networkType"] == "userDefined"
    assert payload["vlanNetworkType"] == inventory[0]["vlanNetworkType"]
    assert payload["primaryNetworkId"] == 30101
    assert payload["networkId"] == 30102
    assert payload["displayName"] == "STORED"
    assert not {"vlanId", "l2Data", "l3Data"} & payload.keys()
    expected_template = {**inventory[0]["networkTemplateConfig"], "vlanName": "NEW"}
    expected_template.pop("enableIR", None)
    if strategy_cls is MultisiteParentNetworkStrategy:
        expected_template.pop("mcastGroup", None)
    assert payload["networkTemplateConfig"] == expected_template

    readback = orchestrator._normalize_query_network_item(payload)
    coordinator, repeat, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], check_mode, strategy_cls, network_type)
    orchestrator.rest_send.controller_version = controller_version
    coordinator._resolve_proposed_networks(repeat, parsed, "merged", orchestrator.strategy)
    repeat.manage_state()
    assert repeat.output.format()["changed"] is False
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("change", [False, True])
def test_secondary_pvlan_authoritative_omitted_ids_preserve_template_identity(role, strategy_cls, network_type, state, check_mode, controller_version, change):
    state = crud_module_args({"state": state})["state"]
    entry = {
        "network_name": "SECONDARY",
        "display_name": "STORED",
        "vlan_network_type": role,
        "primary_network_id": 30101,
        "vlan_name": "NEW" if change else "OLD",
    }
    inventory = [_secondary_pvlan_readback(role)]
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, check_mode, strategy_cls, network_type, state)
        orchestrator.rest_send.controller_version = controller_version
        original_intent = deepcopy(parsed)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        assert parsed == original_intent
        sm.manage_state()
        changed = change and not repeat
        assert sm.output.format()["changed"] is changed
        assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
        assert orchestrator.query_count == 1
        model = sm.sent.get("SECONDARY") if changed else sm.existing.get("SECONDARY")
        payload = orchestrator._create_or_update_payload(model)
        assert payload["networkId"] == 30102
        assert payload["primaryNetworkId"] == 30101
        assert payload["networkTemplateConfig"]["segmentId"] == "30102"
        assert payload["networkTemplateConfig"]["vlanId"] == "2102"
        assert payload["networkTemplateConfig"]["vlanName"] == entry["vlan_name"]
        inventory = [orchestrator._normalize_query_network_item(payload)]


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_secondary_pvlan_explicit_identity_is_not_replaced_by_cached_ids(role, state):
    state = crud_module_args({"state": state})["state"]
    entry = {
        "network_name": "SECONDARY",
        "vlan_network_type": role,
        "primary_network_id": 30103,
        "network_id": 30104,
        "vlan_id": 2104,
    }
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [_secondary_pvlan_readback(role)], True, state=state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    payload = orchestrator._create_or_update_payload(sm.sent.get("SECONDARY"))
    assert payload["networkId"] == 30104
    assert payload["primaryNetworkId"] == 30103
    assert payload["networkTemplateConfig"]["segmentId"] == "30104"
    assert payload["networkTemplateConfig"]["vlanId"] == "2104"
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("role", ["community", "isolated"])
def test_secondary_pvlan_inherited_role_does_not_accept_l3_definition(role):
    entry = {"network_name": "SECONDARY", "network_mode": "layer3", "vrf_name": "BLUE", "gateway_ipv4_address": "192.0.2.1/24"}
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [_secondary_pvlan_readback(role)], False)
    with pytest.raises(ValueError, match="do not support layer3 intent"):
        coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_secondary_pvlan_explicit_normal_role_retains_incompatible_model_guard(role, check_mode, state):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "SECONDARY", "vlan_network_type": "normal", "vlan_name": "NEW"}
    if state != "merged":
        entry["network_mode"] = "layer2"
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [_secondary_pvlan_readback(role)], check_mode, state=state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    with pytest.raises(NDStateMachineError, match="Both must be the same type"):
        sm.manage_state()
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_secondary_pvlan_new_definition_does_not_invent_ids(role, state):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "SECONDARY", "vlan_network_type": role, "primary_network_id": 30101}
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [], True, state=state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    assert sm.output.format()["changed"] is True
    proposed = sm.proposed.get("SECONDARY")
    assert proposed.network_id is None
    assert proposed.vlan_id is None
    assert proposed.network_template_config["segmentId"] == ""
    assert proposed.network_template_config["vlanId"] == ""
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_primary_pvlan_role_only_is_a_network_definition(state):
    state = crud_module_args({"state": state})["state"]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "PRIMARY", "vlan_network_type": "primary"}], [], True, state=state
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    proposed = sm.proposed.get("PRIMARY")
    assert proposed.vlan_network_type == "privatePrimary"
    assert proposed.network_mode == "layer2"
    assert sm.output.format()["changed"] is True
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_omitted_existing_network_id_converges_and_retains_real_definition_changes(state, strategy_cls, network_type, network_mode, check_mode):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "network_mode": network_mode, "display_name": "OLD", "deploy": False}
    if network_mode == "layer3":
        entry.update(vrf_name="BLUE", gateway_ipv4_address="192.0.2.1/24")
    baseline = _network_mode_validation_state_machine([entry], [], False, strategy_cls, network_type, state)[1]
    readback = baseline.proposed.get("N").to_payload()
    readback["networkMode"] = readback.pop("network_mode", network_mode)
    readback["networkId"] = 30000
    for update in (False, True):
        if update:
            entry["display_name"] = "NEW"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], check_mode, strategy_cls, network_type, state)
            original_intent = deepcopy(parsed)
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
            if state == "merged":
                assert "network_id" not in sm.proposed.get("N").model_fields_set
            else:
                assert sm.proposed.get("N").network_id == 30000
            sm.manage_state()
            changed = update and not repeat
            assert sm.output.format()["changed"] is changed
            assert sm.output.format()["after"][0]["network_id"] == 30000
            assert sm.before.get("N").network_id == 30000
            assert parsed == original_intent
            assert orchestrator.query_count == 1
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            if changed:
                sent = sm.sent.get("N")
                assert sent.network_id == 30000
                payload = orchestrator._create_or_update_payload(sent)
                assert payload["networkId"] == 30000
                assert payload["displayName"] == "NEW"
                readback["displayName"] = "NEW"


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("requested_vlan", [None, 2302])
def test_network_id_preservation_keeps_vlan_omission_and_explicit_update_semantics(state, strategy_cls, network_type, check_mode, requested_vlan):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "network_mode": "layer2", "deploy": False}
    baseline = _network_mode_validation_state_machine([entry], [], False, strategy_cls, network_type, state)[1]
    readback = baseline.proposed.get("N").to_payload()
    readback.update(networkId=30000, vlanId=2301, networkMode=readback.pop("network_mode", "layer2"))
    if requested_vlan is not None:
        entry["vlan_id"] = requested_vlan
    expected_vlan = 2301 if requested_vlan is None else requested_vlan
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], check_mode, strategy_cls, network_type, state)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()
        changed = expected_vlan != 2301 and not repeat
        assert sm.output.format()["changed"] is changed
        assert sm.existing.get("N").network_id == 30000
        assert sm.existing.get("N").vlan_id == expected_vlan
        assert orchestrator.query_count == 1
        assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
        if changed:
            payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
            assert payload["networkId"] == 30000
            assert payload.get("vlanId") == expected_vlan
        readback.pop("vlanId", None)
        if expected_vlan is not None:
            readback["vlanId"] = expected_vlan


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
def test_network_id_resolution_does_not_invent_new_ids_or_override_explicit_ids(state, strategy_cls):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "network_mode": "layer2", "deploy": False}
    for exists, current_id, requested_id in ((False, None, None), (True, None, None), (True, 30000, 30001), (False, None, 30001)):
        readback = [{"networkName": "N", "networkType": "vxlanIbgp", "networkMode": "layer2", "networkId": current_id}] if exists else []
        config = {**entry, **({"network_id": requested_id} if requested_id is not None else {})}
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([config], readback, True, strategy_cls, state=state)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        assert sm.proposed.get("N").network_id == requested_id
        assert orchestrator.query_count == 1
        assert orchestrator.written_payloads == []


@pytest.mark.parametrize("scope", ["mcfg", "msd_child", "mcfg_child"])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
def test_network_id_resolution_leaves_deferred_and_child_scopes_unchanged(scope, state):
    strategy = (
        MulticlusterParentNetworkStrategy(fabric_name="fab1")
        if scope == "mcfg"
        else ChildNetworkStrategy(fabric_name="fab1", cluster_name="C1" if scope == "mcfg_child" else None)
    )
    model_cls = NDNetworkOrchestrator(rest_send=RestSend({"state": state}), strategy=strategy).model_class
    proposed = model_cls.from_config({"network_name": "N", "network_type": "vxlan", "network_mode": "layer2"})
    current = model_cls.from_response({"networkName": "N", "networkType": "vxlan", "networkMode": "layer2", "networkId": 30000, "vlanId": 2301})
    snapshot = SimpleNamespace(existing={"N": current}, proposed=NDConfigCollection(model_cls, [proposed]))
    NetworkWorkflowCoordinator._resolve_proposed_networks(snapshot, [{"network_name": "N", "network_mode": "layer2"}], state, strategy)
    assert proposed.network_id is None
    assert proposed.vlan_id == (2301 if scope == "mcfg" else None)


@pytest.mark.parametrize("state", ["gathered", "deleted"])
def test_network_id_resolution_does_not_change_read_or_delete_selectors(state):
    proposed = SimpleNamespace(network_id=None)
    snapshot = SimpleNamespace(existing={"N": SimpleNamespace(network_id=30000)}, proposed={"N": proposed})
    NetworkWorkflowCoordinator._resolve_proposed_networks(snapshot, [{"network_name": "N"}], state, StandaloneNetworkStrategy(fabric_name="fab1"))
    assert proposed.network_id is None


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize(
    "strategy_cls,network_type",
    [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan"), (MulticlusterParentNetworkStrategy, "vxlan")],
)
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_omitted_network_vlan_survives_comparison_and_unrelated_update(state, strategy_cls, network_type, network_mode, check_mode):
    state = crud_module_args({"state": state})["state"]
    entry = {"network_name": "N", "network_id": 30000, "network_mode": network_mode, "display_name": "OLD", "deploy": False}
    if network_mode == "layer3":
        entry.update(vrf_name="BLUE", gateway_ipv4_address="192.0.2.1/24")
    baseline = _network_mode_validation_state_machine([entry], [], False, strategy_cls, network_type, state)[1]
    readback = baseline.proposed.get("N").to_payload()
    readback.update(networkMode=readback.pop("network_mode", network_mode), vlanId=2301)
    for update in (False, True):
        if update:
            entry["display_name"] = "NEW"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], check_mode, strategy_cls, network_type, state)
            original_intent = deepcopy(parsed)
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
            if state == "merged":
                assert "vlan_id" not in sm.proposed.get("N").model_fields_set
            sm.manage_state()
            changed = update and not repeat
            assert sm.output.format()["changed"] is changed
            assert sm.output.format()["after"][0]["vlan_id"] == 2301
            assert sm.before.get("N").vlan_id == 2301
            assert parsed == original_intent
            assert orchestrator.query_count == 1
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            if changed:
                payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
                assert payload["vlanId"] == 2301
                assert payload["displayName"] == "NEW"
                readback["displayName"] = "NEW"


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("exists", [False, True])
def test_network_vlan_retention_does_not_invent_a_missing_vlan(state, strategy_cls, exists):
    state = crud_module_args({"state": state})["state"]
    network_type = "vxlan" if strategy_cls is not StandaloneNetworkStrategy else "vxlanIbgp"
    config = [{"network_name": "N", "network_id": 30000, "network_mode": "layer2", "deploy": False}]
    readback = [{"networkName": "N", "networkType": network_type, "networkMode": "layer2", "networkId": 30000}] if exists else []
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, readback, True, strategy_cls, network_type, state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    assert sm.proposed.get("N").vlan_id is None
    assert "vlanId" not in orchestrator._create_or_update_payload(sm.proposed.get("N"))
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
def test_mcfg_parent_empty_l2_readback_repeats_without_writes_and_keeps_real_updates(state, network_mode, check_mode, controller_version):
    entry = {"network_name": "N", "network_id": 30000, "network_mode": network_mode, "deploy": False}
    readback = {
        "fabricName": "fab1",
        "networkName": "N",
        "displayName": "N",
        "networkType": "vxlan",
        "networkMode": network_mode,
        "networkId": 30000,
        "vlanNetworkType": "normal",
        "vrfName": "NA",
        "l2Data": {},
        "l3Data": {"routingTag": 12345, "secondaryGatewayIpv4Collection": []},
    }
    if network_mode == "layer3":
        entry.update(vrf_name="BLUE", gateway_ipv4_address="192.0.2.1/24")
        readback.update(vrfName="BLUE", l3Data={"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9216, "arpSuppression": False})
    for update in (False, True):
        if update:
            entry["gateway_ipv4_address" if network_mode == "layer3" else "display_name"] = "192.0.2.254/24" if network_mode == "layer3" else "UPDATED"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
                [entry], [readback], check_mode, strategy_cls=MulticlusterParentNetworkStrategy, network_type="vxlan", state=state
            )
            orchestrator.rest_send.controller_version = controller_version
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
            sm.manage_state()
            changed = update and not repeat
            assert sm.output.format()["changed"] is changed
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            assert orchestrator.query_count == 1
            if changed:
                readback = deepcopy(readback)
                if network_mode == "layer3":
                    readback["l3Data"]["gatewayIpv4Address"] = "192.0.2.254/24"
                else:
                    readback["displayName"] = "UPDATED"


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_generated_multicast_omission_converges_and_unrelated_updates_still_apply(state, strategy_cls, network_mode, check_mode):
    entry = {"network_name": "N", "network_id": 30000, "network_mode": network_mode, "deploy": False}
    readback = {
        "fabricName": "fab1",
        "networkName": "N",
        "displayName": "N",
        "networkType": "vxlanIbgp",
        "networkMode": network_mode,
        "networkId": 30000,
        "vlanNetworkType": "normal",
        "vrfName": "NA",
        "l2Data": {"xConnect": False, "disableRtAuto": False, "fabricData": {"enableIr": False, "multicastGroup": "239.1.1.77"}},
        "l3Data": {"arpSuppression": False, "fabricData": {"netflow": False, "gatewayOnBorder": False, "ipv4Trm": False, "ipv6Trm": False}},
    }
    if network_mode == "layer3":
        entry.update(vrf_name="BLUE", gateway_ipv4_address="192.0.2.1/24")
        readback["vrfName"] = "BLUE"
        readback["l3Data"].update(gatewayIpv4Address="192.0.2.1/24", mtu=9216)
    effective_state = crud_module_args({"state": state})["state"]
    for update in (False, True):
        if update:
            entry["vlan_name"] = "NEW_NAME"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
                [entry], [readback], check_mode, strategy_cls=strategy_cls, state=effective_state
            )
            coordinator._resolve_proposed_networks(sm, parsed, effective_state, orchestrator.strategy)
            sm.manage_state()
            changed = update and not repeat
            assert sm.output.format()["changed"] is changed
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            assert orchestrator.query_count == 1
            assert sm.before.get("N").to_gathered_config()["multicast_group_address"] == "239.1.1.77"
            if orchestrator.written_payloads:
                payload = orchestrator.written_payloads[0]
                assert payload["l2Data"]["vlanName"] == "NEW_NAME"
                if effective_state == "merged" and not orchestrator.strategy.is_parent:
                    assert payload["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.77"
                else:
                    assert "multicastGroup" not in payload["l2Data"].get("fabricData", {})
            if changed:
                readback = deepcopy(readback)
                readback["l2Data"]["vlanName"] = "NEW_NAME"


@pytest.mark.parametrize("parent_state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("parent_cls", [MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
def test_child_multicast_omission_and_explicit_change_follow_parent_sparse_contract(parent_state, parent_cls, check_mode):
    parent = parent_cls(fabric_name="parent", fabric_data={"managementType": "vxlan" if parent_cls is MulticlusterParentNetworkStrategy else "vxlanIbgp"})
    strategy = ChildNetworkStrategy(
        fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"}, cluster_name="cluster1" if parent.is_multicluster else None
    )
    readback = {
        "fabricName": "fab1",
        "networkName": "N",
        "networkType": "vxlanIbgp",
        "networkMode": "layer2",
        "networkId": 30000,
        "vrfName": "NA",
        "l2Data": {"xConnect": False, "fabricData": {"multicastGroup": "239.1.1.77"}},
    }
    for requested_group in (None, "239.1.1.78"):
        child = {"fabric_name": "fab1", "x_connect": False}
        if requested_group is not None:
            child["multicast_group_address"] = requested_group
        parent_config = parent.config_model_cls.from_config({"network_name": "N", "child_fabric_config": [child]}, context={"state": parent_state}).to_config(
            exclude_unset=True
        )
        entry = dict(parent_config["child_fabric_config"][0])
        entry.pop("fabric_name")
        entry["network_name"] = "N"
        args = parent.build_child_task_args("fab1", [entry], parent_state)
        assert args["state"] == ("merged" if parent_state == "merged" else "replaced")
        for repeat in (False, True):
            module = _Module({**args, "output_level": "normal"})
            module.check_mode = check_mode
            coordinator = NetworkWorkflowCoordinator(module, strategy)
            parsed = args["config"]
            orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": args["state"]}), strategy=strategy, inventory=[readback])
            sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
            coordinator._resolve_proposed_networks(sm, parsed, args["state"], strategy)
            sm.manage_state()
            changed = requested_group is not None and not repeat
            assert sm.output.format()["changed"] is changed
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            assert orchestrator.query_count == 1
            if orchestrator.written_payloads:
                assert orchestrator.written_payloads[0]["l2Data"]["fabricData"]["multicastGroup"] == requested_group
            if changed:
                readback = deepcopy(readback)
                readback["l2Data"]["fabricData"]["multicastGroup"] = requested_group


def _replication_network(name, vni, enable_ir):
    return {
        "fabricName": "fab1",
        "networkName": name,
        "networkType": "vxlanIbgp",
        "networkMode": "layer3",
        "networkId": vni,
        "vlanNetworkType": "normal",
        "vrfName": "BLUE",
        "l2Data": {"fabricData": {"enableIr": enable_ir}},
        "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "fabricData": {"gatewayOnBorder": False}},
    }


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("role", ["normal", "community", "isolated"])
def test_vlan_update_after_ingress_transition_omits_saved_group_and_converges(state, role):
    state = crud_module_args({"state": state})["state"]
    secondary = role != "normal"
    readback = _secondary_pvlan_readback(role, multicast=True) if secondary else _layer2_network_readback("normal", True)
    name = readback["networkName"]
    original = deepcopy(readback)
    entry = {"network_name": name, "vlan_name": "UPDATED", "deploy": False}
    if state != "merged":
        entry["network_mode"] = "layer2"
        if secondary:
            entry.update(vlan_network_type=role, primary_network_id=30101)
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
            [entry], [readback], False, state=state, management={"replicationMode": "ingress"}
        )
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()

        assert sm.output.format()["changed"] is not repeat
        assert orchestrator.query_count == 1
        if repeat:
            assert not orchestrator.written_payloads
            continue
        assert len(orchestrator.written_payloads) == 1
        payload = orchestrator.written_payloads[0]
        assert readback == original
        assert "multicast_group_address" in sm.before.get(name).to_gathered_config()
        if secondary:
            template = payload["networkTemplateConfig"]
            assert "mcastGroup" not in template
            assert template["vlanName"] == "UPDATED"
            assert payload["primaryNetworkId"] == 30101
        else:
            assert "multicastGroup" not in (payload["l2Data"].get("fabricData") or {})
            assert payload["l2Data"]["vlanName"] == "UPDATED"
        readback = orchestrator._normalize_query_network_item(payload)


def test_network_put_uses_each_members_cached_mode_without_changing_posts(monkeypatch):
    parent = "GROUP"
    modes = {"INGRESS": "ingress", "MULTICAST": "multicast", "UNKNOWN": None}
    resolver = NetworkFabricResolver(parent, RestSend({}))
    details_queries = []

    def get_details(path, **_kwargs):
        details_queries.append(path)
        member = path.split("/")[-1]
        return {"DATA": {"management": {"replicationMode": modes[member]}}}

    monkeypatch.setattr(resolver, "_request", get_details)
    for member, mode in modes.items():
        strategy = ChildNetworkStrategy(fabric_name=member, fabric_data={"managementType": "vxlanIbgp"})
        orchestrator = NDNetworkOrchestrator(rest_send=RestSend({}), strategy=strategy, get_fabric_details=resolver.get_fabric_details)
        for vni in (30001, 30002):
            row = _replication_network(f"N{vni}", vni, False)
            row["fabricName"] = member
            row["l2Data"]["fabricData"].update(multicastGroup="239.1.1.37", stretch="BGW")
            model = orchestrator.model_class.from_response(row)
            put_data = orchestrator._network_put_payload(model)["l2Data"]["fabricData"]
            assert put_data["stretch"] == "BGW"
            assert put_data.get("multicastGroup") == (None if mode == "ingress" else "239.1.1.37")
            assert orchestrator._create_or_update_payload(model)["l2Data"]["fabricData"]["multicastGroup"] == "239.1.1.37"
    assert details_queries == [f"/api/v1/manage/fabrics/{member}" for member in modes]


@pytest.mark.parametrize("replication_mode,enable_ir", [("ingress", True), ("multicast", False)])
def test_child_put_omits_replication_flag_but_keeps_requested_multicast_group(replication_mode, enable_ir):
    management = {"replicationMode": replication_mode}
    config = [{"network_name": name, "gateway_on_border": True} for name in ("N1", "N2")]
    if not enable_ir:
        for entry in config:
            entry["multicast_group_address"] = "239.1.1.37"
    inventory = [_replication_network(name, vni, not enable_ir) for name, vni in (("N1", 30001), ("N2", 30002))]
    for repeat in (False, True):
        fabric_data = {"managementType": "vxlanIbgp", "manageFabricDetails": {"management": management}}
        strategy = ChildNetworkStrategy(fabric_name="fab1", fabric_data=fabric_data)
        module = _Module({"state": "merged", "config": config, "output_level": "normal"})
        coordinator = NetworkWorkflowCoordinator(module, strategy)
        orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend(module.params), strategy=strategy, inventory=inventory)
        sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(config))
        coordinator._resolve_proposed_networks(sm, config, "merged", strategy)
        sm.manage_state()

        assert sm.output.format()["changed"] is not repeat
        if repeat:
            assert not orchestrator.written_payloads
            continue
        assert len(orchestrator.written_payloads) == 2
        for payload in orchestrator.written_payloads:
            actual = (payload.get("l2Data") or {}).get("fabricData") or {}
            expected = {} if enable_ir else {"multicastGroup": "239.1.1.37"}
            assert actual == expected
        for row in inventory:
            # Keep the stale, opposite flag in the replay to test that it never drives the diff.
            row["l3Data"]["fabricData"]["gatewayOnBorder"] = True
            if not enable_ir:
                row["l2Data"]["fabricData"]["multicastGroup"] = "239.1.1.37"


@pytest.mark.parametrize(
    "strategy_cls,cluster,network_type,vlan_type",
    [
        (StandaloneNetworkStrategy, None, "vxlanIbgp", "normal"),
        (MultisiteParentNetworkStrategy, None, "vxlan", "normal"),
        (ChildNetworkStrategy, "REMOTE", "vxlanIbgp", "normal"),
        (ChildNetworkStrategy, None, "vxlanIbgp", "privatePrimary"),
        (ChildNetworkStrategy, None, "vxlanCampus", "normal"),
    ],
)
def test_network_replication_flag_is_not_emitted(strategy_cls, cluster, network_type, vlan_type):
    options = {"cluster_name": cluster} if cluster else {}
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": network_type}, **options)
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({}), strategy=strategy)
    row = dict(_replication_network("N", 30000, True), networkType=network_type, vlanNetworkType=vlan_type)
    payload = orchestrator._create_or_update_payload(orchestrator.model_class.from_response(row))

    assert "enableIr" not in (payload.get("l2Data", {}).get("fabricData") or {})


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("value", [None, ""])
def test_null_or_blank_public_multicast_is_omission_not_a_reset(state, value):
    entry = {"network_name": "N", "network_id": 30000, "network_mode": "layer2", "multicast_group_address": value}
    readback = {
        "fabricName": "fab1",
        "networkName": "N",
        "networkType": "vxlanIbgp",
        "networkMode": "layer2",
        "networkId": 30000,
        "vrfName": "NA",
        "l2Data": {"xConnect": False, "fabricData": {"multicastGroup": "239.1.1.77"}},
    }
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [readback], False, state=state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    assert not sm.output.format()["changed"]
    assert not orchestrator.written_payloads
    assert orchestrator.query_count == 1


@pytest.fixture
def inactive_trm_network_readback():
    return {
        "fabricName": "fab1",
        "networkName": "N",
        "networkId": 30000,
        "networkType": "vxlanIbgp",
        "networkMode": "layer3",
        "vrfName": "BLUE",
        "l3Data": {
            "gatewayIpv4Address": "192.0.2.1/24",
            "mtu": 9216,
            "arpSuppression": False,
            "fabricData": {"igmpVersion": 2, "ipv4Trm": False, "netflow": False, "gatewayOnBorder": False},
        },
    }


@pytest.mark.parametrize("network_type", ["vxlanIbgp", "vxlanEbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [True, False])
@pytest.mark.parametrize("saved_igmp,requested_igmp,changed", [(2, None, False), (3, None, True), (3, 2, True), (2, 2, False)])
def test_active_trm_igmp_default_only_affects_authoritative_removals(network_type, state, check_mode, saved_igmp, requested_igmp, changed):
    config = [{"network_name": "N", "network_id": 30000, "network_mode": "layer3", "vrf_name": "BLUE", "trm_enable": True, "deploy": False}]
    config[0]["gateway_ipv4_address"] = "192.0.2.1/24"
    if requested_igmp is not None:
        config[0]["igmp_version"] = requested_igmp
    readback = {
        "fabricName": "fab1",
        "networkName": "N",
        "networkId": 30000,
        "networkType": network_type,
        "networkMode": "layer3",
        "vlanNetworkType": "normal",
        "vrfName": "BLUE",
        "l2Data": {"xConnect": False},
        "l3Data": {
            "gatewayIpv4Address": "192.0.2.1/24",
            "mtu": 9216,
            "arpSuppression": False,
            "fabricData": {"igmpVersion": saved_igmp, "ipv4Trm": True, "ipv6Trm": False, "netflow": False, "gatewayOnBorder": False},
        },
    }
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, [readback], check_mode, network_type=network_type, state=state)
    sm.state = crud_module_args({"state": state})["state"]
    coordinator._resolve_proposed_networks(sm, parsed, sm.state, orchestrator.strategy)
    sm.manage_state()
    assert sm.output.format()["changed"] is changed
    assert sm.before.get("N").to_payload()["l3Data"]["fabricData"]["igmpVersion"] == saved_igmp
    assert len(orchestrator.written_payloads) == int(changed and not check_mode)
    if orchestrator.written_payloads:
        fabric = orchestrator.written_payloads[0]["l3Data"]["fabricData"]
        assert ("igmpVersion" in fabric) is (requested_igmp is not None)
        assert fabric.get("igmpVersion") == requested_igmp


@pytest.mark.parametrize(
    "network_type,feature",
    [(kind, feature) for kind in ("aimlVxlanIbgp", "aimlVxlanEbgp") for feature in ("trm_enable", "netflow_enable", "ipv6_trm")]
    + [("vxlanIbgp", "ipv6_trm"), ("vxlanEbgp", "ipv6_trm")],
)
@pytest.mark.parametrize("check_mode", [True, False])
def test_network_rejects_feature_disabled_on_fabric_before_write(network_type, check_mode, feature, inactive_trm_network_readback):
    readback = {**inactive_trm_network_readback, "networkType": network_type}
    readback["l3Data"]["gatewayIpv6Address"] = "2001:db8::1/64"
    management = {"type": network_type, "tenantRoutedMulticast": False, "tenantRoutedMulticastIpv6": False, "netflowSettings": {"netflow": False}}
    config = [{"network_name": "N", feature: True}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        config, [readback], check_mode, network_type=network_type, management=management
    )
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    with pytest.raises(NDStateMachineError, match=f"{feature}=true requires"):
        coordinator._preflight_fabric_features(sm, {"state": "merged", "config": parsed}, orchestrator.strategy)
    assert not orchestrator.written_payloads
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("topology", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("network_type", ["vxlanIbgp", "vxlanCampus"])
def test_unrelated_network_update_with_inactive_trm_readback_converges(topology, check_mode, controller_version, network_type, inactive_trm_network_readback):
    inactive_trm_network_readback["networkType"] = network_type
    fabric_data = {"managementType": network_type}
    if topology == "standalone":
        strategy = StandaloneNetworkStrategy(fabric_name="fab1", fabric_data=fabric_data)
        parent_strategy = strategy
    else:
        strategy = ChildNetworkStrategy(fabric_name="fab1", fabric_data=fabric_data, cluster_name="cluster1" if topology == "mcfg" else None)
        parent_cls = MultisiteParentNetworkStrategy if topology == "msd" else MulticlusterParentNetworkStrategy
        parent_strategy = parent_cls(fabric_name="parent", fabric_data=fabric_data)
    module = _Module({"state": "merged", "config": [], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module, parent_strategy)
    entry = {"network_name": "N", "gateway_on_border": True}
    if topology == "standalone":
        parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, "merged")
    else:
        parent_entry = {"network_name": "N", "child_fabric_config": [{"fabric_name": "fab1", "gateway_on_border": True}]}
        parent = coordinator._parse_config([parent_entry], parent_strategy.config_model_cls, "merged")[0]
        child = dict(parent["child_fabric_config"][0])
        child.pop("fabric_name")
        parsed = [{"network_name": "N", **child}]
    inventory = [inactive_trm_network_readback]
    for repeat in (False, True):
        rest_send = RestSend({"state": "merged"})
        rest_send.controller_version = controller_version
        orchestrator = _LayerValidationNetworkOrchestrator(rest_send=rest_send, strategy=strategy, inventory=inventory)
        sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
        coordinator._resolve_proposed_networks(sm, parsed, "merged", strategy)
        coordinator._preflight_fabric_features(sm, {"state": "merged", "config": parsed}, strategy)
        sm.manage_state()
        assert sm.output.format()["changed"] is not repeat
        assert orchestrator.query_count == 1
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        if not repeat:
            fabric = sm.sent.get("N").l3_data.fabric_data
            assert fabric.gateway_on_border is True
            assert fabric.igmp_version == 2
            assert fabric.ipv4_trm is False
            assert sm.before.get("N").l3_data.fabric_data.gateway_on_border is False
            inventory = deepcopy(inventory)
            inventory[0]["l3Data"]["fabricData"]["gatewayOnBorder"] = True


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, ChildNetworkStrategy])
@pytest.mark.parametrize("network_type,vlan_type", [("vxlanCampus", "normal"), ("vxlanIbgp", "privatePrimary")])
def test_inactive_igmp_echo_does_not_repeat_authoritative_puts(state, check_mode, strategy_cls, network_type, vlan_type, inactive_trm_network_readback):
    inventory = [deepcopy(inactive_trm_network_readback)]
    inventory[0].update(networkType=network_type, vlanNetworkType=vlan_type)
    if strategy_cls is ChildNetworkStrategy:
        inventory[0]["l2Data"] = {"rtAuto": True}
    config = [{"network_name": "N", "gateway_on_border": True}]
    for repeat in (False, True):
        if strategy_cls is StandaloneNetworkStrategy:
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, inventory, check_mode, strategy_cls, network_type, state)
        else:
            parent = MultisiteParentNetworkStrategy(fabric_name="parent", fabric_data={"managementType": "vxlan"})
            entry = {"network_name": "N", "child_fabric_config": [{"fabric_name": "fab1", "gateway_on_border": True}]}
            parent_config = parent.config_model_cls.from_config(entry, context={"state": state}).to_config(exclude_unset=True)
            child = dict(parent_config["child_fabric_config"][0])
            child.pop("fabric_name")
            args = parent.build_child_task_args("fab1", [{"network_name": "N", **child}], state)
            module = _Module({**args, "output_level": "normal"})
            module.check_mode = check_mode
            strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": network_type})
            coordinator = NetworkWorkflowCoordinator(module, strategy)
            parsed = args["config"]
            orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": args["state"]}), strategy=strategy, inventory=inventory)
            sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
        coordinator._resolve_proposed_networks(sm, parsed, sm.state, orchestrator.strategy)
        sm.state = crud_module_args({"state": sm.state})["state"]
        sm.manage_state()
        assert sm.output.format()["changed"] is not repeat
        assert orchestrator.query_count == 1
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        if not repeat:
            payload = orchestrator._create_or_update_payload(sm.sent.get("N"))
            assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is True
            assert "igmpVersion" not in payload["l3Data"]["fabricData"]
            if strategy_cls is ChildNetworkStrategy:
                assert payload["l2Data"]["rtAuto"] is True
            inventory = [deepcopy(payload)]
            inventory[0]["l3Data"]["fabricData"]["igmpVersion"] = 2
        else:
            assert sm.before.get("N").l3_data.fabric_data.igmp_version == 2


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "prerequisite,dependent,value,wire_flag,wire_dependent",
    [
        ("trm_enable", "igmp_version", 3, "ipv4Trm", "igmpVersion"),
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON", "netflow", "l2NetflowMonitor"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON", "netflow", "l3NetflowMonitor"),
    ],
)
def test_standalone_sparse_feature_dependency_inherits_enabled_state_and_rejects_disabled_noop(
    check_mode, prerequisite, dependent, value, wire_flag, wire_dependent, inactive_trm_network_readback, child_network_feature_fabric_data
):
    inventory = [inactive_trm_network_readback]
    inventory[0]["l3Data"]["fabricData"][wire_flag] = True
    config = [{"network_name": "N", dependent: value}]
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, inventory, check_mode)
        orchestrator.strategy.fabric_data.update(child_network_feature_fabric_data)
        coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
        coordinator._preflight_fabric_features(sm, {"state": "merged", "config": parsed}, orchestrator.strategy)
        sm.manage_state()
        assert sm.output.format()["changed"] is not repeat
        assert orchestrator.query_count == 1
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        inventory = deepcopy(inventory)
        inventory[0]["l3Data"]["fabricData"][wire_dependent] = value

    inventory[0]["l3Data"]["fabricData"][wire_flag] = False
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, inventory, check_mode)
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    with pytest.raises(NDStateMachineError, match=f"{prerequisite}=true"):
        coordinator._preflight_fabric_features(sm, {"state": "merged", "config": parsed}, orchestrator.strategy)
    assert orchestrator.query_count == 1
    assert orchestrator.written_payloads == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "options,interface_options,fields",
    [
        ({"attachment_options": {"svi_enabled": False}}, {}, ("attach[0].attachment_options",)),
        ({"attachment_options": {}}, {}, ("attach[0].attachment_options",)),
        ({}, {"interface_group_name": "HOSTS"}, ("attach[0].interfaces[0].interface_group_name",)),
        ({}, {"mapping_type": "none"}, ("attach[0].interfaces[0].mapping_type",)),
        ({}, {"mapping_type": "single", "customer_vlan": 100}, ("attach[0].interfaces[0].mapping_type", "attach[0].interfaces[0].customer_vlan")),
    ],
)
def test_external_network_attachment_rejects_unsupported_options_before_planning(state, check_mode, options, interface_options, fields):
    attachment = {"ip_address": "192.0.2.10", "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/1", **interface_options}], **options}
    config = _validated_network_config([{"network_name": "EXTERNAL_NET", "attach": [attachment]}])
    module = _Module({"state": state, "config": config, "output_level": "normal"})
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="external", fabric_data={"managementType": "externalConnectivity"})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)

    with patch.object(coordinator, "_run_state_machine_with_attachments") as run:
        with pytest.raises(AssertionError, match="External Connectivity Network attachments do not support") as exc:
            coordinator._handle_standalone_workflow(module.params, strategy.fabric_type)

    assert all(field in exc.value.args[0]["msg"] for field in fields)
    run.assert_not_called()


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_external_network_attachment_keeps_native_vlan_and_freeform_config(state):
    attachment = {
        "ip_address": "192.0.2.10",
        "vlan_id": 2984,
        "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/1", "native_vlan": True}],
        "freeform_config": "description EXTERNAL_NET",
    }
    config = _validated_network_config([{"network_name": "EXTERNAL_NET", "attach": [attachment]}])
    module = _Module({"state": state, "config": config, "output_level": "normal"})
    strategy = StandaloneNetworkStrategy(fabric_name="external", fabric_data={"managementType": "externalConnectivity"})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(config, strategy.config_model_cls, state)

    manager = NetworkAttachmentManager(coordinator)
    with patch.object(manager, "resolve_switch_ids", return_value={"192.0.2.10": "SW1"}):
        payload = manager.desired_attachment_map({"config": parsed}, strategy)[("EXTERNAL_NET", "SW1")]

    assert payload == {
        "networkName": "EXTERNAL_NET",
        "switchId": "SW1",
        "vlanId": 2984,
        "interfaces": [{"mode": "trunk", "interfaceRange": "Ethernet1/1", "nativeVlan": True}],
        "extraConfig": "description EXTERNAL_NET",
        "attach": True,
    }


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_network_three_field_definition_defaults_to_layer2(state, check_mode):
    entry = {"network_name": "EXTERNAL_NET", "vlan_id": 2984, "vlan_name": "EXTERNAL_VLAN"}
    strategy = StandaloneNetworkStrategy(fabric_name="external", fabric_data={"managementType": "externalConnectivity"})
    module = _Module({"state": state, "config": [entry], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": state}), strategy=strategy, inventory=[])
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
    if state == "merged":
        coordinator._resolve_proposed_networks(sm, parsed, state, strategy)
    sm.manage_state()

    payload = orchestrator._create_or_update_payload(sm.sent.get("EXTERNAL_NET"))
    assert payload["networkType"] == "externalConnectivity"
    assert sm.sent.get("EXTERNAL_NET").network_mode == "layer2"
    assert payload["vrfName"] == "NA"
    assert payload["vlanId"] == 2984
    assert payload["l2Data"]["vlanName"] == "EXTERNAL_VLAN"
    assert "networkId" not in payload
    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_ui_definition_converges_against_controller_readback(state, check_mode):
    config = [{"network_name": "n", "vlan_id": 2454, "vlan_name": "AK_VLANEXT"}]
    inventory = []
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
            config, inventory, check_mode, network_type="externalConnectivity", state=state
        )
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()

        assert sm.output.format()["changed"] is not repeat
        assert len(orchestrator.written_payloads) == (0 if check_mode or repeat else 1)
        assert orchestrator.query_count == 1
        if not repeat:
            payload = orchestrator._create_or_update_payload(sm.sent.get("n"))
            assert payload == {
                "fabricName": "fab1",
                "networkName": "n",
                "networkType": "externalConnectivity",
                "vlanId": 2454,
                "vrfName": "NA",
                "l2Data": {"vlanName": "AK_VLANEXT"},
            }
            inventory = [{**payload, "networkMode": "layer2", "networkId": 30000, "displayName": "n", "networkStatus": "notApplicable"}]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_vlan_name_update_preserves_controller_identity_and_converges(state, check_mode):
    entry = {"network_name": "EXTERNAL_NET", "vlan_name": "UPDATED", "vlan_id": 2454}
    if state == "merged":
        entry.pop("vlan_id")
    existing = {
        "fabricName": "fab1",
        "networkName": "EXTERNAL_NET",
        "networkType": "externalConnectivity",
        "networkMode": "layer2",
        "vrfName": "NA",
        "networkId": 30000,
        "displayName": "EXTERNAL_NET",
        "vlanId": 2454,
        "l2Data": {"vlanName": "OLD"},
    }
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [entry],
        [existing],
        check_mode,
        network_type="externalConnectivity",
        state=state,
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    payload = orchestrator._create_or_update_payload(sm.sent.get("EXTERNAL_NET"))
    assert payload["vrfName"] == "NA"
    assert payload["l2Data"] == {"vlanName": "UPDATED"}
    assert "l3Data" not in payload
    assert "vlanNetworkType" not in payload
    assert payload["vlanId"] == 2454
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    assert orchestrator.query_count == 1

    readback = {**existing, "l2Data": {"vlanName": "UPDATED"}}
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [entry],
        [readback],
        check_mode,
        network_type="externalConnectivity",
        state=state,
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    assert sm.output.format()["changed"] is False
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_external_create_requires_vlan_before_any_write(state, check_mode):
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "n", "vlan_name": "VLAN"}], [], check_mode, network_type="externalConnectivity", state=state
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    with pytest.raises(NDStateMachineError, match="vlan_id is required when creating External Networks"):
        sm.manage_state()
    assert not orchestrator.written_payloads
    assert orchestrator.query_count == 1


def test_external_network_three_field_repeat_is_idempotent():
    entry = {"network_name": "EXTERNAL_NET", "vlan_id": 2984, "vlan_name": "EXTERNAL_VLAN"}
    inventory = [
        {
            "fabricName": "fab1",
            "networkName": "EXTERNAL_NET",
            "networkType": "externalConnectivity",
            "networkMode": "layer2",
            "networkId": 30001,
            "vlanId": 2984,
            "vrfName": "NA",
            "l2Data": {"vlanName": "EXTERNAL_VLAN"},
        }
    ]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], inventory, False, network_type="externalConnectivity")
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    sm.manage_state()

    assert sm.output.format()["changed"] is False
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("update", [{"vlan_name": "NEW_NAME"}, {"mtu": 9100}, {"arp_suppression": False}])
def test_sparse_primary_update_keeps_existing_mode_through_real_state_machine(check_mode, strategy_cls, network_mode, update):
    inventory = [
        {
            "fabricName": "fab1",
            "networkName": "PRIMARY",
            "networkType": "vxlanIbgp",
            "networkMode": network_mode,
            "vlanNetworkType": "privatePrimary",
            "vrfName": "T",
            "networkId": 30001,
            "l2Data": {"vlanName": "OLD_NAME"},
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9000, "arpSuppression": True},
        }
    ]
    config = [{"network_name": "PRIMARY", "vlan_network_type": "primary", **update}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(config, inventory, check_mode, strategy_cls)
    assert "network_mode" not in parsed[0]
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert sm.before.get("PRIMARY").network_mode == network_mode
    sm.manage_state()
    payload = orchestrator._create_or_update_payload(sm.sent.get("PRIMARY"))
    assert payload["networkMode"] == network_mode
    assert payload["vrfName"] == "T"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    if "mtu" in update:
        assert payload["l3Data"]["mtu"] == update["mtu"]
    if "arp_suppression" in update:
        assert payload["l3Data"]["arpSuppression"] is False
    if "vlan_name" in update:
        assert payload["l2Data"]["vlanName"] == "NEW_NAME"
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    assert orchestrator.query_count == 1
    repeat = orchestrator.model_class.from_response(payload)
    if strategy_cls is StandaloneNetworkStrategy:
        assert repeat.get_diff(sm.proposed.get("PRIMARY"), exclude_unset=True)


def test_sparse_l2_primary_rename_preserves_layer2_without_l3_defaults():
    inventory = [
        {
            "networkName": "PRIMARY",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "vlanNetworkType": "privatePrimary",
            "vrfName": "NA",
            "l2Data": {"vlanName": "OLD_NAME"},
        }
    ]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "PRIMARY", "vlan_network_type": "primary", "vlan_name": "NEW_NAME"}], inventory, False
    )
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    sm.manage_state()
    assert orchestrator.written_payloads[0]["networkMode"] == "layer2"
    assert orchestrator.written_payloads[0]["l2Data"]["vlanName"] == "NEW_NAME"
    assert "l3Data" not in orchestrator.written_payloads[0]
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("update", [{"gateway_ipv4_address": "192.0.2.9/24"}, {"mtu": 9216}, {"arp_suppression": False}])
def test_sparse_primary_l3_fields_on_existing_l2_fail_before_writes(check_mode, update):
    inventory = [{"networkName": "PRIMARY", "networkType": "vxlanIbgp", "networkMode": "layer2", "vlanNetworkType": "privatePrimary", "vrfName": "NA"}]
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "PRIMARY", "vlan_network_type": "primary", **update}], inventory, check_mode
    )
    with pytest.raises(ValueError, match="layer2 networks do not support L3 properties"):
        coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert orchestrator.written_payloads == []
    assert orchestrator.query_count == 1
    assert sm.before.get("PRIMARY").network_mode == "layer2"


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("with_vrf", [False, True])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
def test_new_primary_mtu_intent_resolves_to_l3_or_fails_before_create(check_mode, with_vrf, state, strategy_cls):
    config = {"network_name": "PRIMARY", "vlan_network_type": "primary", "network_id": 30001, "mtu": 9000}
    if with_vrf:
        config["vrf_name"] = "T"
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([config], [], check_mode, strategy_cls, state=state)
    if not with_vrf:
        with pytest.raises(ValueError, match="vrf_name is required"):
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        assert orchestrator.written_payloads == []
    else:
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.state = crud_module_args({"state": state})["state"]
        sm.manage_state()
        payload = orchestrator._create_or_update_payload(sm.sent.get("PRIMARY"))
        assert payload["networkMode"] == "layer3"
        assert payload["vrfName"] == "T"
        assert payload["l3Data"]["mtu"] == 9000
        assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("field,value", [("gateway_ipv4_address", "192.0.2.1/24"), ("mtu", 9216), ("arp_suppression", False)])
def test_explicit_l2_primary_rejects_l3_fields_in_all_write_states(state, field, value):
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=_orchestrator().strategy)
    with pytest.raises(AssertionError, match="layer2 networks do not support L3 properties"):
        coordinator._parse_config(
            _validated_network_config([{"network_name": "PRIMARY", "vlan_network_type": "primary", "network_mode": "layer2", field: value}]),
            coordinator.strategy.config_model_cls,
            state,
        )


@pytest.mark.parametrize("state", ["deleted", "gathered"])
@pytest.mark.parametrize("network_mode", [None, "layer2", "layer3", "layer2WithVrf"])
def test_primary_read_delete_selectors_do_not_require_create_layer_bindings(state, network_mode):
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=_orchestrator().strategy)
    entry = {"network_name": "PRIMARY", "vlan_network_type": "primary", "network_id": 30001, "gateway_ipv4_address": "192.0.2.1/24"}
    if network_mode is not None:
        entry["network_mode"] = network_mode
    parsed = coordinator._parse_config(_validated_network_config([entry]), coordinator.strategy.config_model_cls, state)
    assert parsed[0]["network_id"] == 30001
    assert parsed[0].get("network_mode") == network_mode


def test_network_definition_intent_fields_are_shared_with_orchestrator():
    assert NDNetworkOrchestrator.definition_intent_fields is NETWORK_DEFINITION_INTENT_FIELDS


def test_parent_child_only_config_defers_omitted_layer():
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = _mcfg_parent_orchestrator().strategy
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)

    parsed = coordinator._parse_config(
        [
            {
                "network_name": "BLUE_NET",
                "child_fabric_config": [
                    {
                        "fabric_name": "child1",
                        "multicast_group_address": "239.1.1.10",
                    }
                ],
            }
        ],
        strategy.config_model_cls,
        "merged",
    )

    assert parsed == [
        {
            "network_name": "BLUE_NET",
            "child_fabric_config": [
                {
                    "fabric_name": "child1",
                    "multicast_group_address": "239.1.1.10",
                }
            ],
        }
    ]


def test_mcfg_parent_workflow_validates_but_skips_child_network_crud():
    class Module:
        check_mode = False
        params = {"output_level": "normal"}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    strategy = MulticlusterParentNetworkStrategy(
        fabric_name="MCFG_FAB",
        fabric_data={
            "managementType": "vxlan",
            "members": [{"fabricName": "child1", "fabricState": "member", "clusterName": "cluster1"}],
        },
    )
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=strategy)
    parent_args_seen = {}

    def run_parent(module_args, strategy=None, defer_deploy=False):
        parent_args_seen.update(module_args)
        return {"changed": True, "failed": False, "before": [], "after": [], "diff": []}

    def run_child(_child_task):
        raise AssertionError("MCFG Network parent workflow should not run child CRUD tasks")

    object.__setattr__(coordinator, "_run_state_machine_with_attachments", run_parent)
    object.__setattr__(coordinator, "_run_child_task", run_child)

    result = coordinator._handle_parent_workflow(
        {
            "fabric_name": "MCFG_FAB",
            "state": "merged",
            "config": [
                {
                    "network_name": "BLUE_NET",
                    "network_mode": "layer2",
                    "child_fabric_config": [{"fabric_name": "child1"}],
                }
            ],
        },
        "multicluster_parent",
    )

    assert result["changed"] is True
    assert result["workflow"] == "Multicluster Parent without Child Fabric Processing"
    assert parent_args_seen["config"][0]["network_name"] == "BLUE_NET"
    assert "child_fabric_config" not in parent_args_seen["config"][0]


def test_child_task_exception_returns_structured_network_failure():
    class Module:
        params = {"output_level": "debug"}
        _verbosity = 3

    class ChildStrategy:
        fabric_type = "multicluster_child"

    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=_mcfg_parent_orchestrator().strategy)

    def raise_child(*_args, **_kwargs):
        raise RuntimeError("child network route failed")

    object.__setattr__(coordinator, "_run_state_machine", raise_child)
    child_result = coordinator._run_child_task(
        {
            "module_args": {"config": [{"network_name": "BLUE_NET"}]},
            "strategy": ChildStrategy(),
        }
    )
    child_result["child_fabric"] = "nac-msd-fabric2"

    result = coordinator._build_structured_result(
        {"changed": True, "failed": False, "before": [], "after": [], "diff": []},
        [child_result],
        "MCFG_FAB",
        "multicluster_parent",
        "multicluster",
    )

    assert result["changed"] is True
    assert result["failed"] is True
    assert result["output_level"] == "debug"
    assert "nac-msd-fabric2" in result["msg"]
    child = result["child_fabrics"][0]
    assert child["fabric_name"] == "nac-msd-fabric2"
    assert child["fabric_type"] == "multicluster_child"
    assert child["failed"] is True
    assert child["msg"] == "child network route failed"
    assert child["exception"] == "RuntimeError"
    assert child["proposed"] == [{"network_name": "BLUE_NET"}]
    assert child["workflow_trace"][-1]["event"] == "child_task_error"
    assert child["workflow_trace"][-1]["exception"] == "RuntimeError"


@pytest.mark.parametrize("output_level", ["normal", "info", "debug"])
@pytest.mark.parametrize("with_child", [False, True])
def test_network_parent_result_keeps_top_level_output_level(output_level, with_child):
    coordinator = NetworkWorkflowCoordinator.__new__(NetworkWorkflowCoordinator)
    parent_result = {"changed": False, "failed": False, "output_level": output_level, "before": [], "after": []}
    child_results = [{"child_fabric": "CHILD", "changed": False, "failed": False, "output_level": output_level}] if with_child else []

    result = coordinator._build_structured_result(parent_result, child_results, "PARENT", "multisite_parent", "multisite")

    assert result["output_level"] == output_level
    if with_child:
        assert result["parent_fabric"]["output_level"] == output_level
        assert result["child_fabrics"][0]["output_level"] == output_level


def test_argument_spec_leaves_definition_defaults_to_models():
    spec = network_module_argument_spec()

    for field in ("mtu", "arp_suppression", "netflow_enable"):
        assert "default" not in spec[field]
    assert "mtu_l3intf" not in spec
    assert "arp_suppress" not in spec
    assert "default" not in spec["trm_enable"]
    assert "default" not in spec["ipv6_trm"]
    assert "enable_ir" not in spec
    assert "rt_auto" not in spec
    assert "default" not in spec["route_target_both"]
    assert "route_target_both" not in spec["child_fabric_config"]["options"]
    assert spec["dhcp_servers"]["options"]["server_address"]["required"] is True


@pytest.mark.parametrize(
    "field,value",
    [
        ("x_connect", False),
        ("multicast_group_address", "239.1.1.53"),
        ("dhcp_servers", [{"server_address": "192.0.2.10", "server_vrf": "management"}]),
        ("loopback_id", 101),
        ("trm_enable", True),
        ("igmp_version", 3),
        ("ipv6_trm", True),
        ("netflow_enable", False),
        ("vlan_netflow_monitor", "VLAN_MON"),
        ("interface_netflow_monitor", "INT_MON"),
        ("gateway_on_border", False),
    ],
)
def test_network_msd_child_only_options_remain_in_module_union(field, value):
    parent_spec = network_parent_argument_spec()
    module_spec = network_module_argument_spec()
    standalone_spec = network_base_argument_spec()
    mcfg_spec = MulticlusterParentNetworkStrategy(fabric_name="MCFG_P", fabric_data={}).get_argument_spec()

    assert field not in parent_spec
    assert field in parent_spec["child_fabric_config"]["options"]
    assert field in module_spec
    assert field in standalone_spec
    assert field not in mcfg_spec

    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": module_spec}})
    accepted = validator.validate({"config": [{"network_name": "N", field: value}]})
    assert not accepted.error_messages
    assert accepted.validated_parameters["config"][0][field] == value


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_parent_network_accepts_omitted_child_options_after_argspec_defaults(state, strategy_cls):
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_module_argument_spec()}})
    accepted = validator.validate({"config": [{"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE"}]})
    assert not accepted.error_messages
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"managementType": "vxlan", "members": []})
    coordinator = NetworkWorkflowCoordinator(module=_Module({"state": state}), strategy=strategy)

    assert coordinator._parse_config(accepted.validated_parameters["config"], NetworkParentConfigModel, state) == [
        {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", "deploy": True}
    ]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("fabric_type", ["multisite_parent", "multicluster_parent"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_parent_trm_input_is_rejected_before_network_write(state, fabric_type, check_mode):
    strategy_cls = MultisiteParentNetworkStrategy if fabric_type == "multisite_parent" else MulticlusterParentNetworkStrategy
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"managementType": "vxlanIbgp", "members": []})
    module = _Module(
        {
            "fabric_name": "PARENT",
            "state": state,
            "config": [{"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", "trm_enable": True, "igmp_version": 3, "ipv6_trm": False}],
        }
    )
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": network_module_argument_spec()}})
    accepted = validator.validate({"config": module.params["config"]})
    assert not accepted.error_messages
    module.params["config"] = accepted.validated_parameters["config"]
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    received = []

    def record_parent_config(args, **_kwargs):
        received.extend(args["config"])
        return {"changed": False}

    coordinator._run_state_machine_with_attachments = record_parent_config

    with pytest.raises(AssertionError, match="must be set under child_fabric_config"):
        coordinator._handle_parent_workflow(dict(module.params), fabric_type)

    assert not received


@pytest.mark.parametrize("fabric_type", ["multisite_parent", "multicluster_parent"])
def test_parent_trm_only_merged_entry_is_rejected_before_layer_inference(fabric_type):
    strategy_cls = MultisiteParentNetworkStrategy if fabric_type == "multisite_parent" else MulticlusterParentNetworkStrategy
    strategy = strategy_cls(fabric_name="PARENT", fabric_data={"managementType": "vxlanIbgp", "members": []})
    coordinator = NetworkWorkflowCoordinator(_Module({"state": "merged", "config": []}), strategy)

    with pytest.raises(AssertionError, match="must be set under child_fabric_config"):
        coordinator._parse_config(
            [{"network_name": "N", "trm_enable": True, "igmp_version": 3, "ipv6_trm": False}],
            NetworkParentConfigModel,
            "merged",
        )


def test_parent_gathered_output_omits_child_only_trm_options():
    module = _Module({"fabric_name": "msd_p", "state": "gathered", "config": []})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=_ParentStrategy())
    coordinator._run_state_machine_with_attachments = lambda *_args, **_kwargs: {
        "changed": False,
        "gathered": [{"network_name": "N", "arp_suppression": True, "trm_enable": False, "ipv6_trm": False, "igmp_version": 3}],
    }

    result = coordinator._handle_parent_workflow(dict(module.params), "multisite_parent")

    assert result["gathered"] == [{"network_name": "N", "arp_suppression": True}]


def test_network_query_all_scopes_targeted_state_reads_with_batch_filter():
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend(
            {
                "state": "replaced",
                "config": [
                    {"network_name": "BLUE_NET"},
                    {"network_name": "GREEN_NET"},
                    {"network_name": "BLUE_NET"},
                ],
                "check_mode": False,
            }
        ),
        strategy=strategy,
    )
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        return {
            "networks": [
                {"networkName": "BLUE_NET"},
                {"networkName": "GREEN_NET"},
            ]
        }

    object.__setattr__(orchestrator, "_request", request)

    assert orchestrator.query_all() == [
        {"networkName": "BLUE_NET", "fabricName": "fab1"},
        {"networkName": "GREEN_NET", "fabricName": "fab1"},
    ]
    assert requested_paths == [
        "/api/v1/manage/fabrics/fab1/networks?max=10000&filter=%28BLUE_NET%20OR%20GREEN_NET%29",
    ]


def test_network_filter_builders_return_raw_expressions_for_endpoint_encoding():
    names = ["GREEN/NET", "BLUE NET&50%"]

    assert network_name_filter(names) == "(networkName:BLUE NET&50% OR networkName:GREEN/NET)"
    assert NDNetworkOrchestrator._network_name_filter(names) == "(networkName:BLUE NET&50% OR networkName:GREEN/NET)"
    assert NDNetworkOrchestrator._network_names_unfielded_filter(names) == "(BLUE NET&50% OR GREEN/NET)"


def test_network_query_all_encodes_reserved_filter_characters_once():
    network_name = "BLUE NET&50%"
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend(
            {
                "state": "replaced",
                "config": [{"network_name": network_name}],
                "check_mode": False,
            }
        ),
        strategy=strategy,
    )
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        return {"networks": [{"networkName": network_name}]}

    object.__setattr__(orchestrator, "_request", request)

    assert orchestrator.query_all() == [{"networkName": network_name, "fabricName": "fab1"}]
    assert requested_paths == [
        "/api/v1/manage/fabrics/fab1/networks?filter=networkName%3ABLUE%20NET%2650%25",
    ]


def test_network_query_all_scoped_falls_back_to_unfiltered_when_batch_query_fails():
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend(
            {
                "state": "replaced",
                "config": [
                    {"network_name": "BLUE_NET"},
                    {"network_name": "GREEN_NET"},
                ],
                "check_mode": False,
            }
        ),
        strategy=strategy,
    )
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        if len(requested_paths) == 1:
            raise RuntimeError("batch filter rejected")
        return {
            "networks": [
                {"networkName": "BLUE_NET"},
                {"networkName": "GREEN_NET"},
            ]
        }

    object.__setattr__(orchestrator, "_request", request)

    assert orchestrator.query_all() == [
        {"networkName": "BLUE_NET", "fabricName": "fab1"},
        {"networkName": "GREEN_NET", "fabricName": "fab1"},
    ]
    assert requested_paths == [
        "/api/v1/manage/fabrics/fab1/networks?max=10000&filter=%28BLUE_NET%20OR%20GREEN_NET%29",
        "/api/v1/manage/fabrics/fab1/networks?offset=0&max=10000",
    ]


def test_network_query_all_scoped_filters_unfielded_batch_query_locally():
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend(
            {
                "state": "merged",
                "config": [
                    {"network_name": "BLUE_NET"},
                    {"network_name": "GREEN_NET"},
                ],
                "check_mode": False,
            }
        ),
        strategy=strategy,
    )
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        return {
            "networks": [
                {"networkName": "BLUE_NET"},
                {"networkName": "GREEN_NET"},
                {"networkName": "OTHER_NET"},
            ]
        }

    object.__setattr__(orchestrator, "_request", request)

    assert orchestrator.query_all() == [
        {"networkName": "BLUE_NET", "fabricName": "fab1"},
        {"networkName": "GREEN_NET", "fabricName": "fab1"},
    ]
    assert requested_paths == [
        "/api/v1/manage/fabrics/fab1/networks?max=10000&filter=%28BLUE_NET%20OR%20GREEN_NET%29",
    ]


def test_network_query_all_uses_unfiltered_read_at_scoped_threshold():
    strategy = StandaloneNetworkStrategy(
        fabric_name="fab1",
        fabric_data={"managementType": "vxlanIbgp"},
    )
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend(
            {
                "state": "merged",
                "config": [{"network_name": f"NET_{index}"} for index in range(5)],
                "check_mode": False,
            }
        ),
        strategy=strategy,
    )
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        return {"networks": [{"networkName": "NET_0"}]}

    object.__setattr__(orchestrator, "_request", request)

    assert orchestrator.query_all() == [{"networkName": "NET_0", "fabricName": "fab1"}]
    assert requested_paths == ["/api/v1/manage/fabrics/fab1/networks?offset=0&max=10000"]


def test_network_query_all_unfiltered_reads_500_networks_with_explicit_page_size():
    orchestrator = _orchestrator()
    requested_paths = []
    networks = [{"networkName": f"NET_{index:03d}"} for index in range(500)]

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        return {
            "networks": networks,
            "metadata": {
                "counts": {
                    "total": 500,
                    "remaining": 0,
                }
            },
        }

    object.__setattr__(orchestrator, "_request", request)

    result = orchestrator.query_all()

    assert len(result) == 500
    assert result[0]["networkName"] == "NET_000"
    assert result[-1]["networkName"] == "NET_499"
    assert requested_paths == ["/api/v1/manage/fabrics/fab1/networks?offset=0&max=10000"]


@pytest.mark.parametrize("metadata_key,requested_page_size", [("metadata", 200), ("meta", 10000)])
def test_network_query_all_unfiltered_walks_paginated_results(metadata_key, requested_page_size):
    orchestrator = _orchestrator()
    original_page_size = NDNetworkOrchestrator.unfiltered_query_page_size
    NDNetworkOrchestrator.unfiltered_query_page_size = requested_page_size
    requested_paths = []

    def request(**kwargs):
        requested_paths.append(kwargs["path"])
        if "offset=0" in kwargs["path"]:
            return {
                "networks": [{"networkName": f"NET_{index:03d}"} for index in range(200)],
                metadata_key: {"counts": {"total": 500, "remaining": 300}},
            }
        if "offset=200" in kwargs["path"]:
            return {
                "networks": [{"networkName": f"NET_{index:03d}"} for index in range(200, 400)],
                metadata_key: {"counts": {"total": 500, "remaining": 100}},
            }
        return {
            "networks": [{"networkName": f"NET_{index:03d}"} for index in range(400, 500)],
            metadata_key: {"counts": {"total": 500, "remaining": 0}},
        }

    object.__setattr__(orchestrator, "_request", request)

    try:
        result = orchestrator.query_all()
    finally:
        NDNetworkOrchestrator.unfiltered_query_page_size = original_page_size

    assert len(result) == 500
    assert requested_paths == [
        f"/api/v1/manage/fabrics/fab1/networks?offset=0&max={requested_page_size}",
        f"/api/v1/manage/fabrics/fab1/networks?offset=200&max={requested_page_size}",
        f"/api/v1/manage/fabrics/fab1/networks?offset=400&max={requested_page_size}",
    ]


def test_attachment_shape_rejects_ports_and_defaults_missing_interfaces():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "ATTACH_SHAPE",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [
                        {
                            "mode": "access",
                            "interface_range": "Ethernet1/1",
                        }
                    ],
                    "deploy": False,
                }
            ],
        }
    )
    attach = model.to_config()["attach"][0]

    assert attach["deploy"] is False
    assert attach["interfaces"][0]["interface_range"] == "Ethernet1/1"

    omitted = NetworkConfigModel.from_config(
        {
            "network_name": "ATTACH_NO_INTERFACES",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                }
            ],
        }
    )

    assert "interfaces" not in omitted.to_config()["attach"][0]

    with pytest.raises(ValueError, match="ports"):
        NetworkConfigModel.from_config(
            {
                "network_name": "ATTACH_PORTS",
                "network_mode": "layer2",
                "attach": [
                    {
                        "ip_address": "10.1.1.11",
                        "ports": ["Ethernet1/1"],
                    }
                ],
            }
        )

    with pytest.raises(ValueError, match="mode"):
        NetworkConfigModel.from_config(
            {
                "network_name": "MISSING_MODE",
                "network_mode": "layer2",
                "attach": [
                    {
                        "ip_address": "10.1.1.11",
                        "interfaces": [{"interface_range": "Ethernet1/1"}],
                    }
                ],
            }
        )

    with pytest.raises(ValueError, match="interface_range|interfaceRange"):
        NetworkConfigModel.from_config(
            {
                "network_name": "MISSING_RANGE",
                "network_mode": "layer2",
                "attach": [
                    {
                        "ip_address": "10.1.1.11",
                        "interfaces": [{"mode": "access"}],
                    }
                ],
            }
        )


def test_attachment_options_replace_instance_values():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "ATTACH_OPTIONS",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [
                        {
                            "mode": "access",
                            "interface_range": "Ethernet1/1",
                        }
                    ],
                    "attachment_options": {
                        "svi_enabled": True,
                        "dpu_secure": False,
                        "switch_route_target_import": ["65000:100"],
                    },
                    "freeform_config": "interface Ethernet1/1\n  description attached by test",
                }
            ],
        }
    )
    config = model.to_config()

    assert config["attach"][0]["attachment_options"] == {
        "dpu_secure": False,
        "svi_enabled": True,
        "switch_route_target_import": ["65000:100"],
    }

    orchestrator = _orchestrator()
    manager = NetworkAttachmentManager(coordinator=None)
    module_args = {"config": [config]}
    manager.resolve_switch_ids = lambda *_args: {"10.1.1.11": "FDO123"}
    desired = manager.desired_attachment_map(module_args, orchestrator.strategy)

    assert desired[("ATTACH_OPTIONS", "FDO123")]["instanceValues"] == {
        "dpuSecure": False,
        "sviEnabled": True,
        "switchRouteTargetImport": ["65000:100"],
    }
    assert desired[("ATTACH_OPTIONS", "FDO123")]["extraConfig"] == "interface Ethernet1/1\n  description attached by test"


def test_attachment_options_do_not_emit_dpu_secure_default():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "ATTACH_OPTIONS",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [
                        {
                            "mode": "access",
                            "interface_range": "Ethernet1/1",
                        }
                    ],
                    "attachment_options": {
                        "svi_enabled": True,
                    },
                }
            ],
        }
    )
    orchestrator = _orchestrator()
    manager = NetworkAttachmentManager(coordinator=None)
    module_args = {"config": [model.to_config()]}
    manager.resolve_switch_ids = lambda *_args: {"10.1.1.11": "FDO123"}
    desired = manager.desired_attachment_map(module_args, orchestrator.strategy)

    assert desired[("ATTACH_OPTIONS", "FDO123")]["instanceValues"] == {
        "sviEnabled": True,
    }


def test_empty_attachment_interfaces_are_preserved_in_payload():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "EMPTY_ATTACH",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [],
                }
            ],
        }
    )
    manager = NetworkAttachmentManager(coordinator=None)
    manager.resolve_switch_ids = lambda *_args: {"10.1.1.11": "FDO123"}

    desired = manager.desired_attachment_map({"config": [model.to_config()]}, _orchestrator().strategy)

    assert desired[("EMPTY_ATTACH", "FDO123")]["interfaces"] == []


def test_attachment_interface_modes_remain_canonical_until_controller_payload():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "PVLAN_SECONDARY",
            "network_mode": "layer2",
            "vlan_network_type": "community",
            "primary_network_id": 30000,
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [
                        {
                            "mode": "pvlan_host",
                            "interface_range": "Ethernet1/1",
                        },
                        {
                            "mode": "trunk_secondary",
                            "interface_range": "Ethernet1/2",
                        },
                    ],
                }
            ],
        }
    )
    manager = NetworkAttachmentManager(coordinator=None)
    manager.resolve_switch_ids = lambda *_args: {"10.1.1.11": "FDO123"}

    desired = manager.desired_attachment_map({"config": [model.to_config()]}, _orchestrator().strategy)
    interfaces = desired[("PVLAN_SECONDARY", "FDO123")]["interfaces"]

    assert interfaces == [
        {"mode": "pvlan_host", "interfaceRange": "Ethernet1/1"},
        {"mode": "trunk_secondary", "interfaceRange": "Ethernet1/2"},
    ]


def test_attachment_interface_modes_map_to_controller_version_payloads():
    payloads = [
        {
            "networkName": "PVLAN_SECONDARY",
            "switchId": "FDO123",
            "attach": True,
            "interfaces": [
                {"mode": "pvlan_host", "interfaceRange": "Ethernet1/1"},
                {"mode": "trunk_secondary", "interfaceRange": "Ethernet1/2"},
                {"mode": "dot1q_tunnel", "interfaceRange": "Ethernet1/3"},
                {"mode": "trunk_promiscuous", "interfaceRange": "Ethernet1/4"},
            ],
        }
    ]

    nd42_payload = NetworkAttachmentManager._payloads_for_controller(payloads, "4.2.1.10")
    nd43_payload = NetworkAttachmentManager._payloads_for_controller(payloads, "4.3.1.10")

    assert [item["mode"] for item in nd42_payload[0]["interfaces"]] == ["host", "trunkSecondary", "dot1qTunnel", "trunkPromiscuous"]
    assert [item["mode"] for item in nd43_payload[0]["interfaces"]] == ["pvlanHost", "trunkSecondary", "dot1qTunnel", "trunkPromiscuous"]
    assert payloads[0]["interfaces"][0]["mode"] == "pvlan_host"


def test_planned_attach_payloads_treat_pvlan_host_api_spellings_as_idempotent():
    current_nd42 = {
        ("PVLAN_SECONDARY", "FDO123"): {
            "networkName": "PVLAN_SECONDARY",
            "switchId": "FDO123",
            "attach": True,
            "interfaces": [
                {
                    "mode": "host",
                    "interfaceRange": "Ethernet1/1",
                }
            ],
        }
    }
    current_nd43 = {
        ("PVLAN_SECONDARY", "FDO123"): {
            "networkName": "PVLAN_SECONDARY",
            "switchId": "FDO123",
            "attach": True,
            "interfaces": [
                {
                    "mode": "pvlanHost",
                    "interfaceRange": "Ethernet1/1",
                }
            ],
        }
    }
    desired = {
        ("PVLAN_SECONDARY", "FDO123"): {
            "networkName": "PVLAN_SECONDARY",
            "switchId": "FDO123",
            "attach": True,
            "interfaces": [
                {
                    "mode": "pvlan_host",
                    "interfaceRange": "Ethernet1/1",
                }
            ],
        }
    }

    assert NetworkAttachmentManager.planned_attach_payloads(current_nd42, desired) == []
    assert NetworkAttachmentManager.planned_attach_payloads(current_nd43, desired) == []


def test_attachment_config_rejects_camelcase_aliases():
    with pytest.raises(ValueError, match="ipAddress|interfaceRange|sviEnabled|Extra inputs"):
        NetworkConfigModel.from_config(
            {
                "network_name": "ATTACH_ALIAS_REJECT",
                "network_mode": "layer2",
                "attach": [
                    {
                        "ipAddress": "10.1.1.11",
                        "interfaces": [
                            {
                                "mode": "access",
                                "interfaceRange": "Ethernet1/1",
                            }
                        ],
                        "attachmentOptions": {
                            "sviEnabled": True,
                        },
                        "extra_config": "unsupported",
                    }
                ],
            }
        )


def test_resolve_switch_ids_accepts_fabric_management_ip():
    class Module:
        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    class Coordinator:
        module = Module()

        def _new_network_orchestrator(self, module_args, strategy):
            class Orchestrator:
                def _make_endpoint(self, endpoint_cls):
                    endpoint = endpoint_cls()
                    endpoint.fabric_name = "fab1"
                    return endpoint

                def _request(self, **kwargs):
                    return {
                        "switches": [
                            {
                                "fabricManagementIp": "10.1.1.11",
                                "switchId": "FDO123",
                            }
                        ]
                    }

            return Orchestrator(), {}

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    config = [
        {
            "network_name": "BLUE_NET",
            "attach": [{"ip_address": "10.1.1.11"}],
        }
    ]

    assert manager.resolve_switch_ids({"config": config}, _orchestrator().strategy, config) == {
        "10.1.1.11": "FDO123",
    }


def test_network_attachment_query_walks_paginated_results():
    strategy = _orchestrator().strategy
    responses = [
        {
            "attachments": [{"networkName": "BLUE_NET", "switchId": "SW1"}],
            "meta": {"counts": {"remaining": 1, "total": 2}},
        },
        {
            "attachments": [{"networkName": "BLUE_NET", "switchId": "SW2"}],
            "meta": {"counts": {"remaining": 0, "total": 2}},
        },
    ]
    requests = []

    class Orchestrator:
        def __init__(self):
            self.rest_send = RestSend({"check_mode": True})

        def _make_endpoint(self, endpoint_cls):
            endpoint = endpoint_cls()
            endpoint.fabric_name = strategy.fabric_name
            return endpoint

        def _request(self, **kwargs):
            assert self.rest_send.check_mode is False
            requests.append(kwargs)
            return responses.pop(0)

    orchestrator = Orchestrator()

    class Coordinator:
        def _new_network_orchestrator(self, _module_args, _strategy):
            return orchestrator, {}

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.attachment_query_page_size = 1

    assert manager.current_attachment_details({}, strategy, ["BLUE_NET"]) == [
        {"networkName": "BLUE_NET", "switchId": "SW1"},
        {"networkName": "BLUE_NET", "switchId": "SW2"},
    ]
    assert requests[0]["path"].endswith("/networkAttachments/query?offset=0&max=1&includeAll=true")
    assert requests[1]["path"].endswith("/networkAttachments/query?offset=1&max=1&includeAll=true")
    assert requests[0]["data"] == {"networkNames": ["BLUE_NET"]}
    assert orchestrator.rest_send.check_mode is True


def test_network_attachment_query_restores_check_mode_after_failure():
    strategy = _orchestrator().strategy

    class Orchestrator:
        rest_send = RestSend({"check_mode": True})

        @staticmethod
        def _make_endpoint(endpoint_cls):
            endpoint = endpoint_cls()
            endpoint.fabric_name = strategy.fabric_name
            return endpoint

        def _request(self, **_kwargs):
            assert self.rest_send.check_mode is False
            raise RuntimeError("query failed")

    orchestrator = Orchestrator()

    class Coordinator:
        def _new_network_orchestrator(self, _module_args, _strategy):
            return orchestrator, {}

    with pytest.raises(RuntimeError, match="query failed"):
        NetworkAttachmentManager(Coordinator()).current_attachment_details({}, strategy, ["BLUE_NET"])
    assert orchestrator.rest_send.check_mode is True


def test_network_attachment_query_chunks_large_network_name_sets():
    class RecordingManager(NetworkAttachmentManager):
        def __init__(self):
            super().__init__(coordinator=None)
            self.queried_chunks = []

        def current_attachment_details(self, _module_args, _strategy, network_names=None):
            self.queried_chunks.append(network_names)
            return []

    manager = RecordingManager()
    manager.wait_chunk_size = 2

    assert manager.current_attachment_details_ignore_missing({}, _orchestrator().strategy, [f"net-{index}" for index in range(5)]) == []
    assert manager.queried_chunks == [["net-0", "net-1"], ["net-2", "net-3"], ["net-4"]]


@pytest.mark.parametrize(
    "missing_message",
    [
        "Network(s) [MISSING_NET] not found in fabric",
        "Request failed (400): Bad Request - ND Error 400: Network 'MISSING_NET' doesn't exist in the fabric",
    ],
)
def test_network_attachment_query_missing_network_falls_back_to_unscoped_read(missing_message):
    class RecordingManager(NetworkAttachmentManager):
        def __init__(self):
            super().__init__(coordinator=None)
            self.queried_names = []

        def current_attachment_details(self, _module_args, _strategy, network_names=None):
            self.queried_names.append(network_names)
            if network_names == ["BLUE_NET", "MISSING_NET"]:
                raise RuntimeError(missing_message)
            return [
                {"networkName": "BLUE_NET", "switchId": "SW1"},
                {"networkName": "GREEN_NET", "switchId": "SW2"},
            ]

    manager = RecordingManager()

    assert manager.current_attachment_details_ignore_missing({}, _orchestrator().strategy, ["BLUE_NET", "MISSING_NET"]) == [
        {"networkName": "BLUE_NET", "switchId": "SW1"}
    ]
    assert manager.queried_names == [["BLUE_NET", "MISSING_NET"], None]


@pytest.mark.parametrize("network_names", [["NEW_NET"], ["NEW_NET_1", "NEW_NET_2"]])
def test_network_attachment_query_new_networks_accept_nd43_missing_response(network_names):
    class RecordingManager(NetworkAttachmentManager):
        def __init__(self):
            super().__init__(coordinator=None)
            self.queried_names = []

        def current_attachment_details(self, _module_args, _strategy, network_names=None):
            self.queried_names.append(network_names)
            if network_names:
                details = "; ".join(f"Network '{name}' doesn't exist in the fabric" for name in network_names)
                raise RuntimeError(f"Request failed (400): Bad Request - ND Error 400: {details}")
            return []

    manager = RecordingManager()
    assert manager.current_attachment_details_ignore_missing({}, _orchestrator().strategy, network_names) == []
    assert manager.queried_names == ([network_names] if len(network_names) == 1 else [network_names, None])


@pytest.mark.parametrize(
    "message",
    [
        "Request failed (401): Unauthorized",
        "Request failed (400): ND Error 400: Request validation failed",
        "Switch 'SW1' doesn't exist in the fabric",
        "Network template 'T' doesn't exist in the fabric",
    ],
)
def test_network_attachment_query_other_errors_are_not_suppressed(message):
    class FailingManager(NetworkAttachmentManager):
        def current_attachment_details(self, _module_args, _strategy, network_names=None):
            raise RuntimeError(message)

    with pytest.raises(RuntimeError) as raised:
        FailingManager(coordinator=None).current_attachment_details_ignore_missing({}, _orchestrator().strategy, ["NEW_NET"])
    assert str(raised.value) == message


def test_tor_is_modeled_as_normal_attachment_payload():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "TOR_ATTACH",
            "network_mode": "layer2",
            "attach": [
                {
                    "ip_address": "10.1.1.11",
                    "interfaces": [
                        {
                            "mode": "trunk",
                            "interface_range": "Ethernet1/1",
                        }
                    ],
                },
                {
                    "ip_address": "10.1.1.12",
                    "interfaces": [
                        {
                            "mode": "trunk",
                            "interface_range": "Ethernet1/2",
                        }
                    ],
                },
            ],
        }
    )
    config = model.to_config()

    manager = NetworkAttachmentManager(coordinator=None)
    manager.resolve_switch_ids = lambda *_args: {"10.1.1.11": "LEAF123", "10.1.1.12": "TOR123"}
    desired = manager.desired_attachment_map({"config": [config]}, _orchestrator().strategy)

    assert desired[("TOR_ATTACH", "LEAF123")]["interfaces"] == [
        {
            "mode": "trunk",
            "interfaceRange": "Ethernet1/1",
            "nativeVlan": False,
        }
    ]
    assert desired[("TOR_ATTACH", "TOR123")]["interfaces"] == [
        {
            "mode": "trunk",
            "interfaceRange": "Ethernet1/2",
            "nativeVlan": False,
        }
    ]


def test_network_resource_scope_deploys_by_name_without_item_scope_fields():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer2",
        }
    )

    assert "deploy" in model.to_config()
    assert NetworkConfigModel.model_fields.get("deploy_type") is None
    assert NetworkAttachmentManager.build_deploy_payloads([model.to_config()], {"BLUE_NET": {"FDO123"}}) == [
        {"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}
    ]


def test_transform_l2_network_payload_uses_manage_schema_shape():
    payload = _orchestrator().prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer2",
                "vlan_id": 2301,
                "vlan_name": "BLUE_VLAN",
                "route_target_both": True,
                "multicast_group_address": "239.1.1.2",
            }
        ]
    )[0]

    assert payload["network_name"] == "BLUE_NET"
    assert payload["network_type"] == "vxlanIbgp"
    assert payload["network_mode"] == "layer2"
    assert payload["vrf_name"] == "NA"
    assert payload["l2_data"]["vlanName"] == "BLUE_VLAN"
    assert payload["l2_data"]["rtAuto"] is True
    assert "enableIr" not in payload["l2_data"]["fabricData"]
    assert payload["l2_data"]["fabricData"]["multicastGroup"] == "239.1.1.2"
    assert "l3_data" not in payload


def test_transform_l2_network_payload_maps_route_target_both_false_to_rt_auto():
    payload = _orchestrator().prepare_config_data(
        [
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer2",
                "route_target_both": False,
            }
        ]
    )[0]

    assert payload["l2_data"]["rtAuto"] is False
    assert "disableRtAuto" not in payload["l2_data"]


def test_network_create_result_failures_raise():
    with pytest.raises(Exception, match="Network create failed"):
        NDNetworkOrchestrator._raise_on_failed_results(
            {"results": [{"networkName": "BLUE_NET", "status": "failed", "message": "Invalid VRF"}]},
            "Network create failed",
        )


def test_network_bulk_create_uses_single_networks_payload():
    orchestrator = _orchestrator()
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {
            "results": [
                {"networkName": "BLUE_NET", "status": "success"},
                {"networkName": "GREEN_NET", "status": "success"},
            ]
        }

    object.__setattr__(orchestrator, "_request", request)
    models = [
        NDNetworkOrchestrator.model_class.from_config(
            {
                "fabric_name": "fab1",
                "network_name": "BLUE_NET",
                "network_type": "vxlanIbgp",
                "network_mode": "layer2",
                "vrf_name": "NA",
                "vlan_id": 2301,
            }
        ),
        NDNetworkOrchestrator.model_class.from_config(
            {
                "fabric_name": "fab1",
                "network_name": "GREEN_NET",
                "network_type": "vxlanIbgp",
                "network_mode": "layer3",
                "vrf_name": "Tenant_A",
                "vlan_id": 2302,
            }
        ),
    ]

    result = orchestrator.create_bulk(models)

    assert result["results"][0]["networkName"] == "BLUE_NET"
    assert len(requests) == 1
    assert requests[0]["path"] == "/api/v1/manage/fabrics/fab1/networks"
    assert requests[0]["verb"].value == "POST"
    assert [item["networkName"] for item in requests[0]["data"]["networks"]] == [
        "BLUE_NET",
        "GREEN_NET",
    ]


def test_mcfg_parent_network_create_uses_onemanage_manage_schema_payload():
    orchestrator = _mcfg_parent_orchestrator()
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {"results": [{"networkName": "BLUE_NET", "status": "success"}]}

    object.__setattr__(orchestrator, "_request", request)
    model = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data(
            [
                {
                    "network_name": "BLUE_NET",
                    "network_id": 901030,
                    "vlan_id": 3130,
                    "vlan_name": "BLUE_VLAN",
                    "network_mode": "layer2",
                }
            ]
        )[0]
    )

    result = orchestrator.create_bulk([model])

    assert result == {"results": [{"networkName": "BLUE_NET", "status": "success"}]}
    assert len(requests) == 1
    assert requests[0]["path"] == "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networks"
    assert requests[0]["data"]["vrfName"] == "NA"
    assert len(requests[0]["data"]["networks"]) == 1
    payload = requests[0]["data"]["networks"][0]
    assert payload["networkName"] == "BLUE_NET"
    assert payload["fabricName"] == "MCFG_FAB"
    assert payload["vrfName"] == "NA"
    assert payload["networkType"] == "vxlan"
    assert payload["networkMode"] == "layer2"
    assert payload["vlanNetworkType"] == "normal"
    assert "network_mode" not in payload
    assert payload["networkId"] == 901030
    assert "vlanId" not in payload
    assert payload["l2Data"]["vlanName"] == ""
    assert "rtAuto" not in payload["l2Data"]
    assert "disableRtAuto" not in payload["l2Data"]
    assert "fabricData" not in payload["l2Data"]
    assert payload["l3Data"] == {
        "gatewayIpv4Address": "",
        "gatewayIpv6Address": "",
        "secondaryGatewayIpv6Collection": [],
        "vlanInterfaceDescription": "",
        "mtu": None,
        "secondaryGatewayIpv4Collection": None,
        "routingTag": 12345,
    }


@pytest.mark.parametrize("vlan_network_type", ["primary", "community", "isolated"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.135.51166"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_mcfg_parent_pvlan_network_create_is_rejected(vlan_network_type, state, controller_version, check_mode):
    orchestrator = _mcfg_parent_orchestrator()
    orchestrator.rest_send.params.update(state=crud_module_args({"state": state})["state"], check_mode=check_mode)
    orchestrator.rest_send.controller_version = controller_version
    config = {
        "network_name": f"PVLAN_{vlan_network_type.upper()}",
        "network_id": 901031,
        "vlan_id": 3131,
        "vlan_network_type": vlan_network_type,
        "network_mode": "layer2",
        "vrf_name": "NA",
    }
    if vlan_network_type in ("community", "isolated"):
        config["primary_network_id"] = 901030

    with patch.object(NDNetworkOrchestrator, "_request") as request:
        with pytest.raises(ValueError, match="primary, community, and isolated are not supported on Multicluster parent fabrics"):
            orchestrator.prepare_config_data([config])
        request.assert_not_called()


def test_mcfg_parent_workflow_rejects_pvlan_networks_before_requests():
    module = _Module({"fabric_name": "MCFG_FAB", "state": "merged", "config": []})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=_mcfg_parent_orchestrator().strategy)

    with pytest.raises(AssertionError, match="primary, community, and isolated are not supported on Multicluster parent fabrics"):
        coordinator._validate_parent_network_capabilities(
            [
                {
                    "network_name": "PVLAN_PRIMARY",
                    "vlan_network_type": "privatePrimary",
                }
            ]
        )


def test_mcfg_parent_network_create_omits_child_netflow_monitor_fields():
    orchestrator = _mcfg_parent_orchestrator()
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {"results": [{"networkName": "GREEN_NET", "status": "success"}]}

    object.__setattr__(orchestrator, "_request", request)
    model = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data(
            [
                {
                    "network_name": "GREEN_NET",
                    "network_mode": "layer3",
                    "network_id": 901031,
                    "vlan_id": 3131,
                    "vrf_name": "VRF_GREEN",
                    "gateway_ipv4_address": "192.0.2.1/24",
                    "netflow_enable": True,
                    "vlan_netflow_monitor": "L2_MON",
                    "interface_netflow_monitor": "L3_MON",
                }
            ]
        )[0]
    )

    orchestrator.create_bulk([model])

    payload = requests[0]["data"]["networks"][0]
    assert requests[0]["path"] == "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networks"
    assert payload["networkMode"] == "layer3"
    assert "fabricData" not in payload["l3Data"]


def test_mcfg_parent_network_update_uses_l2_onemanage_manage_schema_payload():
    orchestrator = _mcfg_parent_orchestrator()
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {"results": [{"networkName": "BLUE_NET", "status": "success"}]}

    object.__setattr__(orchestrator, "_request", request)
    model = NDNetworkOrchestrator.model_class.from_config(
        orchestrator.prepare_config_data(
            [
                {
                    "network_name": "BLUE_NET",
                    "network_id": 901030,
                    "vlan_id": 3130,
                    "vlan_name": "BLUE_VLAN",
                    "network_mode": "layer2",
                }
            ]
        )[0]
    )

    result = orchestrator.update(model)

    assert result == {"results": [{"networkName": "BLUE_NET", "status": "success"}]}
    assert len(requests) == 1
    assert requests[0]["path"] == "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networks/BLUE_NET"
    payload = requests[0]["data"]
    assert payload["networkMode"] == "layer2"
    assert payload["vrfName"] == "NA"
    assert "vlanId" not in payload
    assert payload["l2Data"] == {"vlanName": ""}
    assert payload["l3Data"] == {
        "gatewayIpv4Address": "",
        "gatewayIpv6Address": "",
        "secondaryGatewayIpv6Collection": [],
        "vlanInterfaceDescription": "",
        "mtu": None,
        "secondaryGatewayIpv4Collection": None,
        "routingTag": 12345,
    }


def test_mcfg_parent_scoped_query_uses_unfiltered_read_and_local_filter():
    orchestrator = _mcfg_parent_orchestrator()
    orchestrator.rest_send.params["state"] = "merged"
    orchestrator.rest_send.params["config"] = [{"network_name": "BLUE_NET"}]
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {
            "networks": [
                {"networkName": "BLUE_NET", "fabricName": "MCFG_FAB", "vrfName": "NA", "networkType": "vxlan"},
                {"networkName": "OTHER_NET", "fabricName": "MCFG_FAB", "vrfName": "NA", "networkType": "vxlan"},
            ],
            "meta": {"counts": {"remaining": 0, "total": 2}},
        }

    object.__setattr__(orchestrator, "_request", request)

    result = orchestrator.query_all()

    assert [item["networkName"] for item in result] == ["BLUE_NET"]
    assert requests[0]["path"].startswith("/api/v1/oneManage/manage/fabrics/MCFG_FAB/networks?")
    assert "max=10000" in requests[0]["path"]
    assert "offset=0" in requests[0]["path"]
    assert "filter=" not in requests[0]["path"]


def test_mcfg_parent_attachment_validate_and_attach_use_onemanage_payload_shape():
    class Module:
        check_mode = False

    class FakeOrchestrator:
        def __init__(self, strategy):
            self.strategy = strategy
            self.requests = []

        def _make_endpoint(self, endpoint_cls, **extra_fields):
            ep = endpoint_cls()
            ep.fabric_name = self.strategy.fabric_name
            self.strategy.configure_endpoint(ep)
            for attr, value in extra_fields.items():
                setattr(ep, attr, value)
            return ep

        def _request(self, **kwargs):
            self.requests.append(kwargs)
            return {"results": [{"networkName": "BLUE_NET", "status": "success"}]}

    class Coordinator:
        module = Module()

        def __init__(self, strategy):
            self.orchestrator = FakeOrchestrator(strategy)

        def _new_network_orchestrator(self, _module_args, _strategy):
            return self.orchestrator, object()

        def _finalize_api_trace(self, _results, deploy_targets=None):
            return {"changed": True, "deploy_targets": deploy_targets or {}}

    strategy = _mcfg_parent_orchestrator().strategy
    coordinator = Coordinator(strategy)
    manager = NetworkAttachmentManager(coordinator)

    manager.post_network_attachments(
        {"config": []},
        strategy,
        [
            {
                "networkName": "BLUE_NET",
                "switchId": "SERIAL1",
                "attach": True,
            }
        ],
        {"BLUE_NET": {"SERIAL1"}},
        OperationType.CREATE,
    )

    assert len(coordinator.orchestrator.requests) == 1
    assert coordinator.orchestrator.requests[0]["path"] == ("/api/v1/oneManage/manage/fabrics/MCFG_FAB/networkAttachments")
    assert coordinator.orchestrator.requests[0]["data"] == {
        "attachments": [
            {
                "networkName": "BLUE_NET",
                "switchId": "SERIAL1",
                "instanceValues": {},
                "interfaces": [],
                "extraConfig": "",
                "attach": True,
            }
        ]
    }


@pytest.mark.parametrize(
    "strategy_factory,undeploy,payload,expected_path,expected_data",
    [
        (
            _orchestrator,
            False,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/manage/fabrics/fab1/networkActions/deploy",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
        (
            _orchestrator,
            True,
            {"networkNames": ["BLUE_NET"]},
            "/api/v1/manage/fabrics/fab1/networkActions/deploy",
            {"networkNames": ["BLUE_NET"]},
        ),
        (
            _orchestrator,
            True,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/manage/fabrics/fab1/networkActions/deploy",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
        (
            lambda: NDNetworkOrchestrator(
                rest_send=RestSend({"state": "deleted", "config": [], "check_mode": False}),
                strategy=MultisiteParentNetworkStrategy(fabric_name="MSD_FAB", fabric_data={"managementType": "vxlanIbgp"}),
            ),
            True,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/manage/fabrics/MSD_FAB/networkActions/deploy",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
        (
            _mcfg_parent_orchestrator,
            False,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networkActions/deploy",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
        (
            _mcfg_parent_orchestrator,
            True,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networkActions/deploy",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
        (
            lambda: NDNetworkOrchestrator(
                rest_send=RestSend({"state": "deleted", "config": [], "check_mode": False}),
                strategy=ChildNetworkStrategy(
                    fabric_name="CHILD_FAB",
                    fabric_data={"managementType": "vxlanIbgp"},
                    cluster_name="CLUSTER1",
                ),
            ),
            True,
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
            "/api/v1/manage/fabrics/CHILD_FAB/networkActions/deploy?clusterName=CLUSTER1",
            {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        ),
    ],
)
def test_network_deploy_routes_delete_undeploy_by_scope(strategy_factory, undeploy, payload, expected_path, expected_data):
    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def __init__(self, strategy):
            self.strategy = strategy
            self.requests = []

        def _new_network_orchestrator(self, _module_args, _strategy):
            coordinator = self

            class FakeOrchestrator:
                def _make_endpoint(self, endpoint_cls, **extra_fields):
                    ep = endpoint_cls()
                    ep.fabric_name = coordinator.strategy.fabric_name
                    coordinator.strategy.configure_endpoint(ep)
                    for attr, value in extra_fields.items():
                        setattr(ep, attr, value)
                    return ep

                def _request(self, **kwargs):
                    coordinator.requests.append(kwargs)
                    return {"status": "accepted"}

            return FakeOrchestrator(), object()

        def _finalize_api_trace(self, _results):
            return {"changed": True}

    strategy = strategy_factory().strategy
    coordinator = Coordinator(strategy)
    manager = NetworkAttachmentManager(coordinator)

    manager.deploy_network_attachments(
        {"config": []},
        strategy,
        payload,
        undeploy=undeploy,
    )

    assert coordinator.requests == [
        {
            "path": expected_path,
            "verb": HttpVerbEnum.POST,
            "data": expected_data,
            "operation_type": OperationType.UPDATE,
        }
    ]


@pytest.mark.parametrize(
    "strategy_factory,expected_path",
    [
        (
            lambda: MultisiteParentNetworkStrategy(fabric_name="MSD_FAB", fabric_data={"managementType": "vxlanIbgp"}),
            "/api/v1/manage/fabrics/MSD_FAB/switchActions/deploy?forceShowRun=false",
        ),
        (
            lambda: MulticlusterParentNetworkStrategy(fabric_name="MCFG_FAB", fabric_data={"managementType": "vxlanIbgp"}),
            "/api/v1/oneManage/manage/fabrics/MCFG_FAB/switchActions/deploy?forceShowRun=false",
        ),
    ],
)
def test_network_switch_scope_uses_switch_actions_endpoint(strategy_factory, expected_path):
    strategy = strategy_factory()

    class Coordinator:
        def __init__(self):
            self.requests = []

        def _new_network_orchestrator(self, _module_args, _strategy):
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
    manager = NetworkAttachmentManager(coordinator)

    manager.deploy_network_switches(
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


@pytest.mark.parametrize("payload", [{}, {"switchIds": ["SERIAL1"]}, {"networkNames": [], "switchIds": ["SERIAL1"]}])
def test_network_delete_undeploy_without_network_names_is_rejected(payload):
    manager = NetworkAttachmentManager(coordinator=None)

    with pytest.raises(ValueError, match="requires Network names"):
        manager.deploy_network_attachments({}, None, payload, undeploy=True)


def test_mcfg_parent_deploy_without_network_names_is_rejected():
    manager = NetworkAttachmentManager(coordinator=None)

    with pytest.raises(ValueError, match="requires Network names"):
        manager.deploy_network_attachments({}, _mcfg_parent_orchestrator().strategy, {"switchIds": ["SERIAL1"]}, undeploy=True)


@pytest.mark.parametrize("return_code", [400, 401, 403, 404, 500])
def test_scoped_network_undeploy_propagates_controller_failure(return_code):
    requests = []

    class Sender:
        path = None
        verb = None
        payload = None
        response = None

        def commit(self):
            requests.append((self.path, self.payload))
            self.response = {"RETURN_CODE": return_code, "MESSAGE": "Request rejected", "DATA": {"code": return_code, "message": "configuration rejected"}}

    rest_send = RestSend({"state": "deleted", "config": [], "check_mode": False})
    rest_send.sender = Sender()
    rest_send.response_handler = ResponseHandler()
    rest_send.unit_test = True
    rest_send.timeout = 10
    orchestrator = NDNetworkOrchestrator(rest_send=rest_send, strategy=_orchestrator().strategy)

    class Coordinator:
        def _new_network_orchestrator(self, *_args):
            return orchestrator, object()

        def _finalize_api_trace(self, _results):
            raise AssertionError("failed undeploy must not produce a successful trace")

    manager = NetworkAttachmentManager(Coordinator())
    payload = {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}
    with pytest.raises(Exception, match="configuration rejected"):
        manager.deploy_network_attachments({"state": "deleted"}, orchestrator.strategy, payload, undeploy=True)
    assert requests == [("/api/v1/manage/fabrics/fab1/networkActions/deploy", payload)] * (2 if return_code == 500 else 1)


def test_mcfg_parent_network_query_normalizes_top_down_template_config():
    orchestrator = _mcfg_parent_orchestrator()
    top_down_network = {
        "fabric": "MCFG_FAB",
        "networkName": "BLUE_NET",
        "networkId": 901030,
        "primaryNetworkId": 0,
        "networkStatus": "NA",
        "vrf": "NA",
        "networkTemplateConfig": (
            '{"segmentId":"901030","vlanId":"3130","vlanName":"BLUE_VLAN",'
            '"isLayer2Only":"true","rtBothAuto":"true","enableIR":"false",'
            '"ENABLE_NETFLOW":"true","l2NetflowMonitor":"L2_MON",'
            '"l3NetflowMonitor":"L3_MON"}'
        ),
    }

    normalized = orchestrator._normalize_query_network_item(top_down_network)

    assert normalized["fabricName"] == "MCFG_FAB"
    assert normalized["networkType"] == "vxlan"
    assert normalized["networkStatus"] == "notApplicable"
    assert normalized["vrfName"] == "NA"
    assert normalized["networkId"] == 901030
    assert "primaryNetworkId" not in normalized
    assert normalized["vlanId"] == 3130
    assert normalized["network_mode"] == "layer2"
    assert normalized["l2Data"]["vlanName"] == "BLUE_VLAN"
    assert normalized["l2Data"]["rtAuto"] is True
    assert "disableRtAuto" not in normalized["l2Data"]
    assert "fabricData" not in normalized["l2Data"]
    assert normalized["l3Data"]["fabricData"]["netflow"] is True
    assert normalized["l3Data"]["fabricData"]["l2NetflowMonitor"] == "L2_MON"
    assert normalized["l3Data"]["fabricData"]["l3NetflowMonitor"] == "L3_MON"


def test_mcfg_parent_network_query_infers_private_secondary_vlan_type_from_template_config():
    orchestrator = _mcfg_parent_orchestrator()

    community = orchestrator._normalize_query_network_item(
        {
            "fabric": "MCFG_FAB",
            "networkName": "PVLAN_COMMUNITY",
            "networkTemplateConfig": '{"segmentId":"901031","vlanId":"3131","isLayer2Only":"true","type":"Community"}',
        }
    )
    isolated = orchestrator._normalize_query_network_item(
        {
            "fabric": "MCFG_FAB",
            "networkName": "PVLAN_ISOLATED",
            "networkTemplateConfig": '{"segmentId":"901032","vlanId":"3132","isLayer2Only":"true","type":"Isolated"}',
        }
    )

    assert community["vlanNetworkType"] == "privateSecondaryCommunity"
    assert isolated["vlanNetworkType"] == "privateSecondaryIsolated"
    assert orchestrator.model_class.from_response(community).to_config()["vlan_network_type"] == "community"
    assert orchestrator.model_class.from_response(isolated).to_config()["vlan_network_type"] == "isolated"


def test_mcfg_parent_delete_does_not_seed_empty_network_level_deploy():
    class Strategy:
        is_parent = True
        is_multicluster = True

    class Coordinator:
        deploy_maps = None

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _build_delete_deploy_payloads(self, *target_maps):
            self.deploy_maps = target_maps
            return []

        def _wait_for_network_attachments_delete_ready(self, *_args):
            return None

        def _wait_for_networks_delete_ready(self, *_args):
            return None

        def _network_delete_wait_deadline(self, item_count):
            return 100.0 + item_count, 300

    coordinator = Coordinator()

    traces = NetworkStateMachine(coordinator)._deploy_detach_traces(
        {},
        Strategy(),
        {},
    )

    assert traces == []
    assert coordinator.deploy_maps == ({},)


def test_network_delete_without_cleanup_payload_skips_readiness_wait():
    class Module:
        check_mode = False

    class Strategy:
        is_parent = False
        is_multicluster = False

    class Coordinator:
        module = Module()

        def __init__(self):
            self.wait_calls = []

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _build_delete_deploy_payloads(self, *target_maps):
            return []

        def _wait_for_network_attachments_delete_ready(self, *_args):
            raise AssertionError("network delete flow must use the combined readiness gate")

        def _wait_for_networks_delete_ready(self, _args, _strategy, names):
            self.wait_calls.append(("networks", names))

    coordinator = Coordinator()

    traces = NetworkStateMachine(coordinator)._deploy_detach_traces(
        {},
        Strategy(),
        {},
    )

    assert traces == []
    assert coordinator.wait_calls == []


def test_network_check_mode_delete_skips_deploy_and_wait():
    class Module:
        check_mode = True

    class Strategy:
        is_parent = False
        is_multicluster = False

    class Coordinator:
        module = Module()

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _build_delete_deploy_payloads(self, *target_maps):
            assert target_maps == ({"BLUE_NET": {"SERIAL1"}},)
            return [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}]

        def _deploy_network_attachments(self, *_args):
            raise AssertionError("check mode must not deploy")

        def _wait_for_network_attachments_delete_ready(self, *_args):
            raise AssertionError("check mode must not wait for attachment delete readiness")

        def _wait_for_networks_delete_ready(self, *_args):
            raise AssertionError("check mode must not wait for network delete readiness")

    traces = NetworkStateMachine(Coordinator())._deploy_detach_traces(
        {},
        Strategy(),
        {"deploy_targets": {"BLUE_NET": {"SERIAL1"}}},
    )

    assert traces == [
        {"deploy_targets": {"BLUE_NET": {"SERIAL1"}}},
        {
            "changed": True,
            "failed": False,
            "check_mode_deploy_payloads": [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}],
        },
    ]


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("scope", ["switch", "resource"])
def test_network_delete_uses_config_action_scope(check_mode, scope):
    class Module:
        def __init__(self):
            self.check_mode = check_mode

    class Strategy:
        is_parent = False
        is_multicluster = False

    class Coordinator:
        def __init__(self):
            self.module = Module()
            self.config_actions = ConfigActions(save=False, deploy=True, type=scope, provided=True)
            self.deploy_calls = []
            self.wait_calls = []

        def _build_delete_deploy_payloads(self, *target_maps):
            return NetworkAttachmentManager.build_delete_deploy_payloads(*target_maps)

        def _deploy_network_attachments(self, _args, _strategy, payload, undeploy=False):
            self.deploy_calls.append((payload, undeploy))
            return {"changed": True}

        def _wait_for_networks_delete_ready(self, _args, _strategy, names):
            self.wait_calls.append(names)

    coordinator = Coordinator()
    traces = NetworkStateMachine(coordinator)._deploy_detach_traces(
        {"state": "deleted"},
        Strategy(),
        {"deploy_targets": {"BLUE_NET": {"SERIAL1", "SERIAL2"}}},
    )
    expected_payload = {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]}

    if check_mode:
        assert coordinator.deploy_calls == []
        assert coordinator.wait_calls == []
        assert traces[-1]["check_mode_deploy_payloads"] == [expected_payload]
    else:
        assert coordinator.deploy_calls == [(expected_payload, True)]
        assert coordinator.wait_calls == [["BLUE_NET"]]


def test_network_state_machine_deleted_absent_network_skips_detach_and_deploy():
    class Module:
        check_mode = False

    class Strategy:
        is_child = False
        is_parent = True
        is_multicluster = True

    class Coordinator:
        module = Module()
        strategy = Strategy()

        def __init__(self):
            self.calls = []

        def _configured_network_names(self, _config):
            return ["MISSING_NET"]

        def _query_current_networks(self, *_args, **_kwargs):
            return []

        def _ensure_networks_have_no_networks(self, *_args, **_kwargs):
            raise AssertionError("absent Network must not run dependency checks")

        def _apply_deleted_attachment_phase(self, *_args, **_kwargs):
            raise AssertionError("absent Network must not detach")

        def _deploy_network_attachments(self, *_args, **_kwargs):
            raise AssertionError("absent Network must not deploy")

        def _run_state_machine(self, _args, strategy=None):
            self.calls.append("delete")
            assert strategy is not None
            return {"changed": False, "before": [], "after": []}

        def _trace(self, *_args, **_kwargs):
            return None

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator).run(
        {
            "state": "deleted",
            "config": [{"network_name": "MISSING_NET"}],
        }
    )

    assert coordinator.calls == ["delete"]
    assert result["changed"] is False


def test_network_check_mode_attachment_phase_returns_planned_payload():
    class Module:
        check_mode = True
        _verbosity = 3
        params = {
            "state": "merged",
            "config": [
                {
                    "network_name": "BLUE_NET",
                    "attach": [{"ip_address": "10.1.1.11"}],
                }
            ],
        }

    module_args = dict(Module.params)
    coordinator = NetworkWorkflowCoordinator(module=Module(), strategy=_orchestrator().strategy)

    def new_network_orchestrator(*_args, **_kwargs):
        raise AssertionError("check mode must not build a REST orchestrator for Network attachments")

    object.__setattr__(coordinator, "_new_network_orchestrator", new_network_orchestrator)
    desired = {
        ("BLUE_NET", "SERIAL1"): {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "attach": True,
        }
    }

    trace = coordinator._apply_attachment_phase(
        module_args,
        _orchestrator().strategy,
        phase="post",
        desired=desired,
        current={},
    )

    assert trace["changed"] is True
    assert trace["deploy_targets"] == {"BLUE_NET": {"SERIAL1"}}
    assert trace["check_mode_attachment_payloads"] == [
        {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "attach": True,
        }
    ]


def test_network_workflow_coordinator_apply_attachment_phase_forwards_attachment_details():
    module_args = {"state": "replaced", "config": []}
    strategy = _orchestrator().strategy
    coordinator = NetworkWorkflowCoordinator(module=_Module(module_args), strategy=strategy)
    desired = {("BLUE_NET", "SERIAL1"): {"networkName": "BLUE_NET", "switchId": "SERIAL1", "attach": True}}
    current = {("BLUE_NET", "SERIAL2"): {"networkName": "BLUE_NET", "switchId": "SERIAL2", "attach": True}}
    attachment_details = [{"networkName": "BLUE_NET", "switchId": "SERIAL1", "peerSwitchId": "SERIAL2", "attach": False}]
    calls = []

    class Attachments:
        @staticmethod
        def apply_phase(module_args, strategy, phase, desired, current_network_names, current, attachment_details, *, plan=None):
            assert plan is None
            calls.append((module_args, strategy, phase, desired, current_network_names, current, attachment_details))
            return {"attachment_details": attachment_details}

    object.__setattr__(coordinator, "_attachments", Attachments())

    trace = coordinator._apply_attachment_phase(
        module_args,
        strategy,
        phase="post",
        desired=desired,
        current_network_names=["BLUE_NET"],
        current=current,
        attachment_details=attachment_details,
    )

    assert trace == {"attachment_details": attachment_details}
    assert calls == [(module_args, strategy, "post", desired, ["BLUE_NET"], current, attachment_details)]


def test_network_attachment_post_validates_interfaces_before_attach():
    calls = []

    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def _new_network_orchestrator(self, _module_args, _strategy):
            class Orchestrator:
                def _make_endpoint(self, endpoint_cls):
                    endpoint = endpoint_cls(fabric_name="fab1")
                    return endpoint

                def _request(self, **kwargs):
                    calls.append(kwargs)
                    return {"results": [{"status": "success"}]}

            return Orchestrator(), {}

        def _finalize_api_trace(self, _results, deploy_targets=None):
            return {"changed": True, "failed": False, "deploy_targets": deploy_targets or {}}

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    payloads = [
        {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "interfaces": [{"mode": "trunk", "interfaceRange": "Ethernet1/3"}],
            "instanceValues": {"sviEnabled": True},
            "attach": True,
        }
    ]

    manager.post_network_attachments({}, _orchestrator().strategy, payloads, {"BLUE_NET": {"SERIAL1"}}, operation_type=OperationType.CREATE)

    assert calls[0]["path"] == "/api/v1/manage/fabrics/fab1/networkAttachments/validateInterfaces?strictModeValidation=false"
    assert calls[0]["data"] == {
        "attachments": [
            {
                "networkName": "BLUE_NET",
                "switchId": "SERIAL1",
                "interfaces": [
                    {
                        "mode": "trunk",
                        "interfaceRange": "Ethernet1/3",
                        "nativeVlan": False,
                    }
                ],
                "attach": True,
            }
        ]
    }
    assert calls[1]["path"] == "/api/v1/manage/fabrics/fab1/networkAttachments"
    assert calls[1]["data"] == {
        "attachments": [
            {
                "networkName": "BLUE_NET",
                "switchId": "SERIAL1",
                "interfaces": [
                    {
                        "mode": "trunk",
                        "interfaceRange": "Ethernet1/3",
                        "nativeVlan": False,
                    }
                ],
                "instanceValues": {"sviEnabled": True},
                "attach": True,
            }
        ]
    }


def test_network_attachment_validation_batches_only_nonempty_interfaces():
    calls = []

    class Orchestrator:
        def _make_endpoint(self, endpoint_cls):
            return endpoint_cls(fabric_name="fab1")

        def _request(self, **kwargs):
            calls.append(kwargs)
            return {"results": [{"status": "success"}]}

    manager = NetworkAttachmentManager(coordinator=object())
    payloads = [
        {"networkName": "EMPTY", "switchId": "SERIAL1", "interfaces": [], "attach": True},
        {"networkName": "OMITTED", "switchId": "SERIAL2", "attach": True},
        {"networkName": "WITH_INTERFACE", "switchId": "SERIAL3", "interfaces": [{"mode": "access", "interfaceRange": "Ethernet1/3"}], "attach": True},
    ]

    manager.validate_attachment_interfaces(Orchestrator(), _orchestrator().strategy, payloads)

    assert len(calls) == 1
    assert calls[0]["data"]["attachments"] == [
        {
            "networkName": "WITH_INTERFACE",
            "switchId": "SERIAL3",
            "interfaces": [{"mode": "access", "interfaceRange": "Ethernet1/3", "nativeVlan": False}],
            "attach": True,
        }
    ]


def test_network_merged_runs_post_attach_and_deploy_for_desired_attachment():
    class Module:
        check_mode = False

    class Strategy:
        is_child = False
        is_parent = False

    class Coordinator(_MergedNetworkCoordinatorStub):
        module = Module()
        strategy = Strategy()

        def __init__(self):
            self.calls = []

        def _desired_attachment_map(self, module_args, strategy):
            self.calls.append(("desired", module_args["state"], strategy))
            return {
                ("BLUE_NET", "SERIAL1"): {
                    "networkName": "BLUE_NET",
                    "switchId": "SERIAL1",
                    "attach": True,
                }
            }

        def _apply_attachment_phase(
            self, module_args, strategy, phase, desired=None, current_network_names=None, current=None, attachment_details=None, **_kwargs
        ):
            self.calls.append(("phase", phase, desired, current))
            if phase == "pre":
                return {}
            assert desired == {
                ("BLUE_NET", "SERIAL1"): {
                    "networkName": "BLUE_NET",
                    "switchId": "SERIAL1",
                    "attach": True,
                }
            }
            return {"changed": True, "deploy_targets": {"BLUE_NET": {"SERIAL1"}}}

        def _run_state_machine(self, module_args, strategy=None):
            self.calls.append(("crud", module_args["state"], strategy))
            module_args["config"][0].clear()
            return {"changed": False, "after": [{"network_name": "BLUE_NET", "network_status": "pending"}]}

        def _merge_api_trace(self, result, trace):
            result["changed"] = result.get("changed", False) or trace.get("changed", False)
            result.setdefault("merged_traces", []).append(trace)

        def _build_deploy_payloads(self, config, *target_maps):
            self.calls.append(("build_deploy", target_maps))
            assert config == [
                {
                    "network_name": "BLUE_NET",
                    "deploy": True,
                    "attach": [{"ip_address": "10.1.1.11"}],
                }
            ]
            assert target_maps == ({}, {"BLUE_NET": {"SERIAL1"}})
            return [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}]

        def _build_pending_network_deploy_payloads(self, *_args):
            raise AssertionError("attachment deploy targets should be used first")

        def _deploy_network_attachments(self, module_args, strategy, deploy_payload):
            self.calls.append(("deploy", deploy_payload))
            return {"changed": True, "response": {"status": "accepted"}}

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator).run(
        {
            "state": "merged",
            "config": [
                {
                    "network_name": "BLUE_NET",
                    "deploy": True,
                    "attach": [{"ip_address": "10.1.1.11"}],
                }
            ],
        }
    )

    assert result["changed"] is True
    assert ("deploy", {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}) in coordinator.calls


def test_network_deploy_fallback_queries_current_pending_networks():
    class Module:
        check_mode = False

    class Strategy:
        pass

    class Coordinator:
        module = Module()

        def __init__(self):
            self.pending_calls = 0
            self.traces = []

        def _build_deploy_payloads(self, config, *target_maps):
            return []

        def _build_pending_network_deploy_payloads(self, result, config, module_args, strategy, _existing_names=None):
            self.pending_calls += 1
            if self.pending_calls == 1:
                assert result["after"] == []
                return []
            assert result == {"after": [{"networkName": "BLUE_NET", "networkStatus": "pending"}]}
            return [{"networkNames": ["BLUE_NET"]}]

        def _deploy_enabled_by_network(self, _config):
            return {"BLUE_NET": True}

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _query_current_networks_with_trace(self, module_args, strategy):
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}], {"changed": False, "api_paths": ["/networks"]}

        def _merge_api_trace(self, result, trace):
            self.traces.append(trace)
            result["changed"] = result.get("changed", False) or trace.get("changed", False)

        def _deploy_network_attachments(self, module_args, strategy, deploy_payload):
            return {"changed": True, "api_payload": [deploy_payload]}

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": False, "after": []},
        [{"network_name": "BLUE_NET", "deploy": True}],
        {"config": [{"network_name": "BLUE_NET", "deploy": True}]},
        Strategy(),
        {},
        {},
        False,
    )

    assert coordinator.pending_calls == 2
    assert coordinator.traces[0] == {"changed": False, "api_paths": ["/networks"]}
    assert result["changed"] is True


def test_network_state_machine_idempotent_run_deploys_pending_attach():
    class Module:
        check_mode = False

    class Strategy:
        is_child = False
        is_parent = False

    class Coordinator(_MergedNetworkCoordinatorStub):
        module = Module()
        strategy = Strategy()

        def __init__(self):
            self.deployed_payloads = []

        def _desired_attachment_map(self, *_args):
            return {
                ("BLUE_NET", "SERIAL1"): {
                    "networkName": "BLUE_NET",
                    "switchId": "SERIAL1",
                    "attach": True,
                }
            }

        def _apply_attachment_phase(
            self, module_args, strategy, phase, desired=None, current_network_names=None, current=None, attachment_details=None, **_kwargs
        ):
            return {"current": {}} if phase == "pre" else {}

        def _run_state_machine(self, *_args, **_kwargs):
            return {
                "changed": False,
                "failed": False,
                "after": [
                    {
                        "network_name": "BLUE_NET",
                        "network_status": "pending",
                    }
                ],
            }

        def _merge_api_trace(self, result, trace, prepend=False):
            result["changed"] = result.get("changed", False) or trace.get("changed", False)

        def _build_deploy_payloads(self, *_args):
            return []

        def _build_pending_network_deploy_payloads(self, result, config, module_args, strategy, _existing_names=None):
            assert result["after"][0]["network_status"] == "pending"
            return [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}]

        def _query_current_networks_with_trace(self, *_args):
            raise AssertionError("pending state from state-machine output should be enough")

        def _deploy_network_attachments(self, module_args, strategy, payload):
            self.deployed_payloads.append(payload)
            return {"changed": True, "final": {"changed": True}}

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator).run(
        {
            "state": "merged",
            "config": [
                {
                    "network_name": "BLUE_NET",
                    "deploy": True,
                    "attach": [
                        {
                            "ip_address": "10.1.1.11",
                            "interfaces": [
                                {
                                    "mode": "access",
                                    "interface_range": "Ethernet1/1",
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )

    assert result["changed"] is True
    assert coordinator.deployed_payloads == [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}]


@pytest.mark.parametrize("check_mode,defer_deploy", [(False, False), (True, False), (False, True)])
def test_network_attachment_only_detach_uses_default_resource_scope(check_mode, defer_deploy):
    class Module:
        pass

    Module.check_mode = check_mode

    class Coordinator:
        module = Module()

        def __init__(self):
            self.deploy_calls = []
            self.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=False)

        def _build_delete_deploy_payloads(self, *target_maps):
            return NetworkAttachmentManager.build_delete_deploy_payloads(*target_maps)

        def _build_deploy_payloads(self, _config, *target_maps):
            assert target_maps == ({}, {})
            return []

        def _deploy_enabled_by_network(self, _config):
            return {"BLUE_NET": True}

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _query_current_networks_with_trace(self, *_args):
            return [], {"changed": False}

        def _build_pending_network_deploy_targets(self, *_args):
            return {}

        def _build_pending_network_deploy_payloads(self, *_args):
            raise AssertionError("detach targets must not fall back to Network deployment")

        def _merge_api_trace(self, result, trace):
            result.update(trace)

        def _deploy_network_attachments(self, _args, _strategy, payload, undeploy=False):
            self.deploy_calls.append((payload, undeploy))
            return {"changed": True}

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True},
        [{"network_name": "BLUE_NET"}],
        {"state": "replaced"},
        _orchestrator().strategy,
        {"deploy_targets": {"BLUE_NET": {"SERIAL1"}}},
        {},
        defer_deploy,
    )
    expected_payload = {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}
    if defer_deploy:
        assert result["_deferred_deploy_payloads"] == [{"_undeploy": True, **expected_payload}]
        assert coordinator.deploy_calls == []
    elif check_mode:
        assert result["check_mode_deploy_payloads"] == [expected_payload]
        assert coordinator.deploy_calls == []
    else:
        assert coordinator.deploy_calls == [(expected_payload, True)]


def test_network_attachment_only_detach_without_switch_id_rejects_network_fallback():
    class Coordinator:
        config_actions = ConfigActions(save=False, deploy=True, type="switch", provided=True)

        def _build_delete_deploy_payloads(self, *target_maps):
            return NetworkAttachmentManager.build_delete_deploy_payloads(*target_maps)

    with pytest.raises(ValueError, match="without affected switch IDs"):
        NetworkStateMachine(Coordinator())._deploy_after_attachment_changes(
            {"changed": True},
            [{"network_name": "BLUE_NET"}],
            {"state": "replaced"},
            _orchestrator().strategy,
            {"deploy_targets": {"BLUE_NET": set()}},
            {},
            False,
        )


def test_network_mixed_detach_and_attach_deploys_detach_first_at_selected_scope():
    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def __init__(self):
            self.calls = []
            self.config_actions = ConfigActions(save=False, deploy=True, type="switch", provided=True)

        def _build_delete_deploy_payloads(self, *target_maps):
            return NetworkAttachmentManager.build_delete_deploy_payloads(*target_maps)

        def _build_deploy_payloads(self, _config, *target_maps):
            assert target_maps == ({"BLUE_NET": {"SERIAL2"}}, {})
            return [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL2"]}]

        def _deploy_enabled_by_network(self, _config):
            return {"BLUE_NET": True}

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _query_current_networks_with_trace(self, *_args):
            return [], {"changed": False}

        def _build_pending_network_deploy_targets(self, *_args):
            return {}

        def _merge_api_trace(self, result, trace):
            result["changed"] = result.get("changed", False) or trace.get("changed", False)

        def _deploy_network_attachments(self, _args, _strategy, payload, undeploy=False):
            self.calls.append((payload, undeploy))
            return {"changed": True}

    coordinator = Coordinator()
    NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True},
        [{"network_name": "BLUE_NET"}],
        {"state": "replaced"},
        _orchestrator().strategy,
        {"deploy_targets": {"BLUE_NET": {"SERIAL1"}}},
        {"deploy_targets": {"BLUE_NET": {"SERIAL2"}}},
        False,
    )

    assert coordinator.calls == [
        ({"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]}, True),
        ({"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL2"]}, False),
    ]


def test_network_state_machine_deploy_false_skips_pending_fallback_query():
    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def _build_deploy_payloads(self, *_args):
            return []

        def _build_pending_network_deploy_payloads(self, *_args):
            return []

        def _deploy_enabled_by_network(self, _config):
            return {"BLUE_NET": False}

        def _configured_network_names(self, _config):
            return ["BLUE_NET"]

        def _query_current_networks_with_trace(self, *_args):
            raise AssertionError("deploy false must not query current networks for fallback deploy")

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True, "after": [{"network_name": "BLUE_NET", "network_status": "pending"}]},
        [{"network_name": "BLUE_NET", "deploy": False}],
        {"config": [{"network_name": "BLUE_NET", "deploy": False}]},
        object(),
        {},
        {},
        False,
    )

    assert result["changed"] is True


def test_network_state_machine_skips_pending_fallback_query_when_after_is_complete():
    class Module:
        check_mode = False

    class Coordinator:
        module = Module()

        def __init__(self):
            self.pending_calls = 0

        def _build_deploy_payloads(self, *_args):
            return []

        def _build_pending_network_deploy_payloads(self, *_args):
            self.pending_calls += 1
            return []

        def _deploy_enabled_by_network(self, _config):
            return {"BLUE_NET": True, "GREEN_NET": False}

        def _configured_network_names(self, _config):
            return ["BLUE_NET", "GREEN_NET"]

        def _query_current_networks_with_trace(self, *_args):
            raise AssertionError("complete after data should skip the fallback current-state query")

    coordinator = Coordinator()
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {
            "changed": False,
            "after": [
                {"network_name": "BLUE_NET", "network_status": "deployed"},
                {"network_name": "GREEN_NET", "network_status": "pending"},
            ],
        },
        [
            {"network_name": "BLUE_NET", "deploy": True},
            {"network_name": "GREEN_NET", "deploy": False},
        ],
        {"config": []},
        object(),
        {},
        {},
        False,
    )

    assert coordinator.pending_calls == 1
    assert result["changed"] is False


def test_network_bulk_delete_retries_only_sync_failed_networks():
    orchestrator = _orchestrator()
    requested_payloads = []

    def request(**kwargs):
        requested_payloads.append(list(kwargs["data"]["networkNames"]))
        if len(requested_payloads) == 1:
            orchestrator.rest_send.response_current = {
                "DATA": {
                    "results": [
                        {"networkName": "BLUE_NET", "status": "success"},
                        {
                            "networkName": "GREEN_NET",
                            "status": "failed",
                            "message": "Fabric re-sync is in progress. Retry after sync completes.",
                        },
                    ]
                }
            }
            raise Exception("partial delete failure")
        return {"results": [{"networkName": "GREEN_NET", "status": "success"}]}

    object.__setattr__(orchestrator, "delete_retry_delay", 0)
    object.__setattr__(orchestrator, "_request", request)

    result = orchestrator._delete_bulk_with_retry(["BLUE_NET", "GREEN_NET"])

    assert requested_payloads == [
        ["BLUE_NET", "GREEN_NET"],
        ["GREEN_NET"],
    ]
    assert result["results"] == [
        {"networkName": "GREEN_NET", "status": "success"},
        {"networkName": "BLUE_NET", "status": "success"},
    ]


def test_mcfg_parent_network_delete_uses_remove_action_body():
    orchestrator = _mcfg_parent_orchestrator()
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        return {"results": [{"networkName": name, "status": "success"} for name in kwargs["data"]["networkNames"]]}

    object.__setattr__(orchestrator, "delete_retry_delay", 0)
    object.__setattr__(orchestrator, "_request", request)

    result = orchestrator._delete_bulk_with_retry(["BLUE_NET", "GREEN_NET"])

    assert requests == [
        {
            "path": "/api/v1/oneManage/manage/fabrics/MCFG_FAB/networkActions/remove",
            "verb": HttpVerbEnum.POST,
            "data": {"networkNames": ["BLUE_NET", "GREEN_NET"]},
            "operation_type": OperationType.DELETE,
        }
    ]
    assert result["results"] == [
        {"networkName": "BLUE_NET", "status": "success"},
        {"networkName": "GREEN_NET", "status": "success"},
    ]


def test_delete_deploy_payloads_use_resource_names_and_switch_ids():
    payloads = NetworkAttachmentManager.build_delete_deploy_payloads({"BLUE_NET": {"FDO123"}})

    assert payloads == [{"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}]


def test_delete_deploy_payloads_resource_scope_batches_names():
    payloads = NetworkAttachmentManager.build_delete_deploy_payloads(
        {
            "BLUE_NET": {"SERIAL1"},
            "GREEN_NET": {"SERIAL1", "SERIAL2"},
            "RED_NET": {"SERIAL3"},
        },
    )

    assert payloads == [
        {"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1"]},
        {"networkNames": ["GREEN_NET"], "switchIds": ["SERIAL1", "SERIAL2"]},
        {"networkNames": ["RED_NET"], "switchIds": ["SERIAL3"]},
    ]


def test_delete_deploy_payloads_group_resource_targets_without_cross_deploy():
    payloads = NetworkAttachmentManager.build_delete_deploy_payloads(
        {
            "BLUE_NET": {"SERIAL1"},
            "GREEN_NET": {"SERIAL2"},
            "RED_NET": {"SERIAL1"},
        },
    )

    assert payloads == [
        {"networkNames": ["BLUE_NET", "RED_NET"], "switchIds": ["SERIAL1"]},
        {"networkNames": ["GREEN_NET"], "switchIds": ["SERIAL2"]},
    ]


def test_delete_deploy_payloads_are_resource_filtered_without_scope_inputs():
    payloads = NetworkAttachmentManager.build_delete_deploy_payloads({"BLUE_NET": {"SERIAL1", "SERIAL2"}})

    assert payloads == [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]}]


def test_mcfg_parent_normal_deploy_keeps_resource_switch_targets():
    payloads = NetworkAttachmentManager.build_deploy_payloads(
        [{"network_name": "BLUE_NET"}],
        {"BLUE_NET": {"SERIAL1", "SERIAL2"}},
        strategy=_mcfg_parent_orchestrator().strategy,
    )

    assert payloads == [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]}]


def test_msd_parent_resource_deploy_includes_attached_switch_targets():
    strategy = MultisiteParentNetworkStrategy(fabric_name="MSD", fabric_data={"managementType": "vxlanIbgp"})

    payloads = NetworkAttachmentManager.build_deploy_payloads(
        [{"network_name": "BLUE_NET"}],
        {"BLUE_NET": {"SERIAL1", "SERIAL2"}},
        strategy=strategy,
    )

    assert payloads == [{"networkNames": ["BLUE_NET"], "switchIds": ["SERIAL1", "SERIAL2"]}]


def test_msd_parent_resource_deploy_without_attachments_keeps_name_scope():
    strategy = MultisiteParentNetworkStrategy(fabric_name="MSD", fabric_data={"managementType": "vxlanIbgp"})

    payloads = NetworkAttachmentManager.build_deploy_payloads(
        [{"network_name": "BLUE_NET"}],
        {"BLUE_NET": set()},
        strategy=strategy,
    )

    assert payloads == [{"networkNames": ["BLUE_NET"]}]


def test_switch_scope_deploy_payload_contains_only_union_of_affected_switch_ids():
    payloads = NetworkAttachmentManager.build_deploy_payloads(
        [
            {"network_name": "BLUE_NET"},
            {"network_name": "GREEN_NET"},
            {"network_name": "RED_NET"},
        ],
        {
            "BLUE_NET": {"SERIAL1"},
            "GREEN_NET": {"SERIAL1", "SERIAL2"},
            "RED_NET": {"SERIAL2"},
        },
        actions=ConfigActions(save=False, deploy=True, type="switch", provided=True),
    )

    assert payloads == [{"switchIds": ["SERIAL1", "SERIAL2"]}]


def test_delete_deploy_payloads_without_switch_ids_do_not_fall_back_to_network_scope():
    assert NetworkAttachmentManager.build_delete_deploy_payloads({"BLUE_NET": set()}) == []


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "operation,item_scope", [("deleted", None), ("deleted", "switch"), ("deleted", "network"), ("delete_all", None), ("overridden", None)]
)
def test_network_cleanup_preserves_resource_scope_across_states(strategy_cls, check_mode, operation, item_scope):
    events = []
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    args = {"state": "deleted" if operation == "delete_all" else operation, "config": []}
    if operation != "delete_all":
        args["config"] = [{"network_name": "KEEP" if operation == "overridden" else "N", "deploy": False}]

    class Coordinator(NetworkWorkflowCoordinator):
        def _query_current_networks(self, *_args):
            return [{"networkName": "N"}]

        def _ensure_networks_have_no_networks(self, *_args):
            events.append("dependencies")

        def _apply_deleted_attachment_phase(self, _module_args, _strategy, names, **_kwargs):
            assert names == ["N"]
            events.append("detach")
            return {"changed": True, "deploy_targets": {"N": {"SW1"}}}

        def _deploy_network_attachments(self, _module_args, _strategy, deploy_payload, undeploy=False):
            assert undeploy is True
            events.append(("undeploy", deploy_payload))
            return {"changed": True}

        def _wait_for_networks_delete_ready(self, _module_args, _strategy, names):
            assert names == ["N"]
            events.append("wait")

        def _run_state_machine(self, *_args, **_kwargs):
            events.append("delete")
            return {"changed": True}

        def _new_state_machine(self, *_args):
            def delete_items(items):
                assert [item.network_name for item in items] == ["N"]
                events.append("delete")

            return SimpleNamespace(existing=[SimpleNamespace(network_name="N")], _delete_items=delete_items), None, None

        def _format_state_machine_output(self, _sm):
            return {"changed": True}

        def _restore_state_machine_params(self, *_args):
            pass

    module = _Module(args)
    module.check_mode = check_mode
    coordinator = Coordinator(module=module, strategy=strategy)
    scope = "resource" if item_scope in (None, "network") else item_scope
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type=scope, provided=item_scope is not None)
    state_machine = NetworkStateMachine(coordinator)
    if operation == "overridden":
        traces = state_machine._prepare_overridden_deletions(args, strategy, ["N"])
        result = {}
        state_machine._prepend_traces(result, traces)
    else:
        result = state_machine.run_deleted(args, strategy)
    expected_payload = {"networkNames": ["N"], "switchIds": ["SW1"]}
    if check_mode:
        assert result["check_mode_deploy_payloads"] == [expected_payload]
        assert events == ["dependencies", "detach"] + ([] if operation == "overridden" else ["delete"])
    else:
        assert events == ["dependencies", "detach", ("undeploy", expected_payload), "wait"] + ([] if operation == "overridden" else ["delete"])


@pytest.mark.parametrize(
    "network_status,attachment_status,attached,deploy,expected",
    [
        ("pending", "pending", True, True, [{"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}]),
        ("pending", None, None, True, [{"networkNames": ["BLUE_NET"]}]),
        (ConfigurationStatus.PENDING, None, None, True, [{"networkNames": ["BLUE_NET"]}]),
        ("deployed", "pending", False, True, [{"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}]),
        (ConfigurationStatus.DEPLOYED, ConfigurationStatus.PENDING, False, True, [{"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}]),
        ("deployed", "pending", False, False, []),
    ],
)
def test_pending_network_deploy_payload_respects_status_and_intent(network_status, attachment_status, attached, deploy, expected):
    manager = NetworkAttachmentManager(coordinator=_NetworkAttachmentCoordinator())
    rows = [] if attachment_status is None else [{"networkName": "BLUE_NET", "switchId": "FDO123", "attach": attached, "status": attachment_status}]
    manager.current_attachment_details_ignore_missing = lambda *_args: rows

    payloads = manager.build_pending_network_deploy_payloads(
        {"after": [{"network_name": "BLUE_NET", "network_status": network_status}]},
        [{"network_name": "BLUE_NET", "deploy": deploy}],
        {"config": []},
        _orchestrator().strategy,
    )

    assert payloads == expected


def test_planned_attach_payloads_ignore_api_empty_defaults():
    current = {
        ("BLUE_NET", "FDO123"): {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "vlanId": 2301,
            "attach": True,
            "status": "pending",
            "instanceValues": {},
            "extraConfig": "",
            "interfaces": [
                {
                    "mode": "access",
                    "interfaceRange": "Ethernet1/10",
                }
            ],
        }
    }
    desired = {
        ("BLUE_NET", "FDO123"): {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "vlanId": 2301,
            "attach": True,
            "interfaces": [
                {
                    "mode": "access",
                    "interfaceRange": "Ethernet1/10",
                }
            ],
        }
    }

    assert NetworkAttachmentManager.planned_attach_payloads(current, desired) == []


def test_planned_attach_payloads_detect_real_interface_change():
    current = {
        ("BLUE_NET", "FDO123"): {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "vlanId": 2301,
            "attach": True,
            "interfaces": [
                {
                    "mode": "access",
                    "interfaceRange": "Ethernet1/10",
                }
            ],
        }
    }
    desired_payload = {
        "networkName": "BLUE_NET",
        "switchId": "FDO123",
        "vlanId": 2301,
        "attach": True,
        "interfaces": [
            {
                "mode": "access",
                "interfaceRange": "Ethernet1/11",
            }
        ],
    }

    assert NetworkAttachmentManager.planned_attach_payloads(current, {("BLUE_NET", "FDO123"): desired_payload}) == [desired_payload]


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_merged_attachment_omitted_interfaces_preserve_existing_bindings(check_mode, strategy_cls):
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": "merged", "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    config = [
        {
            "network_name": "N",
            "network_mode": "layer3",
            "vrf_name": "BLUE",
            "deploy": False,
            "attach": [{"ip_address": "192.0.2.1", "deploy": False, "attachment_options": {"svi_enabled": True}}],
        }
    ]
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": strategy.get_argument_spec()}})
    result = validator.validate({"config": config})
    assert not result.error_messages
    assert result.validated_parameters["config"][0]["attach"][0]["interfaces"] is None
    parsed = coordinator._parse_config(result.validated_parameters["config"], strategy.config_model_cls, "merged")
    assert "interfaces" not in parsed[0]["attach"][0]

    manager = _RecordingNetworkAttachmentManager(coordinator)
    manager.resolve_switch_ids = lambda *_args: {"192.0.2.1": "SW1"}
    current_row = {
        "networkName": "N",
        "switchId": "SW1",
        "vlanId": 3266,
        "attach": True,
        "interfaces": [{"mode": "access", "interfaceRange": "Ethernet1/1"}],
        "instanceValues": {"sviEnabled": True},
    }
    current = {("N", "SW1"): current_row}
    module_args = {"state": "merged", "config": parsed}
    for unused_repeat in range(2):
        desired = manager.desired_attachment_map(module_args, strategy)
        assert "interfaces" not in desired[("N", "SW1")]
        assert manager.apply_phase(module_args, strategy, "post", desired=desired, current=current, attachment_details=[current_row]) == {}
    assert manager.posts == []


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_merged_attachment_options_only_update_carries_existing_interfaces(check_mode, strategy_cls):
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": "merged", "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    manager = NetworkAttachmentManager(coordinator) if check_mode else _RecordingNetworkAttachmentManager(coordinator)
    manager.resolve_switch_ids = lambda *_args: {"192.0.2.1": "SW1"}
    module_args = {
        "state": "merged",
        "config": [{"network_name": "N", "deploy": False, "attach": [{"ip_address": "192.0.2.1", "attachment_options": {"svi_enabled": True}}]}],
    }
    current_row = {
        "networkName": "N",
        "switchId": "SW1",
        "vlanId": 3266,
        "attach": True,
        "interfaces": [{"mode": "access", "interfaceRange": "Ethernet1/1"}],
        "instanceValues": {"sviEnabled": False},
    }
    desired = manager.desired_attachment_map(module_args, strategy)
    trace = manager.apply_phase(module_args, strategy, "post", desired=desired, current={("N", "SW1"): current_row}, attachment_details=[current_row])
    payload = trace["check_mode_attachment_payloads"][0] if check_mode else manager.posts[0][0][0]
    assert payload["instanceValues"] == {"sviEnabled": True}
    assert payload["vlanId"] == 3266
    assert payload["interfaces"] == current_row["interfaces"]
    assert manager._prepare_attachment_payloads(strategy, [payload])[0]["interfaces"] == current_row["interfaces"]
    if check_mode:
        assert trace["changed"] is True
    else:
        assert len(manager.posts) == 1

    updated_row = {**current_row, "instanceValues": payload["instanceValues"]}
    repeat = manager.apply_phase(
        module_args,
        strategy,
        "post",
        desired=manager.desired_attachment_map(module_args, strategy),
        current={("N", "SW1"): updated_row},
        attachment_details=[updated_row],
    )
    assert repeat == {}
    if not check_mode:
        assert len(manager.posts) == 1


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("explicit_empty", [False, True])
def test_new_switch_only_attachment_keeps_omitted_and_explicit_empty_interfaces_distinct(strategy_cls, explicit_empty):
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": "merged", "output_level": "normal"})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    attach = {"ip_address": "192.0.2.1"}
    if explicit_empty:
        attach["interfaces"] = []
    config = [{"network_name": "N", "network_mode": "layer2", "attach": [attach]}]
    validator = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": strategy.get_argument_spec()}})
    validated = validator.validate({"config": config})
    assert not validated.error_messages
    parsed = coordinator._parse_config(validated.validated_parameters["config"], strategy.config_model_cls, "merged")
    manager = NetworkAttachmentManager(coordinator)
    manager.resolve_switch_ids = lambda *_args: {"192.0.2.1": "SW1"}
    desired = manager.desired_attachment_map({"state": "merged", "config": parsed}, strategy)
    payload = manager.planned_attach_payloads({}, desired, state="merged")[0]
    assert ("interfaces" in payload) is explicit_empty
    if explicit_empty:
        assert payload["interfaces"] == []
    prepared = manager._prepare_attachment_payloads(strategy, [payload])[0]
    assert (prepared.get("interfaces") == []) is (explicit_empty or strategy.is_multicluster)

    current = {("N", "SW1"): {"networkName": "N", "switchId": "SW1", "attach": True, "interfaces": [{"mode": "access", "interfaceRange": "Ethernet1/1"}]}}
    if explicit_empty:
        assert manager.planned_attach_payloads(current, desired, state="merged")[0]["interfaces"] == []


def test_pending_network_status_is_not_delete_ready():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 0
    manager.current_attachment_details_ignore_missing = lambda *_args: []

    with pytest.raises(RuntimeError, match="Timed out waiting for networks"):
        manager.wait_for_networks_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )


def test_pending_attachment_status_is_not_delete_ready():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 0
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": "pending",
        }
    ]

    with pytest.raises(RuntimeError, match="Timed out waiting for network attachments"):
        manager.wait_for_attachments_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
        )


def test_deleted_attachment_phase_with_empty_targets_does_not_query_all_attachments():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise AssertionError(kwargs)

    class Coordinator:
        module = Module()

        def _new_network_orchestrator(self, *_args):
            raise AssertionError("empty deleted target set must not query all attachments")

    manager = NetworkAttachmentManager(coordinator=Coordinator())

    assert manager.apply_deleted_phase(
        {"config": [{"network_name": "MISSING_NET"}]},
        _orchestrator().strategy,
        network_names=[],
    ) == {"deploy_targets": {}}


def test_attachment_delete_wait_chunks_large_network_name_sets():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.wait_chunk_size = 2
    queried_chunks = []

    def query(_module_args, _strategy, names):
        queried_chunks.append(names)
        return []

    manager.current_attachment_details_ignore_missing = query

    manager.wait_for_attachments_delete_ready(
        {"config": [{"network_name": f"NET_{index}"} for index in range(5)]},
        _orchestrator().strategy,
    )

    assert queried_chunks == [["NET_0", "NET_1"], ["NET_2", "NET_3"], ["NET_4"]]


@pytest.mark.parametrize("wait_for_definition", [False, True])
def test_pending_attachment_delete_wait_retries_undeploy_by_resource_name(wait_for_definition):
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, *_args):
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 1
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": "pending",
        }
    ]
    deploy_payloads = []
    manager.deploy_network_attachments = lambda _module_args, _strategy, payload, undeploy=False: deploy_payloads.append((payload, undeploy))

    wait = manager.wait_for_networks_delete_ready if wait_for_definition else manager.wait_for_attachments_delete_ready
    with pytest.raises(RuntimeError, match="Timed out waiting for network"):
        wait(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )

    expected_payload = {"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}
    assert deploy_payloads == [(expected_payload, True)]


@pytest.mark.parametrize("wait_for_definition", [False, True])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("scope", ["switch", "resource"])
@pytest.mark.parametrize("has_switch_id", [False, True])
@pytest.mark.parametrize("config_includes_name", [False, True])
def test_network_delete_readiness_retry_preserves_requested_scope(wait_for_definition, strategy_cls, scope, has_switch_id, config_includes_name):
    """Both readiness loops keep the cleanup scope, including delete-all targets."""

    class Module:
        @staticmethod
        def fail_json(**kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()
        config_actions = ConfigActions(save=False, deploy=False, type=scope, provided=True)

        @staticmethod
        def _query_current_networks_by_names(_module_args, _strategy, names):
            assert names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}]

    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.undeploy_retry_attempts = 1
    row = {"networkName": "BLUE_NET", "attach": False, "status": "pending"}
    if has_switch_id:
        row["switchId"] = "SW1"
    manager.current_attachment_details_ignore_missing = lambda *_args: [row]
    deploy_calls = []
    manager.deploy_network_attachments = lambda _args, _strategy, payload, undeploy=False: deploy_calls.append((payload, undeploy))
    args = {"state": "deleted", "config": [{"network_name": "BLUE_NET"}] if config_includes_name else []}
    wait = manager.wait_for_networks_delete_ready if wait_for_definition else manager.wait_for_attachments_delete_ready

    with pytest.raises(RuntimeError, match="Timed out waiting for network"):
        wait(args, strategy, ["BLUE_NET"], deadline=0, timeout_seconds=0)

    if not has_switch_id:
        assert deploy_calls == []
    else:
        expected = {"networkNames": ["BLUE_NET"], "switchIds": ["SW1"]}
        assert deploy_calls == [(expected, True)]


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_pending_network_definition_without_switch_ids_does_not_widen_switch_retry(strategy_cls):
    """A pending definition alone cannot authorize a name-only switch retry."""

    class Module:
        @staticmethod
        def fail_json(**kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()
        config_actions = ConfigActions(save=False, deploy=False, type="switch", provided=True)

        @staticmethod
        def _query_current_networks_by_names(_module_args, _strategy, names):
            assert names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}]

    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.undeploy_retry_attempts = 1
    manager.current_attachment_details_ignore_missing = lambda *_args: []
    deploy_calls = []
    manager.deploy_network_attachments = lambda _args, _strategy, payload, undeploy=False: deploy_calls.append((payload, undeploy))

    with pytest.raises(RuntimeError, match="Timed out waiting for networks"):
        manager.wait_for_networks_delete_ready({"state": "deleted", "config": []}, strategy, ["BLUE_NET"], deadline=0, timeout_seconds=0)

    assert deploy_calls == []


def test_pending_network_delete_wait_retries_undeploy():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "pending"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 1
    manager.current_attachment_details_ignore_missing = lambda *_args: []
    deploy_payloads = []
    manager.deploy_network_attachments = lambda _module_args, _strategy, payload, undeploy=False: deploy_payloads.append((payload, undeploy))

    with pytest.raises(RuntimeError, match="Timed out waiting for networks"):
        manager.wait_for_networks_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )

    assert deploy_payloads == []


def test_network_delete_wait_allows_deployed_definition_after_detached_attachment_rows():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs)

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "deployed"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 0
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": "notApplicable",
        }
    ]

    manager.wait_for_networks_delete_ready(
        {"config": [{"network_name": "BLUE_NET"}]},
        _orchestrator().strategy,
        ["BLUE_NET"],
    )


def test_network_delete_wait_blocks_on_pending_attachment_even_when_network_status_is_ready():
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs)

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "notApplicable"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 0
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": "pending",
        }
    ]

    with pytest.raises(RuntimeError, match="last_attachment_blockers"):
        manager.wait_for_networks_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )


@pytest.mark.parametrize("status", ["failed", "outOfSync"])
def test_network_delete_wait_blocks_and_retries_failed_or_out_of_sync_attachment(status):
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs)

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": "notApplicable"}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 1
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": status,
        }
    ]
    deploy_payloads = []
    manager.deploy_network_attachments = lambda _module_args, _strategy, payload, undeploy=False: deploy_payloads.append((payload, undeploy))

    with pytest.raises(RuntimeError, match="last_attachment_blockers"):
        manager.wait_for_networks_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )

    assert deploy_payloads == [({"networkNames": ["BLUE_NET"], "switchIds": ["FDO123"]}, True)]


@pytest.mark.parametrize("status", ["failed", "outOfSync"])
def test_network_delete_wait_retries_and_blocks_failed_or_out_of_sync_network_status(status):
    class Module:
        params = {}

        def fail_json(self, **kwargs):
            raise RuntimeError(kwargs["msg"])

    class Coordinator:
        module = Module()

        def _query_current_networks_by_names(self, _module_args, _strategy, network_names):
            assert network_names == ["BLUE_NET"]
            return [{"networkName": "BLUE_NET", "networkStatus": status}]

    manager = NetworkAttachmentManager(coordinator=Coordinator())
    manager.wait_attempts = 1
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 1
    manager.current_attachment_details_ignore_missing = lambda *_args: [
        {
            "networkName": "BLUE_NET",
            "switchId": "FDO123",
            "attach": False,
            "status": "notApplicable",
        }
    ]
    deploy_payloads = []
    manager.deploy_network_attachments = lambda _module_args, _strategy, payload, undeploy=False: deploy_payloads.append((payload, undeploy))

    with pytest.raises(RuntimeError, match="Timed out waiting for networks"):
        manager.wait_for_networks_delete_ready(
            {"config": [{"network_name": "BLUE_NET"}]},
            _orchestrator().strategy,
            ["BLUE_NET"],
        )

    assert deploy_payloads == []


def test_network_response_omits_disable_rt_auto_without_normalizing_rt_auto():
    model = NDNetworkOrchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "BLUE_NET",
            "vrfName": "NA",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "l2Data": {
                "disableRtAuto": False,
                "vlanName": "BLUE_VLAN",
                "fabricData": {"enableIr": False},
            },
        }
    )
    config = model.to_config()

    assert config["network_mode"] == "layer2"
    assert "rt_auto" not in config["l2_data"]
    assert "rtAuto" not in config["l2_data"]
    assert "disableRtAuto" not in config["l2_data"]
    assert "enableIr" not in config["l2_data"]["fabric_data"]


def test_network_status_is_not_sent_in_write_payload_or_diff():
    current = NDNetworkOrchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "BLUE_NET",
            "vrfName": "NA",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "networkStatus": "pending",
        }
    )
    desired = NDNetworkOrchestrator.model_class.from_config(
        {
            "network_name": "BLUE_NET",
            "vrf_name": "NA",
            "network_type": "vxlanIbgp",
            "network_mode": "layer2",
        }
    )

    assert "networkStatus" not in current.to_payload()
    assert current.get_diff(desired, exclude_unset=True) is True


def test_network_gathered_output_uses_public_config_shape():
    model = NDNetworkOrchestrator.model_class.from_response(
        {
            "fabricName": "fab1",
            "networkName": "BLUE_NET",
            "networkStatus": "deployed",
            "displayName": "BLUE_NET",
            "vrfName": "BLUE_VRF",
            "networkId": 30001,
            "vlanId": 101,
            "networkType": "vxlanIbgp",
            "networkMode": "layer3",
            "vlanNetworkType": "normal",
            "l2Data": {
                "vlanName": "BLUE_VLAN",
                "fabricData": {
                    "multicastGroup": "239.1.1.11",
                    "dsVni": 50001,
                },
            },
            "l3Data": {
                "gatewayIpv4Address": "10.10.10.1/24",
                "gatewayIpv6Address": "2001:db8::1/64",
                "secondaryGatewayIpv4Collection": ["10.10.11.1/24"],
                "secondaryGatewayIpv6Collection": ["2001:db8:1::1/64"],
                "vlanInterfaceDescription": "blue svi",
                "mtu": 9000,
                "arpSuppression": True,
                "routingTag": 12345,
                "fabricData": {
                    "dhcpServers": [{"serverAddress": "10.1.1.10", "serverVrf": "management"}],
                    "loopbackId": 101,
                    "igmpVersion": 3,
                    "netflow": True,
                    "l2NetflowMonitor": "VLAN_MON",
                    "l3NetflowMonitor": "INT_MON",
                    "gatewayOnBorder": True,
                    "ipv4Trm": True,
                    "ipv6Trm": True,
                },
            },
        }
    )
    output = NDOutput(output_level="normal", state="gathered")
    output.assign(
        after=NDConfigCollection(NDNetworkOrchestrator.model_class, [model]),
        gathered_spec=NDNetworkOrchestrator.model_class.get_argument_spec()["config"]["options"],
    )

    gathered = output.format()["gathered"][0]

    for internal_key in ("fabric_name", "network_status", "network_type", "l2_data", "l3_data"):
        assert internal_key not in gathered
    assert gathered["network_name"] == "BLUE_NET"
    assert gathered["network_mode"] == "layer3"
    assert gathered["vlan_name"] == "BLUE_VLAN"
    assert gathered["multicast_group_address"] == "239.1.1.11"
    assert "ds_vni" not in model.to_gathered_config()
    assert gathered["gateway_ipv4_address"] == "10.10.10.1/24"
    assert gathered["interface_netflow_monitor"] == "INT_MON"
    NetworkConfigModel.from_config(gathered)


def _layer2_network_readback(vlan_network_type, with_igmp):
    return {
        "fabricName": "fab1",
        "networkName": "USERS",
        "networkType": "vxlanIbgp",
        "networkMode": "layer2",
        "vlanNetworkType": vlan_network_type,
        "vrfName": "NA",
        "networkId": 30001,
        "vlanId": 101,
        "l2Data": {"vlanName": "USERS", "fabricData": {"multicastGroup": "239.1.1.11"}},
        "l3Data": {
            "routingTag": 12345,
            "arpSuppression": False,
            "fabricData": {
                "netflow": False,
                "gatewayOnBorder": False,
                "ipv4Trm": False,
                "ipv6Trm": False,
                **({"igmpVersion": 3} if with_igmp else {}),
            },
        },
    }


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("vlan_network_type", ["normal", "privatePrimary"])
@pytest.mark.parametrize("with_igmp", [False, True], ids=["nd42-shaped", "nd43-shaped"])
def test_layer2_gathered_config_replays_without_controller_l3_echoes(state, vlan_network_type, with_igmp):
    model = NDNetworkOrchestrator.model_class.from_response(_layer2_network_readback(vlan_network_type, with_igmp))
    output = NDOutput(output_level="normal", state="gathered")
    output.assign(
        after=NDConfigCollection(NDNetworkOrchestrator.model_class, [model]),
        gathered_spec=NDNetworkOrchestrator.model_class.get_argument_spec()["config"]["options"],
    )
    gathered = output.format()["gathered"][0]
    assert gathered["network_mode"] == "layer2"
    assert gathered["vlan_name"] == "USERS"
    assert gathered["multicast_group_address"] == "239.1.1.11"
    assert not {"mtu", "arp_suppression", "routing_tag", "igmp_version", "gateway_on_border", "trm_enable", "ipv6_trm"} & gathered.keys()
    # Read-side diagnostics retain the controller block without inventing an MTU.
    assert "mtu" not in model.to_config()["l3_data"]
    assert "mtu" not in model.l3_data.model_fields_set
    orchestrator = _orchestrator()
    coordinator = NetworkWorkflowCoordinator(module=_Module({"output_level": "normal"}), strategy=orchestrator.strategy)
    validated = _validated_network_config([gathered])
    NetworkConfigModel.from_config(validated[0], context={"state": state})
    parsed = coordinator._parse_config(validated, orchestrator.strategy.config_model_cls, state)
    orchestrator.rest_send.params["state"] = crud_module_args({"state": state})["state"]
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data(parsed)[0])
    assert model.get_diff(proposed, exclude_unset=state == "merged")
    assert orchestrator._create_or_update_payload(proposed).get("l3Data") in (None, {"fabricData": {"netflow": False}})


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
@pytest.mark.parametrize("vlan_network_type", ["normal", "privatePrimary"])
@pytest.mark.parametrize("with_igmp", [False, True], ids=["nd42-shaped", "nd43-shaped"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_layer2_controller_l3_echo_does_not_trigger_state_machine_update(state, strategy_cls, vlan_network_type, with_igmp, check_mode):
    entry = {
        "network_name": "USERS",
        "network_mode": "layer2",
        "vlan_network_type": "normal" if vlan_network_type == "normal" else "primary",
        "network_id": 30001,
        "vlan_id": 101,
        "vlan_name": "USERS",
        "multicast_group_address": "239.1.1.11",
    }
    readback = _layer2_network_readback(vlan_network_type, with_igmp)
    if strategy_cls is MultisiteParentNetworkStrategy:
        entry.pop("multicast_group_address")
        readback["l2Data"]["fabricData"].pop("multicastGroup")
    effective_state = crud_module_args({"state": state})["state"]
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": effective_state, "config": [entry], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(
        rest_send=RestSend({"state": effective_state}),
        strategy=strategy,
        inventory=[readback],
    )
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
    sm.manage_state()
    assert not sm.results.changed
    assert sm.output.format()["changed"] is False
    assert not sm.sent
    assert not orchestrator.written_payloads
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("field,value,payload_key", [("vlan_name", "USERS_NEW", "vlanName"), ("multicast_group_address", "239.1.1.12", "multicastGroup")])
def test_layer2_real_update_remains_actionable_despite_controller_l3_echo(state, field, value, payload_key):
    entry = {
        "network_name": "USERS",
        "network_mode": "layer2",
        "network_id": 30001,
        "vlan_id": 101,
        "vlan_name": "USERS",
        "multicast_group_address": "239.1.1.11",
        field: value,
    }
    module = _Module({"state": state, "config": [entry], "output_level": "normal"})
    strategy = StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(
        rest_send=RestSend({"state": state}), strategy=strategy, inventory=[_layer2_network_readback("normal", True)]
    )
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=orchestrator.prepare_config_data(parsed))
    sm.manage_state()
    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == 1
    payload = orchestrator.written_payloads[0]
    target = payload["l2Data"]["fabricData"] if field == "multicast_group_address" else payload["l2Data"]
    assert target[payload_key] == value
    assert payload.get("l3Data") in (None, {"fabricData": {"netflow": False}})
    assert orchestrator.model_class.from_response(payload).get_diff(sm.proposed.get("USERS"), exclude_unset=state == "merged")


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy])
@pytest.mark.parametrize("vlan_network_type", ["normal", "primary"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_layer2_vlan_netflow_survives_prepare_payload_gather_and_repeat(state, strategy_cls, vlan_network_type, check_mode):
    """Exercise NetFlow through the real CRUD comparison and replay public gathered configuration."""
    entry = {
        "network_name": "USERS",
        "network_mode": "layer2",
        "vlan_network_type": vlan_network_type,
        "network_id": 30001,
        "vlan_id": 101,
        "netflow_enable": True,
        "vlan_netflow_monitor": "VLAN_MON",
    }
    effective_state = crud_module_args({"state": state})["state"]
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": effective_state, "config": [entry], "output_level": "normal"})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, state)
    orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": effective_state}), strategy=strategy, inventory=[])
    prepared = orchestrator.prepare_config_data(parsed)
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=prepared)
    sm.manage_state()
    assert sm.sent.get("USERS") is not None
    assert sm.output.format()["changed"] is True
    expected = {"fabricData": {"netflow": True, "l2NetflowMonitor": "VLAN_MON"}}
    payload = orchestrator._create_or_update_payload(sm.proposed.get("USERS"))
    assert payload["l3Data"] == expected
    assert bool(orchestrator.written_payloads) is not check_mode
    assert orchestrator.query_count == 1

    readback = {**payload, "l3Data": {**expected, "mtu": 9216, "arpSuppression": False}}
    model = orchestrator.model_class.from_response(readback)
    gathered = model.to_gathered_config()
    assert gathered["netflow_enable"] is True
    assert gathered["vlan_netflow_monitor"] == "VLAN_MON"
    assert "mtu" not in gathered
    NetworkConfigModel.from_config(_validated_network_config([gathered])[0], context={"state": state})
    repeated = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": effective_state}), strategy=strategy, inventory=[readback])
    repeat_sm = NDStateMachine(module=module, model_orchestrator=repeated, config=prepared)
    repeat_sm.manage_state()
    assert not repeat_sm.results.changed
    assert not repeated.written_payloads
    assert repeated.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("vlan_network_type", ["community", "isolated"])
def test_secondary_pvlan_gathered_output_replays_public_config(state, vlan_network_type):
    """Rebuild public PVLAN configuration without exposing internal custom-template controls."""
    orchestrator = _orchestrator()
    orchestrator.rest_send.params["state"] = crud_module_args({"state": state})["state"]
    entry = {
        "network_name": "SECONDARY",
        "network_id": 30002,
        "vlan_id": 102,
        "vlan_network_type": vlan_network_type,
        "primary_network_id": 30001,
        "vlan_name": "SECONDARY_VLAN",
        "multicast_group_address": "239.1.1.22",
    }
    prepared = orchestrator.prepare_config_data([NetworkConfigModel.from_config(entry).to_config(exclude_unset=True)])[0]
    proposed = orchestrator.model_class.from_config(prepared)
    readback = orchestrator._normalize_query_network_item(orchestrator._create_or_update_payload(proposed))
    readback["networkStatus"] = "deployed"
    current = orchestrator.model_class.from_response(readback)
    gathered = current.to_gathered_config()
    assert gathered["vlan_network_type"] == vlan_network_type
    assert gathered["primary_network_id"] == 30001
    assert gathered["vlan_id"] == 102
    assert gathered["vlan_name"] == "SECONDARY_VLAN"
    assert gathered["multicast_group_address"] == "239.1.1.22"
    assert not {"vrf_name", "x_connect", "ds_vni", "network_template_name", "network_extension_template_name", "network_template_config"} & gathered.keys()
    validated = _validated_network_config([gathered])[0]
    replay = NetworkConfigModel.from_config(validated, context={"state": state}).to_config(exclude_unset=True)
    replay_model = orchestrator.model_class.from_config(orchestrator.prepare_config_data([replay])[0])
    assert current.get_diff(replay_model, exclude_unset=state == "merged")
    wire = orchestrator._create_or_update_payload(replay_model)
    assert "vlanId" not in wire
    assert wire["networkTemplateConfig"]["vlanId"] == "102"


@pytest.mark.parametrize("network_mode", ["layer2", "layer2WithVrf", "layer3"])
def test_template_normalization_fills_gaps_without_overwriting_explicit_data(network_mode):
    """Prefer explicit API identity, mode, and nested fields over incomplete template values."""
    row = {
        "networkName": "USERS",
        "networkType": "vxlanIbgp",
        "networkMode": network_mode,
        "networkId": 30001,
        "vlanNetworkType": "normal",
        "l2Data": {"vlanName": "ACTUAL", "fabricData": {"multicastGroup": "239.1.1.1"}},
        "l3Data": {"mtu": 9100, "gatewayIpv4Address": "192.0.2.1/24", "fabricData": {"netflow": True, "ipv4Trm": True}},
        "networkTemplateConfig": {
            "isLayer2Only": "true",
            "segmentId": "40001",
            "vlanName": "TEMPLATE",
            "mtu": "9000",
            "ENABLE_NETFLOW": "false",
            "l2NetflowMonitor": "VLAN_MON",
            "type": "Community",
        },
    }
    normalized = _orchestrator()._normalize_query_network_item(row)
    assert "network_mode" not in normalized
    assert normalized["networkMode"] == network_mode
    assert normalized["networkId"] == 30001
    assert normalized["vlanNetworkType"] == "normal"
    assert normalized["l2Data"] == row["l2Data"]
    assert normalized["l3Data"] == {**row["l3Data"], "fabricData": {"netflow": True, "ipv4Trm": True, "l2NetflowMonitor": "VLAN_MON"}}
    assert _orchestrator().model_class.from_response(normalized).network_mode == network_mode
    assert row["l3Data"]["fabricData"] == {"netflow": True, "ipv4Trm": True}


def test_template_without_mode_evidence_does_not_invent_layer3():
    """Do not infer a mode from a missing isLayer2Only template field."""
    normalized = _orchestrator()._normalize_query_network_item(
        {"networkName": "CUSTOM", "networkType": "userDefined", "networkTemplateConfig": {"mtu": "9000"}}
    )
    assert "network_mode" not in normalized
    assert "networkMode" not in normalized
    assert normalized["l3Data"]["mtu"] == 9000


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy])
def test_sparse_x_connect_rejects_existing_routed_mode_before_writes(check_mode, network_mode, strategy_cls):
    """Validate cross-connect after inherited mode resolution without another inventory read."""
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "USERS", "x_connect": True}],
        [{"fabricName": "fab1", "networkName": "USERS", "networkType": "vxlanIbgp", "networkMode": network_mode, "vrfName": "T"}],
        check_mode,
        strategy_cls,
    )
    with pytest.raises(ValueError, match="x_connect is only valid for layer2 networks"):
        coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert not orchestrator.written_payloads
    assert orchestrator.query_count == 1


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy])
def test_layer2_explicit_netflow_disable_remains_actionable_and_converges(state, strategy_cls):
    """Send an explicit false value and compare the disabled readback without L3-only noise."""
    entry = {"network_name": "USERS", "network_mode": "layer2", "network_id": 30001, "vlan_id": 101, "netflow_enable": False}
    effective_state = crud_module_args({"state": state})["state"]
    strategy = strategy_cls(fabric_name="fab1", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"state": effective_state, "config": [entry], "output_level": "normal"})
    coordinator = NetworkWorkflowCoordinator(module=module, strategy=strategy)
    parsed = coordinator._parse_config(_validated_network_config([entry]), strategy.config_model_cls, state)
    readback = {
        "fabricName": "fab1",
        "networkName": "USERS",
        "networkType": "vxlanIbgp",
        "networkMode": "layer2",
        "vrfName": "NA",
        "networkId": 30001,
        "vlanId": 101,
        "vlanNetworkType": "normal",
        "l3Data": {"fabricData": {"netflow": True}},
    }
    orchestrator = _LayerValidationNetworkOrchestrator(rest_send=RestSend({"state": effective_state}), strategy=strategy, inventory=[readback])
    prepared = orchestrator.prepare_config_data(parsed)
    sm = NDStateMachine(module=module, model_orchestrator=orchestrator, config=prepared)
    sm.manage_state()
    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == 1
    payload = orchestrator.written_payloads[0]
    assert payload["l3Data"] == {"fabricData": {"netflow": False}}
    current = orchestrator.model_class.from_response(payload)
    assert current.get_diff(sm.proposed.get("USERS"), exclude_unset=state == "merged")
    assert orchestrator.query_count == 1


def test_sparse_layer2_rename_preserves_existing_vlan_netflow():
    """A merged L2 rename must preserve omitted NetFlow state and monitor settings."""
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "USERS", "vlan_name": "NEW_NAME"}],
        [
            {
                "fabricName": "fab1",
                "networkName": "USERS",
                "networkType": "vxlanIbgp",
                "networkMode": "layer2",
                "vrfName": "NA",
                "l2Data": {"vlanName": "OLD_NAME"},
                "l3Data": {"mtu": 9216, "fabricData": {"netflow": True, "l2NetflowMonitor": "VLAN_MON"}},
            }
        ],
        False,
    )
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    sm.manage_state()
    assert len(orchestrator.written_payloads) == 1
    payload = orchestrator.written_payloads[0]
    assert payload["l2Data"]["vlanName"] == "NEW_NAME"
    assert payload["l3Data"] == {"fabricData": {"netflow": True, "l2NetflowMonitor": "VLAN_MON"}}
    assert orchestrator.query_count == 1


def test_mcfg_layer2_netflow_payload_is_not_changed_without_onemanage_evidence():
    """Leave OneManage parent NetFlow behavior outside the Manage-only correction."""
    orchestrator = _mcfg_parent_orchestrator()
    entry = {"network_name": "USERS", "network_mode": "layer2", "network_id": 30001, "netflow_enable": True, "vlan_netflow_monitor": "VLAN_MON"}
    prepared = orchestrator.prepare_config_data([entry])[0]
    payload = orchestrator._create_or_update_payload(orchestrator.model_class.from_config(prepared))
    assert payload["l3Data"] == orchestrator._mcfg_parent_default_l3_data()


@pytest.mark.parametrize("network_type", ["routed", "aimlRouted", "classicLanEnhanced"])
def test_layer2_classic_or_routed_preparation_is_unchanged(network_type):
    """Keep unverified non-VXLAN Layer-2 behavior outside the NetFlow correction."""
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "replaced"}),
        strategy=StandaloneNetworkStrategy(fabric_name="fab1", fabric_data={"managementType": network_type}),
    )
    prepared = orchestrator.prepare_config_data([{"network_name": "USERS", "network_mode": "layer2", "vlan_id": 101}])[0]
    assert "l3_data" not in prepared


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("network_mode", ["layer2", "layer3"])
@pytest.mark.parametrize("multicluster", [False, True])
@pytest.mark.parametrize("enabled", [False, True])
def test_child_authoritative_options_survive_an_omitted_l3_readback_block(state, network_mode, multicluster, enabled):
    strategy = ChildNetworkStrategy(fabric_name="child1", fabric_data={"managementType": "vxlanIbgp"}, cluster_name="remote" if multicluster else None)
    assert strategy.is_multicluster is multicluster
    orchestrator = NDNetworkOrchestrator(rest_send=RestSend({"state": state}), strategy=strategy)
    entry = {"network_name": "USERS", "network_mode": network_mode, "netflow_enable": enabled}
    if enabled:
        entry["vlan_netflow_monitor"] = "VLAN_MON"
    current = orchestrator.model_class.from_response(
        {
            "fabricName": "child1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": network_mode,
            "vrfName": "BLUE" if network_mode == "layer3" else "NA",
            "networkId": 50001,
            "vlanId": 2001,
            "l2Data": {"vlanName": "INHERITED"},
        }
    )
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([entry])[0])
    sm = SimpleNamespace(existing=NDConfigCollection(orchestrator.model_class, [current]), proposed=NDConfigCollection(orchestrator.model_class, [proposed]))
    NetworkWorkflowCoordinator._resolve_proposed_networks(sm, [entry], state, strategy)
    effective = sm.proposed.get("USERS")
    assert current.l3_data is None
    assert effective.l2_data.vlan_name == "INHERITED"
    if not enabled:
        assert sm.existing.get_diff_config(effective) == "no_diff"
        return
    assert effective.l3_data.fabric_data.netflow is True
    assert effective.l3_data.fabric_data.vlan_netflow_monitor == "VLAN_MON"
    assert effective.l3_data.mtu is None
    assert effective.l3_data.arp_suppression is None
    assert sm.existing.get_diff_config(effective) == "changed"
    wire = orchestrator._create_or_update_payload(effective)
    assert wire["l3Data"]["fabricData"]["netflow"] is True
    assert wire["l3Data"]["fabricData"]["l2NetflowMonitor"] == "VLAN_MON"
    assert "mtu" not in wire["l3Data"] and "arpSuppression" not in wire["l3Data"]
    saved = {**current.to_payload(), "networkMode": network_mode, "l3Data": wire["l3Data"]}
    observed = orchestrator.model_class.from_response(saved)
    repeated = orchestrator.model_class.from_config(orchestrator.prepare_config_data([entry])[0])
    sm.existing = NDConfigCollection(orchestrator.model_class, [observed])
    sm.proposed = NDConfigCollection(orchestrator.model_class, [repeated])
    NetworkWorkflowCoordinator._resolve_proposed_networks(sm, [entry], state, strategy)
    assert sm.existing.get_diff_config(sm.proposed.get("USERS")) == "no_diff"


@pytest.mark.parametrize("netflow", [False, True])
def test_layer2_child_update_preserves_requested_vlan_netflow(netflow):
    """Keep child deltas through sparse preparation, typed merging, and final payload projection."""
    orchestrator = NDNetworkOrchestrator(
        rest_send=RestSend({"state": "merged"}),
        strategy=ChildNetworkStrategy(fabric_name="child1", fabric_data={"managementType": "vxlanIbgp"}),
    )
    entry = {"network_name": "USERS", "network_mode": "layer2", "netflow_enable": netflow}
    if netflow:
        entry["vlan_netflow_monitor"] = "VLAN_MON"
    proposed = orchestrator.model_class.from_config(orchestrator.prepare_config_data([entry])[0])
    existing = orchestrator.model_class.from_response(
        {
            "fabricName": "child1",
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": "layer2",
            "vrfName": "NA",
            "l3Data": {"mtu": 9000, "fabricData": {"netflow": not netflow, "ipv4Trm": False}},
        }
    )
    merged = existing.merge(proposed)
    payload = orchestrator._create_or_update_payload(merged)
    expected = {"netflow": netflow, **({"l2NetflowMonitor": "VLAN_MON"} if netflow else {})}
    assert payload["l3Data"] == {"fabricData": expected}
    assert orchestrator.model_class.from_response(payload).get_diff(proposed, exclude_unset=True)


def test_transform_l3_network_payload_uses_l3_data_fabric_data():
    payload = _orchestrator().prepare_config_data(
        [
            {
                "network_name": "GREEN_NET",
                "network_mode": "layer3",
                "vrf_name": "Tenant_A",
                "network_id": 50001,
                "vlan_id": 3001,
                "gateway_ipv4_address": "192.0.2.1/24",
                "trm_enable": True,
                "netflow_enable": True,
                "vlan_netflow_monitor": "L2_MON",
                "interface_netflow_monitor": "L3_MON",
            }
        ]
    )[0]

    assert payload["network_mode"] == "layer3"
    assert payload["vrf_name"] == "Tenant_A"
    assert payload["l3_data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert payload["l3_data"]["fabricData"]["ipv4Trm"] is True
    assert payload["l3_data"]["fabricData"]["netflow"] is True
    assert payload["l3_data"]["fabricData"]["l2NetflowMonitor"] == "L2_MON"
    assert payload["l3_data"]["fabricData"]["l3NetflowMonitor"] == "L3_MON"


def test_transform_l3_network_payload_defaults_trm_flags_when_unset():
    orchestrator = _orchestrator()
    prepared = orchestrator.prepare_config_data(
        [
            {
                "network_name": "GREEN_NET",
                "network_mode": "layer3",
                "vrf_name": "Tenant_A",
                "gateway_ipv4_address": "192.0.2.1/24",
            }
        ]
    )[0]

    model = orchestrator.model_class.from_config(prepared)
    payload = orchestrator._create_or_update_payload(model)
    assert payload["l3Data"]["mtu"] == 9216
    assert payload["l3Data"]["fabricData"]["netflow"] is False
    assert payload["l3Data"]["fabricData"]["gatewayOnBorder"] is False
    assert payload["l3Data"]["fabricData"]["ipv4Trm"] is False
    assert payload["l3Data"]["fabricData"]["ipv6Trm"] is False


def test_network_netflow_monitors_require_netflow_enable():
    with pytest.raises(ValueError, match="netflow monitor fields require netflow_enable=true"):
        NetworkConfigModel.from_config(
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer3",
                "vrf_name": "BLUE_VRF",
                "vlan_netflow_monitor": "L2_MON",
            }
        )


def test_network_igmp_version_requires_trm_enable():
    with pytest.raises(ValueError, match="igmp_version requires trm_enable=true"):
        NetworkConfigModel.from_config(
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer3",
                "vrf_name": "BLUE_VRF",
                "igmp_version": 3,
            }
        )

    model = NetworkConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer3",
            "vrf_name": "BLUE_VRF",
            "igmp_version": 3,
            "trm_enable": True,
        }
    )

    assert model.igmp_version == 3
    assert model.trm_enable is True


def test_child_network_igmp_version_requires_trm_enable():
    with pytest.raises(ValueError, match="igmp_version requires trm_enable=true"):
        NetworkParentConfigModel.from_config(
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer3",
                "vrf_name": "BLUE_VRF",
                "child_fabric_config": [
                    {
                        "fabric_name": "child1",
                        "igmp_version": 3,
                    }
                ],
            }
        )

    model = NetworkParentConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer3",
            "vrf_name": "BLUE_VRF",
            "child_fabric_config": [
                {
                    "fabric_name": "child1",
                    "igmp_version": 3,
                    "trm_enable": True,
                }
            ],
        }
    )

    assert model.child_fabric_config[0].igmp_version == 3
    assert model.child_fabric_config[0].trm_enable is True


def test_network_interface_netflow_monitor_rejects_layer2_only():
    with pytest.raises(ValueError, match="interface_netflow_monitor is not valid for layer2 networks"):
        NetworkConfigModel.from_config(
            {
                "network_name": "BLUE_NET",
                "network_mode": "layer2",
                "netflow_enable": True,
                "interface_netflow_monitor": "L3_MON",
            }
        )


def test_network_netflow_monitor_empty_strings_are_omitted():
    model = NetworkConfigModel.from_config(
        {
            "network_name": "BLUE_NET",
            "network_mode": "layer3",
            "vrf_name": "BLUE_VRF",
            "l2NetflowMonitor": "",
            "l3NetflowMonitor": "",
        }
    )

    assert model.vlan_netflow_monitor is None
    assert model.interface_netflow_monitor is None


@pytest.mark.parametrize(
    "response,expected",
    [
        ([{"networkName": "N"}], [{"networkName": "N"}]),
        ({"networks": [{"networkName": "N"}]}, [{"networkName": "N"}]),
        ({"items": [{"networkName": "N"}]}, [{"networkName": "N"}]),
        ({"unexpected": 1}, []),
        (None, []),
    ],
)
def test_network_scoped_query_result_shapes(response, expected):
    coordinator = NetworkWorkflowCoordinator(_Module({"config": [], "state": "deleted"}), _orchestrator().strategy)

    class Orchestrator:
        def query_by_names(self, names):
            assert names == ["N"]
            return response

    coordinator._new_network_orchestrator = lambda *_args: (Orchestrator(), None)
    assert coordinator._query_current_networks_by_names({"state": "deleted"}, coordinator.strategy, ["N"]) == expected


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_delete_wait_facade_forwards_only_outside_check_mode(check_mode):
    module = _Module({"state": "deleted", "config": []})
    module.check_mode = check_mode
    coordinator = NetworkWorkflowCoordinator(module, _orchestrator().strategy)
    calls = []

    class Attachments:
        def wait_for_networks_delete_ready(self, *args):
            calls.append(("networks", args))

        def wait_for_attachments_delete_ready(self, *args):
            calls.append(("attachments", args))

        def delete_wait_deadline(self, count):
            return count + 1, count

    coordinator._attachments = Attachments()
    coordinator._wait_for_networks_delete_ready({}, coordinator.strategy, ["N"], 10, 2)
    coordinator._wait_for_network_attachments_delete_ready({}, coordinator.strategy, ["N"], 10, 2)
    assert coordinator._network_delete_wait_deadline(3) == (4, 3)
    assert [name for name, _args in calls] == ([] if check_mode else ["networks", "attachments"])


@pytest.mark.parametrize(
    "scope,scoped_error,expected",
    [
        ([], False, [{"networkName": "N"}]),
        (["N"], False, [{"networkName": "N"}]),
        (["N"], True, [{"networkName": "N"}]),
    ],
)
def test_network_query_all_scoped_fallback_uses_one_unfiltered_read_when_needed(scope, scoped_error, expected, monkeypatch):
    orchestrator = _orchestrator()
    calls = []
    orchestrator._query_scope_network_names = lambda: scope

    def unfiltered():
        calls.append("unfiltered")
        return [{"networkName": "N"}]

    def scoped(_names):
        calls.append("scoped")
        if scoped_error:
            raise RuntimeError("scoped unavailable")
        return expected

    orchestrator._query_all_unfiltered = unfiltered
    monkeypatch.setattr(NDNetworkOrchestrator, "query_by_names", lambda _self, names: scoped(names))
    assert orchestrator.query_all() == expected
    assert calls == (["unfiltered"] if not scope else ["scoped", "unfiltered"] if scoped_error else ["scoped"])


def test_network_query_all_unfiltered_error_keeps_cause():
    orchestrator = _orchestrator()
    orchestrator._query_scope_network_names = lambda: []

    def fail():
        raise RuntimeError("controller unavailable")

    orchestrator._query_all_unfiltered = fail
    with pytest.raises(Exception, match="Query all networks failed: controller unavailable"):
        orchestrator.query_all()


@pytest.mark.parametrize(
    "config,state,expected",
    [
        ("not-a-dict", "merged", False),
        ({"network_name": "N", "vlan_network_type": "community", "vlan_id": 100}, "merged", True),
        ({"network_name": "N", "vlan_id": 100}, "merged", True),
    ],
)
def test_network_omitted_layer_defer_decision(config, state, expected):
    assert NDNetworkOrchestrator.should_defer_omitted_network_mode(config, state) is expected


def test_network_payload_helpers_preserve_sparse_and_reject_unknown_vlan_type():
    orchestrator = _orchestrator()
    assert orchestrator.query_by_names([]) == []
    assert orchestrator.prepare_config_data("not-a-list") == "not-a-list"
    assert orchestrator._template_config_string(None) == ""
    assert orchestrator._template_config_string(False) == "false"
    assert orchestrator._template_config_string(True) == "true"
    with pytest.raises(ValueError, match="vlan_network_type must be one of"):
        orchestrator._normalize_vlan_network_type("unknown")


def test_mcfg_parent_omitted_defaults_are_stripped_without_removing_explicit_fields():
    data = {
        "vlan_id": 100,
        "l2_data": {"vlanName": "N", "xConnect": False, "fabricData": {}},
        "l3_data": {"fabricData": {"gatewayOnBorder": False, "ipv4Trm": False, "ipv6Trm": False, "netflow": False}},
    }
    NDNetworkOrchestrator._remove_mcfg_parent_non_echoed_fields(data, {})
    assert data == {}
    explicit = {
        "l2_data": {"xConnect": False},
        "l3_data": {"fabricData": {"netflow": False}},
    }
    NDNetworkOrchestrator._remove_mcfg_parent_non_echoed_fields(explicit, {"x_connect": False, "netflow_enable": False})
    assert explicit == {"l2_data": {"xConnect": False}, "l3_data": {"fabricData": {"netflow": False}}}


def test_network_attachment_payload_helpers_keep_omission_and_explicit_mapping():
    manager = NetworkAttachmentManager(_NetworkAttachmentCoordinator())
    assert manager._attachment_interfaces({}) is None
    assert manager._attachment_interfaces({"interfaces": []}) == []
    assert manager._attachment_interfaces(
        {"interfaces": [{"interface_range": "Ethernet1/1", "mode": "access", "mapping_type": "single", "customer_vlan": 10}]}
    ) == [{"mode": "access", "interfaceRange": "Ethernet1/1", "mapping": {"mappingType": "single", "customerVlan": 10}}]
    assert manager.attachment_instance_values({}) == {}
    assert manager._interfaces_for_controller(None, "4.3.1") is None
    assert manager._interfaces_for_controller([None, {"mode": "pvlan_host"}], "4.3.1") == [None, {"mode": "pvlanHost"}]
    assert manager._payloads_for_controller([{"networkName": "N"}], "4.3.1") == [{"networkName": "N"}]


@pytest.mark.parametrize("wait_kind", ["attachments", "networks"])
def test_network_delete_wait_times_out_with_controller_blockers(wait_kind):
    coordinator = _NetworkAttachmentCoordinator()
    coordinator.module = _Module({"state": "deleted", "config": []})
    coordinator._query_current_networks_by_names = lambda *_args: [{"networkName": "N", "networkStatus": "pending"}]
    manager = NetworkAttachmentManager(coordinator)
    manager.undeploy_retry_attempts = 0
    manager.delete_wait_deadline = lambda _count: (0, 0)
    manager._current_attachment_details_for_wait = lambda *_args: [
        {"networkName": "OTHER", "switchId": "S2", "attach": True, "status": "pending"},
        {"networkName": "N", "switchId": "S1", "attach": True, "status": "pending"},
    ]
    strategy = _orchestrator().strategy
    assert manager._delete_wait_timeout(1) > 0
    if wait_kind == "networks":
        manager.wait_for_networks_delete_ready({}, strategy, [])
        with pytest.raises(AssertionError, match="Timed out waiting for networks"):
            manager.wait_for_networks_delete_ready({}, strategy, ["N"])
    else:
        manager.wait_for_attachments_delete_ready({}, strategy, [])
        with pytest.raises(AssertionError, match="Timed out waiting for network attachments"):
            manager.wait_for_attachments_delete_ready({}, strategy, ["N"])


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_network_state_machine_setup_restores_params_after_validation(state, monkeypatch):
    from types import SimpleNamespace

    module = _Module({"config": [{"network_name": "ORIGINAL"}], "state": "original"})
    coordinator = NetworkWorkflowCoordinator(module, _orchestrator().strategy)
    snapshot = SimpleNamespace(existing={}, proposed={}, state=state)
    calls = []
    monkeypatch.setattr(coordinator_mod, "NDStateMachine", lambda **_kwargs: snapshot)
    monkeypatch.setattr(coordinator, "_resolve_proposed_networks", lambda *_args: calls.append("resolve"))
    sm, original_config, original_state = coordinator._new_state_machine(
        {"state": state, "config": [{"network_name": "N", "network_mode": "layer2"}]}, coordinator.strategy
    )
    assert sm is snapshot
    assert calls == ["resolve"]
    coordinator._restore_state_machine_params(original_config, original_state)
    assert module.params == {"config": [{"network_name": "ORIGINAL"}], "state": "original"}


def test_network_state_machine_setup_restores_params_on_constructor_failure(monkeypatch):
    module = _Module({"config": [{"network_name": "ORIGINAL"}], "state": "original"})
    coordinator = NetworkWorkflowCoordinator(module, _orchestrator().strategy)

    def fail(**_kwargs):
        raise RuntimeError("query unavailable")

    monkeypatch.setattr(coordinator_mod, "NDStateMachine", fail)
    with pytest.raises(RuntimeError, match="query unavailable"):
        coordinator._new_state_machine({"state": "merged", "config": [{"network_name": "N", "network_mode": "layer2"}]})
    assert module.params == {"config": [{"network_name": "ORIGINAL"}], "state": "original"}


def test_network_merged_layer_resolution_updates_cached_proposal():
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [{"network_name": "N", "vlan_name": "NEW"}],
        [{"networkName": "N", "networkType": "vxlanIbgp", "networkMode": "layer2", "vrfName": "NA"}],
        True,
    )
    assert sm.proposed.get("N").network_mode is None
    coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert sm.proposed.get("N").network_mode == "layer2"


def test_network_merged_layer_resolution_leaves_unresolved_proposal_unchanged():
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([{"network_name": "N", "vlan_id": 100}], [], True)
    with patch.object(orchestrator.strategy.config_model_cls, "from_config", return_value=SimpleNamespace(network_mode=None)):
        coordinator._resolve_proposed_networks(sm, parsed, "merged", orchestrator.strategy)
    assert sm.proposed.get("N").network_mode is None


def test_network_child_task_retains_explicit_child_layer():
    coordinator = NetworkWorkflowCoordinator(_Module({"state": "merged", "config": []}), _ParentStrategy())
    existing = {"child1": {"module_args": {"config": []}, "network_list": []}}
    tasks = coordinator._accumulate_child_task(
        {"network_name": "N", "network_mode": "layer3"},
        {"fabric_name": "child1", "network_mode": "layer2"},
        existing,
        {},
        "merged",
    )
    assert tasks["child1"]["module_args"]["config"] == [{"network_name": "N", "network_mode": "layer2"}]


@pytest.mark.parametrize("wait_kind", ["attachments", "networks"])
def test_network_delete_wait_observes_pending_then_ready(wait_kind):
    coordinator = _NetworkAttachmentCoordinator()
    coordinator.module = _Module({"state": "deleted", "config": []})
    coordinator._query_current_networks_by_names = lambda *_args: [{"networkName": "N", "networkStatus": "notApplicable"}]
    manager = NetworkAttachmentManager(coordinator)
    manager.wait_delay = 0
    manager.undeploy_retry_attempts = 1 if wait_kind == "networks" else 0
    polls = []
    manager._current_attachment_details_for_wait = lambda *_args: polls.append("poll") or (
        [{"networkName": "N", "attach": True, "status": "pending"}] if len(polls) == 1 else []
    )
    manager.build_delete_deploy_payloads = lambda *_args, **_kwargs: []
    with patch("ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_attachment_manager.time.sleep") as sleep:
        if wait_kind == "networks":
            manager.wait_for_networks_delete_ready({}, _orchestrator().strategy, ["N"], float("inf"), 1)
        else:
            manager.wait_for_attachments_delete_ready({}, _orchestrator().strategy, ["N"], float("inf"), 1)
    assert polls == ["poll", "poll"]
    sleep.assert_called_once_with(0)


def test_network_orchestrator_payload_branches_keep_supported_fields():
    from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.network_data_models import VxlanIbgpNetworkModel

    orchestrator = _orchestrator()
    assert orchestrator._network_mode({"network_name": "N"}) == "layer3"
    assert orchestrator._l3_data({"mtu": 9000, "network_mode": "layer3"}, "routed")["mtu"] == 9000
    l2 = VxlanIbgpNetworkModel(networkName="N", networkMode="layer2", l3Data={"mtu": 9000})
    assert "l3Data" not in orchestrator._create_or_update_payload(l2)

    mcfg = _mcfg_parent_orchestrator()
    secondary = VxlanIbgpNetworkModel(networkName="N", networkMode="layer2", vlanNetworkType="privateSecondaryCommunity", l3Data={"mtu": 9000})
    assert "l3Data" not in mcfg._mcfg_parent_network_payload(secondary)
    normalized = mcfg._normalize_query_network_item(
        {"networkName": "N", "l3Data": {"secondaryGatewayIpv4Collection": [], "secondaryGatewayIpv6Collection": [], "mtu": 9000}}
    )
    assert normalized["l3Data"] == {"mtu": 9000}


def test_private_secondary_payload_omits_unrequested_optional_fields():
    orchestrator = _orchestrator()
    data = orchestrator._private_secondary_payload_model_data(
        {"network_name": "N", "network_id": 30000, "vlan_id": 100},
        "FAB",
        "privateSecondaryCommunity",
        {"network_name": "N", "network_id": 30000},
    )
    assert data["network_template_config"]["type"] == "Community"
    assert "vlanName" not in data["network_template_config"]
    assert "mcastGroup" not in data["network_template_config"]
    assert "primary_network_id" not in data
    assert "l2_data" not in data


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy])
@pytest.mark.parametrize("replication", ["multicast", "ingress"])
def test_private_secondary_omits_template_replication_and_keeps_multicast_intent(role, strategy_cls, replication):
    orchestrator = _orchestrator()
    fabric_data = {"managementType": "vxlanIbgp", "manageFabricDetails": {"management": {"replicationMode": replication}}}
    orchestrator.strategy = strategy_cls(fabric_name="fab1", fabric_data=fabric_data)
    entry = {"network_name": "N", "vlan_network_type": role, "primary_network_id": 30000}
    if replication != "ingress":
        entry["multicast_group_address"] = "239.1.1.78"
    data = orchestrator.prepare_config_data([entry])[0]
    assert "enableIR" not in data["network_template_config"]
    template = data["network_template_config"]
    if strategy_cls is MultisiteParentNetworkStrategy or replication == "ingress":
        assert "mcastGroup" not in template
        assert "fabricData" not in data.get("l2_data", {})
    else:
        assert template["mcastGroup"] == "239.1.1.78"
    model = orchestrator.model_class.from_config(data)
    model.network_template_config["enableIR"] = str(replication == "ingress").lower()
    original_template = dict(model.network_template_config)
    assert orchestrator._create_or_update_payload(model)["networkTemplateConfig"] == template
    assert model.network_template_config == original_template


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("replication", ["multicast", "ingress"])
@pytest.mark.parametrize("controller_version", ["4.2.1.10", "4.3.1.135.51166"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_secondary_pvlan_omits_saved_replication_flag_and_converges_without_hiding_public_updates(
    role, strategy_cls, network_type, state, replication, controller_version, check_mode
):
    state = crud_module_args({"state": state})["state"]
    readback = _secondary_pvlan_readback(role, multicast=replication == "multicast")
    readback["networkTemplateConfig"].update(nveId="7", rtBothAuto="true", MULTISITE_CONN='[{"IF_NAME":"Ethernet1/1"}]')
    readback.setdefault("l2Data", {})["rtAuto"] = True
    if strategy_cls is StandaloneNetworkStrategy:
        # Stale template replication must not trigger a write or override the owning fabric on a real update.
        readback["networkTemplateConfig"]["enableIR"] = str(replication != "ingress").lower()
    else:
        readback["networkTemplateConfig"].pop("mcastGroup", None)
        readback.get("l2Data", {}).pop("fabricData", None)
    entry = {
        "network_name": "SECONDARY",
        "display_name": "STORED",
        "vlan_name": "OLD",
        "route_target_both": True,
        "deploy": False,
    }
    if state != "merged":
        entry.update(vlan_network_type=role, primary_network_id=30101)
    for change in (False, True):
        if change:
            entry["vlan_name"] = "NEW"
        for repeat in (False, True):
            coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
                [entry], [readback], check_mode, strategy_cls, network_type, state, management={"replicationMode": replication}
            )
            orchestrator.rest_send.controller_version = controller_version
            original = deepcopy(parsed)
            coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
            sm.manage_state()
            changed = change and not repeat
            assert sm.output.format()["changed"] is changed
            assert orchestrator.query_count == 1
            assert len(orchestrator.written_payloads) == (1 if changed and not check_mode else 0)
            assert parsed == original
            if changed:
                payload = orchestrator._create_or_update_payload(sm.sent.get("SECONDARY"))
                template = payload["networkTemplateConfig"]
                assert template["vlanName"] == "NEW"
                assert template["nveId"] == "7"  # Observed fixture retention, not live acceptance of a non-default NVE.
                assert template["rtBothAuto"] == "true"
                assert template["MULTISITE_CONN"] == readback["networkTemplateConfig"]["MULTISITE_CONN"]
                assert "enableIR" not in template
                if strategy_cls is StandaloneNetworkStrategy:
                    if replication == "multicast":
                        assert template["mcastGroup"] == "239.1.1.102"
                else:
                    assert "mcastGroup" not in template
                readback = orchestrator._normalize_query_network_item(payload)


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("field,value", [("multicast_group_address", "239.1.1.79"), ("vlan_id", 2103), ("primary_network_id", 30103)])
def test_secondary_pvlan_public_template_fields_remain_managed(role, state, field, value):
    state = crud_module_args({"state": state})["state"]
    readback = _secondary_pvlan_readback(role, multicast=True)
    entry = {"network_name": "SECONDARY", "display_name": "STORED", "vlan_name": "OLD", field: value}
    if state != "merged" or field == "primary_network_id":
        entry.update(vlan_network_type=role, primary_network_id=entry.get("primary_network_id", 30101))
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
        [entry], [readback], False, state=state, management={"replicationMode": "multicast"}
    )
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()
    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == 1
    payload = orchestrator.written_payloads[0]
    if field == "primary_network_id":
        assert payload["primaryNetworkId"] == value
    else:
        assert payload["networkTemplateConfig"]["mcastGroup" if field == "multicast_group_address" else "vlanId"] == str(value)


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    "state,requested,expected",
    [
        ("merged", None, True),
        ("merged", False, False),
        ("replaced", None, False),
        ("replaced", False, False),
        ("replaced", True, True),
        ("overridden", None, False),
        ("staged", None, False),
    ],
)
def test_secondary_pvlan_route_target_both_uses_state_intent(role, strategy_cls, network_type, check_mode, state, requested, expected):
    state = crud_module_args({"state": state})["state"]
    observed = _secondary_pvlan_readback(role)
    observed["networkTemplateConfig"]["rtBothAuto"] = "true"
    observed["l2Data"]["rtAuto"] = True
    entry = {
        "network_name": "SECONDARY",
        "network_mode": "layer2",
        "network_id": 30102,
        "vlan_id": 2102,
        "display_name": "STORED",
        "vlan_network_type": role,
        "primary_network_id": 30101,
        "vlan_name": "NEW",
        "deploy": False,
    }
    if requested is not None:
        entry["route_target_both"] = requested
    coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [observed], check_mode, strategy_cls, network_type, state)
    coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
    sm.manage_state()

    assert sm.output.format()["changed"] is True
    assert len(orchestrator.written_payloads) == (0 if check_mode else 1)
    assert orchestrator.query_count == 1
    payload = orchestrator._create_or_update_payload(sm.sent.get("SECONDARY"))
    assert payload["networkTemplateConfig"]["rtBothAuto"] == str(expected).lower()
    assert payload["networkTemplateConfig"]["vlanName"] == "NEW"
    if not check_mode:
        assert orchestrator.written_payloads == [payload]

    # The template readback may spell out the disabled default or omit it.
    for omit_default in ([False] if expected else [False, True]):
        applied = deepcopy(payload)
        if omit_default:
            applied["networkTemplateConfig"].pop("rtBothAuto")
        observed = orchestrator._normalize_query_network_item(applied)
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine([entry], [observed], check_mode, strategy_cls, network_type, state)
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()
        assert sm.output.format()["changed"] is False
        assert orchestrator.written_payloads == []
        assert orchestrator.query_count == 1


@pytest.mark.parametrize("template_name,role", [("Other_Template", "privateSecondaryCommunity"), ("Pvlan_Secondary_Network", "normal")])
def test_non_shipping_secondary_template_differences_are_not_ignored(template_name, role):
    current = NDNetworkOrchestrator.model_class.from_response(
        {
            "networkName": "N",
            "networkType": "userDefined",
            "networkTemplateName": template_name,
            "vlanNetworkType": role,
            "networkTemplateConfig": {"enableIR": "false"},
        }
    )
    proposed = current.model_copy(deep=True)
    proposed.network_template_config = {"enableIR": "true"}
    assert current.get_diff(proposed, exclude_unset=True) is False
    assert current.get_diff(proposed, exclude_unset=False) is False


@pytest.mark.parametrize("role", ["community", "isolated"])
@pytest.mark.parametrize("strategy_cls,network_type", [(StandaloneNetworkStrategy, "vxlanIbgp"), (MultisiteParentNetworkStrategy, "vxlan")])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_secondary_pvlan_vlan_name_clear_and_authoritative_omission_converge(role, strategy_cls, network_type, state, check_mode):
    state = crud_module_args({"state": state})["state"]
    readback = _secondary_pvlan_readback(role, multicast=strategy_cls is StandaloneNetworkStrategy)
    entry = {"network_name": "SECONDARY", "display_name": "STORED", "deploy": False}
    if state == "merged":
        entry["vlan_name"] = ""
    else:
        entry.update(vlan_network_type=role, primary_network_id=30101)
    for repeat in (False, True):
        coordinator, sm, parsed, orchestrator = _network_mode_validation_state_machine(
            [entry], [readback], check_mode, strategy_cls, network_type, state, management={"replicationMode": "multicast"}
        )
        coordinator._resolve_proposed_networks(sm, parsed, state, orchestrator.strategy)
        sm.manage_state()
        assert sm.output.format()["changed"] is not repeat
        assert len(orchestrator.written_payloads) == (1 if not repeat and not check_mode else 0)
        assert orchestrator.query_count == 1
        if not repeat:
            payload = orchestrator._create_or_update_payload(sm.sent.get("SECONDARY"))
            assert payload["networkTemplateConfig"]["vlanName"] == ""
            readback["networkTemplateConfig"].pop("vlanName", None)
            readback.get("l2Data", {}).pop("vlanName", None)


def test_mcfg_parent_preserves_explicit_nonempty_l2_fabric_data():
    data = {"l2_data": {"fabricData": {"multicastGroup": "239.1.1.1"}}}
    NDNetworkOrchestrator._remove_mcfg_parent_non_echoed_fields(data, {})
    assert data == {"l2_data": {"fabricData": {"multicastGroup": "239.1.1.1"}}}


def test_network_single_name_query_accepts_endpoint_without_filter_parameters():
    from types import SimpleNamespace

    orchestrator = _orchestrator()
    object.__setattr__(orchestrator, "_make_endpoint", lambda _cls: SimpleNamespace(path="/networks", verb=HttpVerbEnum.GET))
    object.__setattr__(orchestrator, "_request", lambda **_kwargs: {"networks": [{"networkName": "N"}]})
    assert orchestrator.query_by_names(["N"]) == [{"networkName": "N", "fabricName": "fab1"}]


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
def test_resource_network_targets_preserve_per_resource_switch_sets(strategy_cls):
    strategy = strategy_cls(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    config = [{"network_name": name} for name in ("BLUE", "RED", "GREEN", "EMPTY")]
    actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    payloads = NetworkAttachmentManager.build_deploy_payloads(
        config,
        {"BLUE": {"SW1"}, "RED": {"SW3"}, "EMPTY": set()},
        {"BLUE": {"SW2"}, "GREEN": {"SW3"}},
        strategy=strategy,
        actions=actions,
    )
    assert payloads == [
        {"networkNames": ["BLUE"], "switchIds": ["SW1", "SW2"]},
        {"networkNames": ["GREEN", "RED"], "switchIds": ["SW3"]},
        {"networkNames": ["EMPTY"]},
    ]


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
def test_resource_network_planning_combines_direct_pending_and_unattached_targets(strategy_cls, check_mode):
    config = [{"network_name": name} for name in ("BLUE", "RED", "NEW")]
    module_args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(module_args)
    module.check_mode = check_mode
    strategy = strategy_cls(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *_args: [
        {"networkName": "BLUE", "switchId": "SW2", "attach": True, "status": "inSync"},
        {"networkName": "RED", "switchId": "SW3", "attach": True, "status": "pending"},
    ]
    calls = []
    coordinator._deploy_network_attachments = lambda _args, _strategy, payload: calls.append(payload) or {"changed": True, "failed": False}
    result = {
        "changed": True,
        "after": [{"network_name": "BLUE", "network_status": "pending"}, {"network_name": "RED", "network_status": "pending"}, {"network_name": "NEW"}],
    }
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        result,
        config,
        module_args,
        strategy,
        {},
        {"deploy_targets": {"BLUE": {"SW1"}}},
        False,
        existing_names={"BLUE", "RED"},
    )
    expected = [
        {"networkNames": ["BLUE"], "switchIds": ["SW1", "SW2"]},
        {"networkNames": ["RED"], "switchIds": ["SW3"]},
    ]
    if check_mode:
        assert calls == []
        assert result["check_mode_deploy_payloads"] == expected
    else:
        assert calls == expected
    assert any(item["status"] == "skipped" and item["reason"] == "no_targets" for item in result["config_actions"])


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
def test_new_unattached_network_skips_resource_deploy_even_without_status(strategy_cls, check_mode):
    config = [{"network_name": "NEW"}]
    module_args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(module_args)
    module.check_mode = check_mode
    strategy = strategy_cls(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    coordinator._deploy_network_attachments = lambda *_args: pytest.fail("unattached Network cannot be deployed")
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True, "after": [{"network_name": "NEW"}]}, config, module_args, strategy, {}, {}, False, existing_names=set()
    )
    assert result["changed"] is True
    assert result["config_actions"][0]["status"] == "skipped"
    assert result["config_actions"][0]["reason"] == "no_targets"
    assert not result.get("check_mode_deploy_payloads")


@pytest.mark.parametrize("strategy_cls", [StandaloneNetworkStrategy, MultisiteParentNetworkStrategy, MulticlusterParentNetworkStrategy])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("scope", ["resource", "switch"])
def test_network_changed_definition_targets_attached_switches_despite_stale_status(strategy_cls, check_mode, scope):
    config = [{"network_name": "BLUE"}, {"network_name": "RED"}]
    module_args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(module_args)
    module.check_mode = check_mode
    strategy = strategy_cls(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type=scope, provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *_args: [
        {"networkName": "BLUE", "switchId": "SW1", "attach": True, "status": "inSync"},
        {"networkName": "RED", "switchId": "SW2", "attach": True, "status": "inSync"},
    ]
    calls = []
    coordinator._deploy_network_attachments = lambda _args, _strategy, payload: calls.append(payload) or {"changed": True, "failed": False}
    coordinator._deploy_network_switches = lambda _args, _strategy, payload: calls.append(payload) or {"changed": True, "failed": False}
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True, "after": [{"network_name": "BLUE", "network_status": "deployed"}, {"network_name": "RED", "network_status": "deployed"}]},
        config,
        module_args,
        strategy,
        {},
        {},
        False,
        existing_names={"BLUE", "RED"},
        changed_network_names={"BLUE"},
    )
    expected = {"networkNames": ["BLUE"], "switchIds": ["SW1"]} if scope == "resource" else {"switchIds": ["SW1"]}
    if check_mode:
        assert calls == []
        assert result["check_mode_deploy_payloads"] == [expected]
    else:
        assert calls == [expected]


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_new_unattached_explicit_changed_evidence_skips_even_without_after(check_mode):
    config = [{"network_name": "NEW"}]
    module_args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(module_args)
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    coordinator._query_current_networks_with_trace = lambda *_args: ([], {"changed": False})
    coordinator._deploy_network_attachments = lambda *_args: pytest.fail("unattached Network cannot be deployed")
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True}, config, module_args, strategy, {}, {}, False, existing_names=set(), changed_network_names={"NEW"}
    )
    assert result["config_actions"][0]["status"] == "skipped"
    assert result["config_actions"][0]["reason"] == "no_targets"
    assert not result.get("check_mode_deploy_payloads")


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_resource_deploy_excludes_detached_switch_but_keeps_pending_retained_switch(check_mode):
    config = [{"network_name": "BLUE"}]
    args = {"fabric_name": "FAB1", "state": "replaced", "config": config}
    module = _Module(args)
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *_args: [
        {"networkName": "BLUE", "switchId": "SW1", "attach": False, "status": "pending"},
        {"networkName": "BLUE", "switchId": "SW2", "attach": True, "status": "pending"},
    ]
    calls = []
    coordinator._deploy_network_attachments = lambda _args, _strategy, payload, **kwargs: calls.append((payload, kwargs)) or {
        "changed": True,
        "failed": False,
    }
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True, "after": [{"network_name": "BLUE", "network_status": "pending"}]},
        config,
        args,
        strategy,
        {"deploy_targets": {"BLUE": {"SW1"}}},
        {},
        False,
        existing_names={"BLUE"},
    )
    detach = {"networkNames": ["BLUE"], "switchIds": ["SW1"]}
    retained = {"networkNames": ["BLUE"], "switchIds": ["SW2"]}
    if check_mode:
        assert calls == []
        assert result["check_mode_deploy_payloads"] == [detach, retained]
    else:
        assert calls == [(detach, {"undeploy": True}), (retained, {})]


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("scope", ["resource", "switch"])
def test_existing_unattached_network_reports_no_targets_without_treating_insync_attached_as_targetless(check_mode, scope):
    config = [{"network_name": "EMPTY"}, {"network_name": "ATTACHED"}]
    args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(args)
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type=scope, provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *_args: [
        {"networkName": "ATTACHED", "switchId": "SW1", "attach": True, "status": "inSync"}
    ]
    coordinator._deploy_network_attachments = lambda *_args: pytest.fail("idempotent Network cannot be deployed")
    coordinator._deploy_network_switches = lambda *_args: pytest.fail("idempotent Network cannot be deployed")
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": False, "after": [{"network_name": "EMPTY", "network_status": "deployed"}, {"network_name": "ATTACHED", "network_status": "deployed"}]},
        config,
        args,
        strategy,
        {},
        {},
        False,
        existing_names={"EMPTY", "ATTACHED"},
        changed_network_names=set(),
    )
    assert result["changed"] is False
    assert len(result["config_actions"]) == 1
    assert result["config_actions"][0]["status"] == "skipped"
    assert result["config_actions"][0]["reason"] == "no_targets"
    assert not result.get("check_mode_deploy_payloads")


@pytest.mark.parametrize("state", ["replaced", "overridden"])
@pytest.mark.parametrize("disable_item", [False, True])
def test_network_attachment_pre_detach_retains_mandatory_targets_when_deploy_disabled(state, disable_item):
    coordinator = _NetworkAttachmentCoordinator()
    coordinator.config_actions = ConfigActions(save=False, deploy=False, type="resource", provided=True)
    manager = _RecordingNetworkAttachmentManager(coordinator)
    config = [{"network_name": "BLUE", "deploy": False}] if disable_item else [{"network_name": "BLUE"}]
    trace = manager.apply_phase(
        {"state": state, "config": config},
        _orchestrator().strategy,
        phase="pre",
        desired={},
        current_network_names=["BLUE"],
        current={("BLUE", "SW1"): {"networkName": "BLUE", "switchId": "SW1", "attach": True, "vlanId": 100}},
    )
    assert trace["deploy_targets"] == {"BLUE": {"SW1"}}
    assert trace["payloads"] == [{"networkName": "BLUE", "switchId": "SW1", "vlanId": 100, "attach": False}]


def test_network_workflow_rejects_item_deploy_under_switch_scope_before_mutation(monkeypatch):
    params = {
        "fabric_name": "FAB1",
        "state": "merged",
        "config_actions": {"deploy": True, "type": "switch"},
        "config": [{"network_name": "BLUE", "deploy": False}],
    }
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(_Module(params), strategy)
    monkeypatch.setattr(coordinator_mod, "get_raw_module_args", lambda: params)
    monkeypatch.setattr(coordinator, "_handle_standalone_workflow", lambda *args: pytest.fail("invalid input must not start the workflow"))

    with pytest.raises(AssertionError, match="Invalid config_actions"):
        coordinator.run()


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_coordinator_switch_deploy_respects_check_mode(check_mode, monkeypatch):
    module = _Module({"fabric_name": "FAB1", "state": "merged", "config": []})
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    payload = {"switchIds": ["SW1"]}
    requests = []
    monkeypatch.setattr(
        coordinator.attachments, "deploy_network_switches", lambda args, fabric, body: requests.append((args, fabric, body)) or {"changed": True}
    )

    result = coordinator._deploy_network_switches(module.params, strategy, payload)

    if check_mode:
        assert requests == []
        assert result == {"changed": True, "failed": False, "check_mode_deploy_payloads": [payload]}
    else:
        assert requests == [(module.params, strategy, payload)]
        assert result == {"changed": True}


@pytest.mark.parametrize("payload", [{}, {"switchIds": []}])
def test_network_switch_deploy_rejects_empty_targets_before_request(payload):
    manager = NetworkAttachmentManager(coordinator=None)

    with pytest.raises(ValueError, match="Switch deployment requires affected switch IDs"):
        manager.deploy_network_switches({}, None, payload)


@pytest.mark.parametrize("check_mode", [False, True])
def test_network_changed_definition_switch_scope_limits_deploy_to_requested_attachment(check_mode):
    config = [{"network_name": "BLUE", "attach": [{"ip_address": "192.0.2.1"}]}, {"network_name": "RED"}]
    args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    module = _Module(args)
    module.check_mode = check_mode
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(module, strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="switch", provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *args: [
        {"networkName": "BLUE", "switchId": "SW1", "attach": True, "status": "inSync"},
        {"networkName": "BLUE", "switchId": "SW2", "attach": True, "status": "inSync"},
        {"networkName": "RED", "switchId": "SW3", "attach": True, "status": "inSync"},
    ]
    calls = []
    coordinator._deploy_network_switches = lambda args, fabric, payload: calls.append(payload) or {"changed": True, "failed": False}
    result = NetworkStateMachine(coordinator)._deploy_after_attachment_changes(
        {"changed": True, "after": [{"network_name": "BLUE", "network_status": "deployed"}, {"network_name": "RED", "network_status": "deployed"}]},
        config,
        args,
        strategy,
        {},
        {},
        False,
        existing_names={"BLUE", "RED"},
        requested_attachments={("BLUE", "SW1"): {"networkName": "BLUE", "switchId": "SW1", "attach": True}},
        changed_network_names={"BLUE"},
    )

    if check_mode:
        assert calls == []
        assert result["check_mode_deploy_payloads"] == [{"switchIds": ["SW1"]}]
    else:
        assert calls == [{"switchIds": ["SW1"]}]


def test_pending_network_payloads_keep_affected_switches_on_resource_scope():
    config = [{"network_name": "BLUE"}]
    args = {"fabric_name": "FAB1", "state": "merged", "config": config}
    strategy = StandaloneNetworkStrategy(fabric_name="FAB1", fabric_data={"managementType": "vxlanIbgp"})
    coordinator = NetworkWorkflowCoordinator(_Module(args), strategy)
    coordinator.config_actions = ConfigActions(save=False, deploy=True, type="resource", provided=True)
    coordinator.attachments.current_attachment_details_ignore_missing = lambda *args: [
        {"networkName": "BLUE", "switchId": "SW1", "attach": True, "status": "pending"}
    ]

    payloads = coordinator._build_pending_network_deploy_payloads(
        {"after": [{"network_name": "BLUE", "network_status": "pending"}]}, config, args, strategy, existing_names={"BLUE"}
    )

    assert payloads == [{"networkNames": ["BLUE"], "switchIds": ["SW1"]}]


def test_resource_payloads_exclude_network_with_disabled_item_deploy():
    config = [{"network_name": "BLUE"}, {"network_name": "RED", "deploy": False}]
    actions = ConfigActions(save=False, deploy=True, type="resource", provided=True, resource_deploy_overrides=(None, False))

    payloads = NetworkAttachmentManager.build_deploy_payloads(
        config,
        {"BLUE": {"SW1"}, "RED": {"SW2"}},
        actions=actions,
    )

    assert payloads == [{"networkNames": ["BLUE"], "switchIds": ["SW1"]}]
