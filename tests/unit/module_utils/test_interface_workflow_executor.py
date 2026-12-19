# Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for aggregate interface mutation execution."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import (
    FabricContext,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_member_retirement import (
    InterfaceMemberRetirement,
    stage_member_retirements,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_state_snapshot import (
    InterfaceStateSnapshot,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor import (
    InterfaceWorkflowExecutor,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_planner import (
    InterfacePolicyTransition,
    InterfaceWorkflowOperation,
    InterfaceWorkflowPlanner,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import (
    DeferredDeleteRequestGroup,
    NDBaseInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_interface_base import (
    VpcInterfaceBaseOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


class BulkUpdateOrchestrator:
    """Opt-in surface layered on the normal executor fake for bulk tests."""

    def prepare_bulk_description_update(self, model, _previous):
        policy_type = "intfSvi" if model.interface_name.startswith("Vlan") else "loopback"
        return {
            "interfaceName": model.interface_name,
            "switchId": self.fabric_context.get_switch_id(model.switch_ip),
            "configData": {"networkOS": {"policy": {"policyType": policy_type}}},
        }

    def prepare_bulk_modify_context(self, model, _previous):
        self.events.append(("bulk_context", self.name, model.interface_name))

    def _bulk_modify_classify_results(self, requested, switch_id):
        return NDBaseInterfaceOrchestrator._bulk_modify_classify_results(self, requested, switch_id)

    def _bulk_modify_classify_result_pairs(self, requested, *, peer_switch_ids=None):
        return NDBaseInterfaceOrchestrator._bulk_modify_classify_result_pairs(self, requested, peer_switch_ids=peer_switch_ids)

    def modify_bulk_prepared(self, payloads, *, payload_orchestrators=None, payload_models=None, payload_modes=None):
        assert payload_orchestrators is not None and len(payload_orchestrators) == len(payloads)
        assert payload_models is not None and len(payload_models) == len(payloads)
        assert payload_modes is not None and len(payload_modes) == len(payloads)
        names = tuple(payload["interfaceName"] for payload in payloads)
        self.events.append(("bulk_modify", self.name, names))
        failed = getattr(self, "fail_bulk_name", None)
        rows = [
            {
                "name": f"{payload['switchId']}~{payload['interfaceName']}",
                "status": "failed" if name == failed else "success",
            }
            for name, payload in zip(names, payloads)
        ]
        self.rest_send.record(
            "/interfaceActions/modify",
            method="POST",
            return_code=207,
            success=failed is None,
            data={"results": rows},
        )
        for name, owner, payload in zip(names, payload_orchestrators, payloads):
            if name != failed:
                owner.queue_deploy_targets([(name, payload["switchId"])])
        if failed is not None:
            raise RuntimeError("one update was rejected")


class FakeModel:
    """Minimal interface model used by the executor."""

    def __init__(self, name, switch_ip="192.0.2.1", policy_type=None):
        self.interface_name = name
        self.switch_ip = switch_ip
        self.policy_type = policy_type

    def get_identifier_value(self):
        return self.switch_ip, self.interface_name


class FakeCollection:
    """Minimal collection used for actual-state reconciliation."""

    def __init__(self, values):
        self.values = list(values)

    def __iter__(self):
        return iter(self.values)

    def get_diff_collection(self, other):
        return self.values != other.values


class FakeRestSend:
    """Record controller request/response history."""

    def __init__(self):
        self.check_mode = True
        self.params = {"check_mode": True}
        self.responses = []
        self.results = []

    @property
    def response_count(self):
        return len(self.responses)

    @property
    def result_count(self):
        return len(self.results)

    @property
    def response_current(self):
        return self.responses[-1] if self.responses else {}

    @property
    def result_current(self):
        return self.results[-1] if self.results else {}

    def record(
        self,
        path,
        *,
        success=True,
        changed=True,
        data=None,
        method="POST",
        return_code=None,
    ):
        self.responses.append(
            {
                "METHOD": method,
                "REQUEST_PATH": path,
                "RETURN_CODE": (return_code if return_code is not None else (200 if success else 207)),
                "DATA": data or {},
            }
        )
        self.results.append({"success": success, "changed": changed})


class FakeFabricContext:
    """Resolve two stable switch identities."""

    switch_ids = {"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"}

    def get_switch_id(self, switch_ip):
        return self.switch_ids[switch_ip]


class FakeOrchestrator:
    """Develop-orchestrator lifecycle surface used by the executor."""

    supports_bulk_delete = True
    supports_bulk_create = True
    deferred_delete_queue_names = frozenset({"remove"})

    def __init__(
        self,
        name,
        events,
        *,
        fail_preflight=False,
        fail_delete_preflight=False,
        fail_create=False,
        fail_deploy=False,
        fail_transition=False,
    ):
        self.name = name
        self.events = events
        self.fail_preflight = fail_preflight
        self.fail_delete_preflight = fail_delete_preflight
        self.fail_create = fail_create
        self.fail_deploy = fail_deploy
        self.rest_send = FakeRestSend()
        self.results = SimpleNamespace(check_mode=True)
        self.fabric_context = FakeFabricContext()
        self.deploy = True
        self._deploys = []
        self._removes = []
        self.fail_transition = fail_transition

    @property
    def pending_deploys(self):
        return tuple(self._deploys)

    @property
    def pending_removes(self):
        return tuple(self._removes)

    def queue_deploy_targets(self, targets):
        for target in targets:
            if target not in self._deploys:
                self._deploys.append(target)

    def queue_remove_targets(self, targets):
        for target in targets:
            if target not in self._removes:
                self._removes.append(target)

    @property
    def deferred_delete_queues(self):
        return {"remove": self.pending_removes}

    @property
    def pending_deferred_delete_targets(self):
        return self.pending_removes

    def queue_deferred_delete_targets(self, queue_name, targets):
        assert queue_name == "remove"
        self.queue_remove_targets(targets)

    def dequeue_deferred_delete_targets(self, queue_name, targets):
        assert queue_name == "remove"
        removed = set(targets)
        self._removes = [target for target in self._removes if target not in removed]

    def deferred_delete_request_groups(self):
        if not self.pending_removes:
            return ()
        return (DeferredDeleteRequestGroup("remove", self.pending_removes),)

    def validate_prerequisites(self):
        self.events.append(("validate", self.name))

    def preflight_create(self, _models):
        self.events.append(("preflight_create", self.name))

    def preflight(self, _models):
        self.events.append(("preflight", self.name))
        if self.fail_preflight:
            raise RuntimeError("switch is not capable")

    def preflight_delete(self, _models):
        self.events.append(("preflight_delete", self.name))
        if self.fail_delete_preflight:
            raise RuntimeError("delete target is fabric-owned")

    def delete_bulk(self, models):
        self.events.append(("delete_bulk", self.name, tuple(model.interface_name for model in models)))
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_remove_targets([target])
            self.queue_deploy_targets([target])

    def remove_pending(self):
        self.events.append(("remove", self.name, tuple(self._removes)))
        self.rest_send.record("/interfaceActions/remove")
        self._removes = []

    def remove_pending_queue(self, _queue_name):
        return self.remove_pending()

    def update(self, model, existing_data=None, **_kwargs):
        target = (
            model.interface_name,
            self.fabric_context.get_switch_id(model.switch_ip),
        )
        action = "transition" if existing_data is not None else "update"
        self.events.append((action, self.name, model.interface_name))
        if action == "transition" and self.fail_transition:
            self.rest_send.record(
                f"/interfaces/{model.interface_name}",
                success=False,
                changed=False,
                method="PUT",
            )
            raise RuntimeError("policy transition rejected")
        self.rest_send.record(f"/interfaces/{model.interface_name}", method="PUT")
        self.queue_deploy_targets([target])

    def create_bulk(self, models):
        names = tuple(model.interface_name for model in models)
        self.events.append(("create", self.name, names))
        if self.fail_create:
            outcomes = [
                {"name": names[0], "switchId": "SERIAL1", "status": "success"},
                {
                    "name": names[1],
                    "switchId": "SERIAL1",
                    "status": "failed",
                    "message": "invalid policy",
                },
            ]
            self.rest_send.record("/interfaces", success=False, changed=True, data={"results": outcomes})
            raise RuntimeError("mixed create result")
        self.rest_send.record("/interfaces")
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_deploy_targets([target])

    def dequeue_deploy_targets(self, targets):
        removed = set(targets)
        self._deploys = [target for target in self._deploys if target not in removed]

    def deploy_targets(self, targets):
        targets = tuple(dict.fromkeys(targets))
        self.events.append(("deploy", self.name, targets))
        if self.fail_deploy:
            outcomes = [
                {"name": targets[0][0], "switchId": targets[0][1], "status": "success"},
                {
                    "name": targets[1][0],
                    "switchId": targets[1][1],
                    "status": "failed",
                    "message": "switch rejected deploy",
                },
            ]
            self.rest_send.record(
                "/interfaceActions/deploy",
                success=False,
                changed=True,
                data={"results": outcomes},
            )
            raise RuntimeError("mixed deploy result")
        self.rest_send.record("/interfaceActions/deploy")

    def deploy_pending(self):
        targets = tuple(self._deploys)
        result = self.deploy_targets(targets)
        self.dequeue_deploy_targets(targets)
        return result


class PolicyGroupedFakeOrchestrator(FakeOrchestrator):
    """Model the loopback orchestrator one-request-per-policy create boundary."""

    def create_bulk(self, models):
        names = tuple(model.interface_name for model in models)
        policy_types = {model.policy_type for model in models}
        assert len(policy_types) == 1
        policy_type = next(iter(policy_types))
        self.events.append(("create", self.name, names, policy_type))
        if policy_type == "mplsLoopback":
            self.rest_send.record(
                "/interfaces",
                success=False,
                changed=False,
                data={
                    "results": [
                        {
                            "name": names[0],
                            "switchId": "SERIAL1",
                            "status": "failed",
                            "message": "policy group rejected",
                        }
                    ]
                },
            )
            raise RuntimeError("policy group create failed")
        self.rest_send.record("/interfaces")
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_deploy_targets([target])


class NormalReturn207CreateFakeOrchestrator(FakeOrchestrator):
    """Return HTTP 207 without raising, optionally omitting the final requested target."""

    def __init__(self, name, events, *, omit_last):
        super().__init__(name, events)
        self.omit_last = omit_last

    def create_bulk(self, models):
        names = tuple(model.interface_name for model in models)
        self.events.append(("create", self.name, names))
        reported = models[:-1] if self.omit_last else models
        outcomes = [
            {
                "name": model.interface_name,
                "switchId": self.fabric_context.get_switch_id(model.switch_ip),
                "status": "success",
            }
            for model in reported
        ]
        self.rest_send.record(
            "/interfaces",
            success=True,
            changed=True,
            data={"results": outcomes},
            return_code=207,
        )
        for model in models:
            self.queue_deploy_targets(
                [
                    (
                        model.interface_name,
                        self.fabric_context.get_switch_id(model.switch_ip),
                    )
                ]
            )


class NormalReturn207DeployFakeOrchestrator(FakeOrchestrator):
    """Return a superficially successful HTTP 207 that omits one deployed target."""

    def deploy_targets(self, targets):
        targets = tuple(dict.fromkeys(targets))
        self.events.append(("deploy", self.name, targets))
        self.rest_send.record(
            "/interfaceActions/deploy",
            success=True,
            changed=True,
            data={
                "results": [
                    {
                        "name": targets[0][0],
                        "switchId": targets[0][1],
                        "status": "success",
                    }
                ]
            },
            return_code=207,
        )


class PreviewVerified207DeployFakeOrchestrator(NormalReturn207DeployFakeOrchestrator):
    """Model the shared deploy path's exact post-207 preview verification."""

    def deploy_targets(self, targets):
        super().deploy_targets(targets)
        self._verified_deploy_targets = tuple(dict.fromkeys(targets))

    @property
    def verified_deploy_targets(self):
        return self._verified_deploy_targets


class MixedSwitch207DeployFakeOrchestrator(FakeOrchestrator):
    """Fail deployment with per-switch outcomes rather than per-interface outcomes."""

    def deploy_targets(self, targets):
        targets = tuple(dict.fromkeys(targets))
        self.events.append(("deploy", self.name, targets))
        self.rest_send.record(
            "/interfaceActions/deploy",
            success=False,
            changed=True,
            data={
                "results": [
                    {
                        "name": "loopback2",
                        "switchId": "SERIAL1",
                        "status": "failed",
                        "message": "interface rejected deploy",
                    }
                ],
                "switchIds": [
                    {"switchId": "SERIAL1", "status": "success"},
                    {
                        "switchId": "SERIAL2",
                        "status": "failed",
                        "message": "switch rejected deploy",
                    },
                ],
            },
        )
        raise RuntimeError("mixed per-switch deploy result")


class NormalReturn207EthernetFakeOrchestrator(FakeOrchestrator):
    """Model Ethernet normalize returning HTTP 207 while omitting one target."""

    deferred_delete_queue_names = frozenset({"normalize", "reset"})

    def __init__(self, name, events):
        super().__init__(name, events)
        self._normalizes = []
        self._resets = []

    @property
    def pending_normalizes(self):
        return tuple(self._normalizes)

    @property
    def pending_resets(self):
        return tuple(self._resets)

    def queue_normalize_targets(self, targets):
        for target in targets:
            if target not in self._normalizes:
                self._normalizes.append(target)

    def queue_reset_targets(self, targets):
        for target in targets:
            if target not in self._resets:
                self._resets.append(target)

    @property
    def deferred_delete_queues(self):
        return {"normalize": self.pending_normalizes, "reset": self.pending_resets}

    @property
    def pending_deferred_delete_targets(self):
        return tuple((*self.pending_normalizes, *self.pending_resets))

    def queue_deferred_delete_targets(self, queue_name, targets):
        if queue_name == "normalize":
            self.queue_normalize_targets(targets)
            return
        assert queue_name == "reset"
        self.queue_reset_targets(targets)

    def dequeue_deferred_delete_targets(self, queue_name, targets):
        removed = set(targets)
        if queue_name == "normalize":
            self._normalizes = [target for target in self._normalizes if target not in removed]
            return
        assert queue_name == "reset"
        self._resets = [target for target in self._resets if target not in removed]

    def deferred_delete_request_groups(self):
        groups = []
        if self.pending_normalizes:
            groups.append(DeferredDeleteRequestGroup("normalize", self.pending_normalizes))
        groups.extend(DeferredDeleteRequestGroup("reset", (target,)) for target in self.pending_resets)
        return tuple(groups)

    def delete_bulk(self, models):
        self.events.append(("delete_bulk", self.name, tuple(model.interface_name for model in models)))
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_normalize_targets([target])
            self.queue_deploy_targets([target])

    def remove_pending(self):
        targets = tuple(self._normalizes)
        self.events.append(("normalize", self.name, targets))
        self.rest_send.record(
            "/interfaceActions/normalize",
            success=True,
            changed=True,
            data={
                "results": [
                    {
                        "name": targets[0][0],
                        "switchId": targets[0][1],
                        "status": "success",
                    }
                ]
            },
            return_code=207,
        )
        self._normalizes = list(targets[1:])


class RetryingNormalizeFakeOrchestrator(NormalReturn207EthernetFakeOrchestrator):
    """Emit two responses for one logical normalize group, as PR #563 can do."""

    def remove_pending(self):
        targets = tuple(self._normalizes)
        self.events.append(("normalize_first", self.name, targets))
        self.rest_send.record(
            "/interfaceActions/normalize",
            success=False,
            changed=False,
            data={"results": [{"name": target[0], "switchId": target[1], "status": "failed"} for target in targets]},
            return_code=500,
        )
        self.events.append(("normalize_retry", self.name, targets))
        self.rest_send.record("/interfaceActions/normalize", success=True, changed=True)
        self._normalizes = []


class NoFreshResponseNormalizeFakeOrchestrator(NormalReturn207EthernetFakeOrchestrator):
    """Raise before recording a response while an older success remains current."""

    def __init__(self, name, events):
        super().__init__(name, events)
        self.rest_send.record(
            "/stale-inventory",
            success=True,
            changed=False,
            method="GET",
            data={"results": [{"name": "Ethernet1/1", "switchId": "SERIAL1", "status": "success"}]},
            return_code=207,
        )

    def remove_pending(self):
        self.events.append(("normalize_transport_error", self.name, tuple(self._normalizes)))
        raise RuntimeError("transport failed before a fresh response")


class OrderedEthernetFakeOrchestrator(FakeOrchestrator):
    """Expose all physical reset queues while recording which family flushes each one."""

    deferred_delete_queue_names = frozenset({"platform_reset", "normalize", "reset"})

    def __init__(self, name, events, *, queue_name, reset_profile=None):
        super().__init__(name, events)
        self.queue_name = queue_name
        self.reset_profile = reset_profile
        self._delete_queues = {"platform_reset": [], "normalize": [], "reset": []}

    @property
    def deferred_delete_queues(self):
        return {queue_name: tuple(targets) for queue_name, targets in self._delete_queues.items()}

    @property
    def pending_deferred_delete_targets(self):
        return tuple(dict.fromkeys(target for targets in self._delete_queues.values() for target in targets))

    def queue_deferred_delete_targets(self, queue_name, targets):
        for target in targets:
            if target not in self._delete_queues[queue_name]:
                self._delete_queues[queue_name].append(target)

    def dequeue_deferred_delete_targets(self, queue_name, targets):
        removed = set(targets)
        self._delete_queues[queue_name] = [target for target in self._delete_queues[queue_name] if target not in removed]

    def deferred_delete_request_groups(self):
        return tuple(
            DeferredDeleteRequestGroup(queue_name, (target,))
            for queue_name in ("platform_reset", "normalize", "reset")
            for target in self._delete_queues[queue_name]
        )

    def delete_bulk(self, models):
        self.events.append(
            (
                "delete_bulk",
                self.name,
                self.queue_name,
                tuple(model.interface_name for model in models),
            )
        )
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_deferred_delete_targets(self.queue_name, [target])
            self.queue_deploy_targets([target])

    def remove_pending_queue(self, queue_name):
        targets = tuple(self._delete_queues[queue_name])
        self.events.append(("flush", self.name, queue_name, self.reset_profile, targets))
        for target in targets:
            self.rest_send.record(
                f"/{queue_name}/{target[0]}",
                method="PUT" if queue_name != "normalize" else "POST",
            )
        self._delete_queues[queue_name] = []


class PlatformResetFakeOrchestrator(FakeOrchestrator):
    """Model the routed orchestrator's per-interface IOS-XE reset queue."""

    deferred_delete_queue_names = frozenset({"platform_reset"})

    def __init__(self, name, events):
        super().__init__(name, events)
        self._platform_resets = []

    @property
    def deferred_delete_queues(self):
        return {"platform_reset": tuple(self._platform_resets)}

    @property
    def pending_deferred_delete_targets(self):
        return tuple(self._platform_resets)

    def queue_deferred_delete_targets(self, queue_name, targets):
        assert queue_name == "platform_reset"
        for target in targets:
            if target not in self._platform_resets:
                self._platform_resets.append(target)

    def dequeue_deferred_delete_targets(self, queue_name, targets):
        assert queue_name == "platform_reset"
        removed = set(targets)
        self._platform_resets = [target for target in self._platform_resets if target not in removed]

    def deferred_delete_request_groups(self):
        return tuple(DeferredDeleteRequestGroup("platform_reset", (target,)) for target in self._platform_resets)

    def delete_bulk(self, models):
        self.events.append(
            (
                "platform_delete_bulk",
                self.name,
                tuple(model.interface_name for model in models),
            )
        )
        for model in models:
            target = (
                model.interface_name,
                self.fabric_context.get_switch_id(model.switch_ip),
            )
            self.queue_deferred_delete_targets("platform_reset", [target])
            self.queue_deploy_targets([target])

    def remove_pending(self):
        for target in tuple(self._platform_resets):
            self.events.append(("platform_reset", self.name, target))
            self.rest_send.record(f"/interfaces/{target[0]}", method="PUT")
            self._platform_resets.remove(target)


class OverriddenPlatformResetFakeOrchestrator(PlatformResetFakeOrchestrator):
    """Model the routed overridden contract, which skips IOS-XE physical deletes."""

    def delete_bulk(self, models):
        self.events.append(
            (
                "platform_delete_bulk_skipped",
                self.name,
                tuple(model.interface_name for model in models),
            )
        )


class PlatformResetPreflightFakeOrchestrator(PlatformResetFakeOrchestrator):
    """Fail only when the platform-aware IOS-XE reset proxy is preflighted."""

    def __init__(self, name, events, blocked_model):
        super().__init__(name, events)
        self.blocked_model = blocked_model

    def preflight_delete(self, models):
        self.events.append(("preflight_delete_models", self.name, tuple(models)))
        if self.blocked_model in models:
            raise RuntimeError("IOS-XE target became a fabric-link endpoint")


class FakeAdapter:
    """Return a preselected actual collection after snapshot refresh."""

    ownership_domain = "loopback"

    def __init__(self, actual):
        self.actual = actual

    def existing_collection(self, _orchestrator):
        return self.actual


class FakeSnapshot:
    """Record dirty/refresh lifecycle calls."""

    def __init__(self, events):
        self.events = events
        self._refreshes = 0
        self._dirty_refetches = 0
        self._interface_inventory_gets = 0

    def mark_dirty(self, switch_ids):
        self.events.append(("dirty", tuple(switch_ids)))

    def refresh(self, switch_ids):
        switch_ids = tuple(dict.fromkeys(switch_ids))
        self.events.append(("refresh", switch_ids))
        self._refreshes += len(switch_ids)
        self._dirty_refetches += len(switch_ids)
        self._interface_inventory_gets += len(switch_ids)

    @property
    def request_stats(self):
        """Return the refresh counters relevant to optional verification tests."""
        return {
            "interface_inventory_gets": self._interface_inventory_gets,
            "interface_inventory_refreshes": self._refreshes,
            "interface_inventory_dirty_refetches": self._dirty_refetches,
        }


class CompleteFakeSnapshot(FakeSnapshot):
    """Expose the complete cached-inventory contract for mixed-create tests."""

    def has_switch(self, _switch_id):
        return True


class MixedCreateFakeOrchestrator(FakeOrchestrator):
    """Model mixed-create result routing without invoking a controller."""

    def __init__(self, name, events, *, fail_name=None):
        super().__init__(name, events)
        self.fail_name = fail_name

    def prepare_bulk_create_modify(self, model):
        if model.interface_name == "fallback":
            return None
        return {
            "interfaceName": model.interface_name,
            "switchId": self.fabric_context.get_switch_id(model.switch_ip),
            "interfaceType": "loopback",
            "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
        }

    def _bulk_modify_classify_result_pairs(self, requested, *, peer_switch_ids=None):
        return NDBaseInterfaceOrchestrator._bulk_modify_classify_result_pairs(self, requested, peer_switch_ids=peer_switch_ids)

    def create_bulk_modify_prepared(self, payloads, *, payload_orchestrators, payload_models):
        assert len(payloads) == len(payload_orchestrators) == len(payload_models)
        assert all(payload["interfaceName"] == model.interface_name for payload, model in zip(payloads, payload_models))
        self.events.append(("mixed_create", tuple(payload["interfaceName"] for payload in payloads)))
        rows = []
        for payload, owner in zip(payloads, payload_orchestrators):
            name, sid = payload["interfaceName"], payload["switchId"]
            accepted = name != self.fail_name
            rows.append({"name": f"{sid}~{name}", "status": "success" if accepted else "failed"})
            if accepted:
                owner.queue_deploy_targets([(name, sid)])
        self.rest_send.record("/interfaceActions/modify", success=self.fail_name is None, return_code=207, data={"results": rows})
        if self.fail_name is not None:
            raise RuntimeError("one mixed create was rejected")


class ParentDiscoverySnapshot(FakeSnapshot):
    """Expose configured and operational mode after each exact discovery probe."""

    def __init__(self, events, operational_modes):
        super().__init__(events)
        self.operational_modes = iter(operational_modes)
        self.last_mode = None

    def read_exact(self, switch_id, interface_name):
        self.events.append(("exact", switch_id, interface_name))
        self.last_mode = next(self.operational_modes, self.last_mode)
        return {
            "interfaceName": interface_name,
            "interfaceType": "portChannel",
            "configData": {"mode": "routed"},
            "operData": {"mode": self.last_mode},
        }

    def refresh(self, switch_ids):
        super().refresh(switch_ids)
        self.last_mode = next(self.operational_modes, self.last_mode)
        return {
            "SERIAL1": {
                "port-channel10": {
                    "interfaceName": "port-channel10",
                    "interfaceType": "portChannel",
                    "configData": {"mode": "routed"},
                    "operData": {"mode": self.last_mode},
                }
            }
        }


def resource(
    index,
    orchestrator,
    *,
    deletes=(),
    transitions=(),
    updates=(),
    creates=(),
    platform_deletes=(),
    state="merged",
    resource_type="loopback",
    actual=("after",),
):
    """Build one InterfaceResourcePlan-shaped value."""
    before = FakeCollection(["before"])
    return SimpleNamespace(
        resource_index=index,
        resource_type=resource_type,
        state=state,
        proposed=FakeCollection(["proposed"]),
        before=before,
        transitions=tuple(transitions),
        operations=SimpleNamespace(deletes=tuple(deletes), updates=tuple(updates), creates=tuple(creates)),
        orchestrator=orchestrator,
        platform_deletes=tuple(platform_deletes),
        adapter=FakeAdapter(FakeCollection(actual)),
    )


def policy_transition(name="Ethernet1/1"):
    """Build one explicit routed-to-access transition."""
    return InterfacePolicyTransition(
        desired=FakeModel(name),
        current={"configData": {"networkOS": {"policy": {"policyType": "routedHost"}}}},
        switch_ip="192.0.2.1",
        switch_id="SERIAL1",
        interface_name=name,
        from_policy_type="routedHost",
        to_policy_type="accessHost",
    )


def plan(
    *resources,
    auxiliary_orchestrators=(),
    execution_layers=(),
    parent_deployment_barriers=(),
    member_preparations=(),
):
    """Build one InterfaceWorkflowPlan-shaped value."""
    return SimpleNamespace(
        resources=tuple(resources),
        target_switch_ids=("SERIAL1", "SERIAL2"),
        auxiliary_orchestrators=tuple(auxiliary_orchestrators),
        execution_layers=tuple(execution_layers),
        parent_deployment_barriers=tuple(parent_deployment_barriers),
        member_preparations=tuple(member_preparations),
    )


def scheduled_operation(resource_plan, action, model, *, refresh_before=False):
    """Build one real planner operation for executor schedule tests."""
    return InterfaceWorkflowOperation(
        resource_index=resource_plan.resource_index,
        resource_type=resource_plan.resource_type,
        action=action,
        switch_id=resource_plan.orchestrator.fabric_context.get_switch_id(model.switch_ip),
        interface_name=model.interface_name,
        model=model,
        refresh_before=refresh_before,
    )


def test_executor_orders_phases_consolidates_remove_and_deploy_then_refreshes():
    events = []
    first = FakeOrchestrator("first", events)
    second = FakeOrchestrator("second", events)
    workflow_plan = plan(
        resource(
            0,
            first,
            deletes=[FakeModel("loopback1")],
            updates=[FakeModel("loopback2")],
            creates=[FakeModel("loopback3")],
        ),
        resource(
            1,
            second,
            deletes=[FakeModel("loopback4", "192.0.2.2")],
            creates=[FakeModel("loopback5", "192.0.2.2")],
        ),
    )

    snapshot = FakeSnapshot(events)
    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True, verify=True).execute(workflow_plan)

    phase_names = [event[0] for event in events]
    assert result.failed is False
    assert result.status == "completed"
    assert result.changed is True
    assert result.mutation_requests == 4
    assert result.deploy_requests == 1
    assert phase_names.index("remove") < phase_names.index("update") < phase_names.index("create") < phase_names.index("deploy")
    assert phase_names.count("remove") == 1
    assert phase_names.count("deploy") == 1
    remove_event = next(event for event in events if event[0] == "remove")
    assert set(remove_event[2]) == {("loopback1", "SERIAL1"), ("loopback4", "SERIAL2")}
    deploy_event = next(event for event in events if event[0] == "deploy")
    assert set(deploy_event[2]) == {
        ("loopback1", "SERIAL1"),
        ("loopback2", "SERIAL1"),
        ("loopback3", "SERIAL1"),
        ("loopback4", "SERIAL2"),
        ("loopback5", "SERIAL2"),
    }
    assert first.pending_removes == ()
    assert second.pending_removes == ()
    assert first.pending_deploys == ()
    assert second.pending_deploys == ()
    assert events[-2:] == [
        ("dirty", ("SERIAL1", "SERIAL2")),
        ("refresh", ("SERIAL1", "SERIAL2")),
    ]
    assert snapshot.request_stats == {
        "interface_inventory_gets": 2,
        "interface_inventory_refreshes": 2,
        "interface_inventory_dirty_refetches": 2,
    }


def test_dependency_schedule_can_run_parent_create_before_member_update():
    """An explicit parent/member edge overrides the legacy update-before-create preference."""
    events = []
    parent_orchestrator = FakeOrchestrator("parent", events)
    member_orchestrator = FakeOrchestrator("member", events)
    parent_model = FakeModel("port-channel10")
    member_model = FakeModel("Ethernet1/1")
    parent_resource = resource(
        0,
        parent_orchestrator,
        creates=[parent_model],
        resource_type="port_channel_access",
    )
    member_resource = resource(1, member_orchestrator, updates=[member_model], resource_type="ethernet_access")
    workflow_plan = plan(
        parent_resource,
        member_resource,
        execution_layers=(
            (scheduled_operation(parent_resource, "create", parent_model),),
            (scheduled_operation(member_resource, "update", member_model),),
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    writes = [event for event in events if event[0] in {"create", "update"}]
    assert result.failed is False
    assert writes == [
        ("create", "parent", ("port-channel10",)),
        ("update", "member", "Ethernet1/1"),
    ]


def test_routed_parent_barrier_deploys_and_discovers_before_child_create():
    """Only the accepted parent deploys early; the child deploys after its create."""
    events = []
    parent_orchestrator = FakeOrchestrator("parent", events)
    child_orchestrator = FakeOrchestrator("child", events)
    parent_model = FakeModel("port-channel10")
    child_model = FakeModel("port-channel10.10")
    parent_resource = resource(
        0,
        parent_orchestrator,
        creates=[parent_model],
        resource_type="port_channel_routed",
    )
    child_resource = resource(
        1,
        child_orchestrator,
        creates=[child_model],
        resource_type="subinterface_unmanaged",
    )
    parent_operation = scheduled_operation(parent_resource, "create", parent_model)
    workflow_plan = plan(
        parent_resource,
        child_resource,
        execution_layers=(
            (parent_operation,),
            (scheduled_operation(child_resource, "create", child_model),),
        ),
        parent_deployment_barriers=(parent_operation,),
    )

    result = InterfaceWorkflowExecutor(snapshot=ParentDiscoverySnapshot(events, ("trunk", "routed")), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.deploy_requests == 2
    assert result.deployment["status"] == "succeeded"
    assert [entry["interface_name"] for entry in result.deployment["targets"]] == [
        "port-channel10",
        "port-channel10.10",
    ]
    assert [event[0] for event in events if event[0] in {"create", "deploy", "exact", "refresh"}] == [
        "create",
        "deploy",
        "exact",
        "exact",
        "refresh",
        "create",
        "deploy",
    ]


def test_routed_parent_discovery_timeout_stops_child_without_redeploy(monkeypatch):
    """A successful parent deploy is not replayed when discovery never converges."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor._PARENT_DISCOVERY_TIMEOUT_SECONDS",
        0,
    )

    class CanonicalParentOrchestrator(FakeOrchestrator):
        def create_bulk(self, models):
            super().create_bulk(models)
            self._deploys = [(name.casefold(), switch_id) for name, switch_id in self._deploys]

    events = []
    parent_orchestrator = CanonicalParentOrchestrator("parent", events)
    child_orchestrator = FakeOrchestrator("child", events)
    parent_model = FakeModel("Port-channel10")
    child_model = FakeModel("port-channel10.10")
    parent_resource = resource(
        0,
        parent_orchestrator,
        creates=[parent_model],
        resource_type="port_channel_routed",
    )
    child_resource = resource(
        1,
        child_orchestrator,
        creates=[child_model],
        resource_type="subinterface_unmanaged",
    )
    parent_operation = scheduled_operation(parent_resource, "create", parent_model)
    workflow_plan = plan(
        parent_resource,
        child_resource,
        execution_layers=(
            (parent_operation,),
            (scheduled_operation(child_resource, "create", child_model),),
        ),
        parent_deployment_barriers=(parent_operation,),
    )

    result = InterfaceWorkflowExecutor(snapshot=ParentDiscoverySnapshot(events, ("trunk",)), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.deploy_requests == 1
    assert any("did not reach discovered routed mode" in error for error in result.errors)
    assert [event[0] for event in events if event[0] in {"create", "deploy"}] == [
        "create",
        "deploy",
    ]
    assert child_orchestrator.pending_deploys == ()


def test_routed_parent_deploy_failure_stops_child_without_replay():
    """An uncertain or rejected barrier deploy must never be retried by recovery."""

    class RejectingParentOrchestrator(FakeOrchestrator):
        def deploy_targets(self, targets):
            self.events.append(("deploy", self.name, tuple(targets)))
            self.rest_send.record(
                "/interfaceActions/deploy",
                success=False,
                changed=False,
                data={
                    "results": [
                        {
                            "name": targets[0][0],
                            "switchId": targets[0][1],
                            "status": "failed",
                            "message": "rejected",
                        }
                    ]
                },
            )
            raise RuntimeError("parent deploy rejected")

    events = []
    parent_orchestrator = RejectingParentOrchestrator("parent", events)
    child_orchestrator = FakeOrchestrator("child", events)
    parent_model = FakeModel("port-channel10")
    child_model = FakeModel("port-channel10.10")
    parent_resource = resource(
        0,
        parent_orchestrator,
        creates=[parent_model],
        resource_type="port_channel_routed",
    )
    child_resource = resource(
        1,
        child_orchestrator,
        creates=[child_model],
        resource_type="subinterface_unmanaged",
    )
    parent_operation = scheduled_operation(parent_resource, "create", parent_model)
    workflow_plan = plan(
        parent_resource,
        child_resource,
        execution_layers=(
            (parent_operation,),
            (scheduled_operation(child_resource, "create", child_model),),
        ),
        parent_deployment_barriers=(parent_operation,),
    )

    result = InterfaceWorkflowExecutor(snapshot=ParentDiscoverySnapshot(events, ("trunk",)), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.deploy_requests == 1
    assert result.deployment["status"] == "failed"
    assert [event[0] for event in events if event[0] in {"create", "deploy"}] == [
        "create",
        "deploy",
    ]


class RefreshingMemberFakeOrchestrator(FakeOrchestrator):
    """Record the mandatory post-parent member refresh hook."""

    def refresh_member_update_contexts(self, models):
        self.events.append(
            (
                "member_refresh",
                self.name,
                tuple(model.interface_name for model in models),
            )
        )


def test_dependency_schedule_refreshes_member_state_after_parent_mutation(monkeypatch):
    """A safe member PUT is rebuilt only after fresh post-parent controller state."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        RefreshingMemberFakeOrchestrator,
    )
    events = []
    parent_orchestrator = FakeOrchestrator("parent", events)
    member_orchestrator = RefreshingMemberFakeOrchestrator("member", events)
    parent_model = FakeModel("port-channel10")
    member_model = FakeModel("Ethernet1/1")
    parent_resource = resource(
        0,
        parent_orchestrator,
        updates=[parent_model],
        resource_type="port_channel_access",
    )
    member_resource = resource(1, member_orchestrator, updates=[member_model], resource_type="ethernet_access")
    workflow_plan = plan(
        parent_resource,
        member_resource,
        execution_layers=(
            (scheduled_operation(parent_resource, "update", parent_model),),
            (scheduled_operation(member_resource, "update", member_model, refresh_before=True),),
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    relevant = [event for event in events if event[0] in {"update", "member_refresh"}]
    assert relevant == [
        ("update", "parent", "port-channel10"),
        ("member_refresh", "member", ("Ethernet1/1",)),
        ("update", "member", "Ethernet1/1"),
    ]


def test_dependency_schedule_flushes_child_delete_before_parent_delete():
    """Dependent delete layers are sent separately so the child is gone first."""
    events = []
    parent_orchestrator = FakeOrchestrator("parent", events)
    child_orchestrator = FakeOrchestrator("child", events)
    parent_model = FakeModel("Ethernet1/1")
    child_model = FakeModel("Ethernet1/1.10")
    parent_resource = resource(
        0,
        parent_orchestrator,
        deletes=[parent_model],
        state="deleted",
        resource_type="ethernet_routed",
    )
    child_resource = resource(
        1,
        child_orchestrator,
        deletes=[child_model],
        state="deleted",
        resource_type="subinterface_managed",
    )
    workflow_plan = plan(
        parent_resource,
        child_resource,
        execution_layers=(
            (scheduled_operation(child_resource, "delete", child_model),),
            (scheduled_operation(parent_resource, "delete", parent_model),),
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), verify=True).execute(workflow_plan)

    removes = [event for event in events if event[0] == "remove"]
    assert result.failed is False
    assert [event[2] for event in removes] == [
        (("Ethernet1/1.10", "SERIAL1"),),
        (("Ethernet1/1", "SERIAL1"),),
    ]
    assert set(result.actual_after_by_resource) == {0, 1}
    assert {item.status for item in result.items} == {"succeeded"}


class SuccessfulChangedFalseFakeOrchestrator(FakeOrchestrator):
    """Return exact mutation success while the generic result changed flag is false."""

    def create_bulk(self, models):
        super().create_bulk(models)
        self.rest_send.results[-1]["changed"] = False


def test_executor_defaults_to_no_verification_and_skips_post_mutation_inventory_gets():
    events = []
    orchestrator = SuccessfulChangedFalseFakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1")]))
    snapshot = FakeSnapshot(events)

    result = InterfaceWorkflowExecutor(snapshot=snapshot).execute(workflow_plan)

    assert result.failed is False
    assert result.changed is True
    assert result.status == "staged"
    assert result.actual_after_by_resource == {}
    assert not any(event[0] in {"dirty", "refresh"} for event in events)
    assert snapshot.request_stats == {
        "interface_inventory_gets": 0,
        "interface_inventory_refreshes": 0,
        "interface_inventory_dirty_refetches": 0,
    }


def test_executor_defaults_to_staging_changes_without_deployment():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "staged"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert result.deployment["requested"] is False
    assert result.deployment["status"] == "disabled"
    assert "deploy" not in [event[0] for event in events]
    assert not any(event[0] in {"dirty", "refresh"} for event in events)
    assert result.actual_after_by_resource == {}


def test_deployment_only_execution_sends_one_exact_target_without_mutation_or_refresh():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(
        workflow_plan,
        deployment_targets=(("loopback1", "SERIAL1"),),
    )

    assert result.failed is False
    assert result.status == "completed"
    assert result.changed is True
    assert result.mutation_requests == 0
    assert result.deploy_requests == 1
    assert result.affected_switch_ids == ()
    assert result.items == ()
    assert result.actual_after_by_resource[0].values == ["before"]
    assert result.deployment == {
        "requested": True,
        "status": "succeeded",
        "targets": [
            {
                "interface_name": "loopback1",
                "switch_id": "SERIAL1",
                "status": "succeeded",
            }
        ],
    }
    assert events == [
        ("validate", "only"),
        ("deploy", "only", (("loopback1", "SERIAL1"),)),
    ]


def test_read_only_interface_preview_post_is_not_counted_as_mutation():
    """POST is not sufficient to classify an interface preview as a configuration write."""
    events = []
    orchestrator = FakeOrchestrator("only", events)
    orchestrator.rest_send.record("/api/v1/manage/fabrics/fabric_1/interfaceActions/preview")
    workflow_plan = plan(resource(0, orchestrator, actual=("before",)))

    assert InterfaceWorkflowExecutor._write_observations(workflow_plan) == (0, 0, False)


def test_verified_deployment_only_preview_keeps_refresh_without_false_mutation():
    """A no-diff replay counts the deploy, not its read-only verification preview."""

    class PreviewingDeployOrchestrator(FakeOrchestrator):
        def deploy_targets(self, targets):
            super().deploy_targets(targets)
            self.rest_send.record("/api/v1/manage/fabrics/fabric_1/interfaceActions/preview", changed=False)

    events = []
    orchestrator = PreviewingDeployOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, actual=("before",)))
    snapshot = FakeSnapshot(events)

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True, verify=True).execute(
        workflow_plan,
        deployment_targets=(("loopback1", "SERIAL1"),),
    )

    assert result.failed is False
    assert result.mutation_requests == 0
    assert result.deploy_requests == 1
    assert result.changed is True
    assert result.items == ()
    assert result.affected_switch_ids == workflow_plan.target_switch_ids
    assert result.actual_after_by_resource[0].values == ["before"]
    assert ("dirty", workflow_plan.target_switch_ids) in events
    assert ("refresh", workflow_plan.target_switch_ids) in events


def test_consolidated_deploy_previews_only_selected_vpc_parent_targets():
    """VPC create/delete and no-diff replay retain pair-aware preview context."""

    class ScopedFakeVpcOrchestrator(FakeOrchestrator):
        @staticmethod
        def _normalized_interface_pair(interface_name, switch_id):
            return interface_name.casefold(), switch_id

        def _queue_preview_derived_discovery(self, interface_name, switch_id):
            self.events.append(("queue_vpc_preview", interface_name, switch_id))

        def _discover_pending_preview_derived_identities(self, pairs):
            self.events.append(("discover_vpc_children", tuple(pairs)))

    events = []
    orchestrator = ScopedFakeVpcOrchestrator("vpc", events)
    resource_plan = resource(0, orchestrator, deletes=[FakeModel("vpc952")])
    resource_plan.adapter.ownership_domain = "vpc"
    resource_plan.proposed = FakeCollection([FakeModel("vpc951")])
    executor = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True)

    executor._prepare_vpc_deploy_context(
        plan(resource_plan),
        (("vpc951", "SERIAL1"), ("vpc952", "SERIAL1"), ("Ethernet1/41", "SERIAL1")),
    )

    assert events == [
        ("queue_vpc_preview", "vpc951", "SERIAL1"),
        ("queue_vpc_preview", "vpc952", "SERIAL1"),
        ("discover_vpc_children", (("vpc951", "SERIAL1"), ("vpc952", "SERIAL1"))),
    ]


def test_deploy_only_port_channel_replay_prepares_current_member_context():
    """A staged unchanged parent retains its member's exact 207 identity."""

    class ScopedPortChannel(FakeOrchestrator):
        def _prepare_deploy_context(self, model, switch_id):
            self.events.append(("members", model.interface_name, switch_id, tuple(model.ports)))

        @staticmethod
        def _proposed_members(model):
            return model.ports

        def _queue_preview_derived_discovery(self, name, switch_id):
            self.events.append(("preview_children", name, switch_id))

        @staticmethod
        def _removed_xe_members(_model, _switch_id):
            return []

        @staticmethod
        def _preview_and_queue_removed_xe_members(_model, _switch_id, _members):
            return False

    events = []
    orchestrator = ScopedPortChannel("pc", events)
    current = FakeModel("port-channel124")
    current.ports = ["GigabitEthernet1/0/14"]
    unrelated = FakeModel("port-channel125")
    unrelated.ports = []
    resource_plan = resource(0, orchestrator)
    resource_plan.adapter.ownership_domain = "port_channel"
    resource_plan.before = FakeCollection([current, unrelated])

    InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True)._prepare_port_channel_deploy_context(
        plan(resource_plan), (("port-channel124", "SERIAL1"),)
    )

    assert events == [
        ("members", "port-channel124", "SERIAL1", ("GigabitEthernet1/0/14",)),
        ("preview_children", "port-channel124", "SERIAL1"),
    ]


def test_deploy_only_memberless_port_channel_requires_scoped_child_preview():
    """Operational children absent from intent must be proven by parent preview."""

    class ScopedPortChannel(FakeOrchestrator):
        def _prepare_deploy_context(self, model, switch_id):
            self.events.append(("members", model.interface_name, switch_id))

        @staticmethod
        def _proposed_members(_model):
            return []

        def _queue_preview_derived_discovery(self, name, switch_id):
            self.events.append(("preview_children", name, switch_id))

        @staticmethod
        def _removed_xe_members(_model, _switch_id):
            return []

        @staticmethod
        def _preview_and_queue_removed_xe_members(_model, _switch_id, _members):
            return False

    events = []
    orchestrator = ScopedPortChannel("pc", events)
    resource_plan = resource(0, orchestrator)
    resource_plan.adapter.ownership_domain = "port_channel"
    resource_plan.before = FakeCollection([FakeModel("port-channel124")])

    InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True)._prepare_port_channel_deploy_context(
        plan(resource_plan), (("port-channel124", "SERIAL1"),)
    )

    assert events == [
        ("members", "port-channel124", "SERIAL1"),
        ("preview_children", "port-channel124", "SERIAL1"),
    ]


def test_deploy_only_port_channel_replay_adds_only_newly_proven_member_target():
    """A pending IOS-XE detach is deployed with its parent, not an unrelated queued target."""

    class ScopedPortChannel(FakeOrchestrator):
        def _prepare_deploy_context(self, _model, _switch_id):
            pass

        @staticmethod
        def _proposed_members(_model):
            return []

        def _queue_preview_derived_discovery(self, _name, _switch_id):
            pass

        @staticmethod
        def _removed_xe_members(_model, _switch_id):
            return ["GigabitEthernet1/0/16"]

        def _preview_and_queue_removed_xe_members(self, _model, switch_id, members):
            self.queue_deploy_targets([(name, switch_id) for name in members])
            return True

    events = []
    orchestrator = ScopedPortChannel("pc", events)
    resource_plan = resource(0, orchestrator)
    resource_plan.adapter.ownership_domain = "port_channel"
    resource_plan.before = FakeCollection([FakeModel("port-channel128")])
    orchestrator.queue_deploy_targets([("unrelated", "SERIAL2")])
    executor = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True)

    assert executor._deploy_pending(plan(resource_plan), supplemental_targets=(("port-channel128", "SERIAL1"),), mutation_targets=()) is True

    deploy_event = next(event for event in events if event[0] == "deploy")
    assert deploy_event[2] == (
        ("port-channel128", "SERIAL1"),
        ("GigabitEthernet1/0/16", "SERIAL1"),
    )


def test_rejected_member_preview_cannot_be_mistaken_for_successful_deployment():
    """A read-only preview may succeed even though no deploy request was sent."""

    class RejectedMemberPreview(FakeOrchestrator):
        def _prepare_deploy_context(self, _model, _switch_id):
            pass

        @staticmethod
        def _proposed_members(_model):
            return []

        def _queue_preview_derived_discovery(self, _name, _switch_id):
            pass

        @staticmethod
        def _removed_xe_members(_model, _switch_id):
            return ["GigabitEthernet1/0/16"]

        def _preview_and_queue_removed_xe_members(self, _model, _switch_id, _members):
            self.rest_send.record("/interfaceActions/preview", success=True, changed=False)
            raise RuntimeError("member has unrelated pending CLI")

    events = []
    orchestrator = RejectedMemberPreview("pc", events)
    parent = ("port-channel128", "SERIAL1")
    orchestrator.queue_deploy_targets([parent])
    resource_plan = resource(0, orchestrator)
    resource_plan.adapter.ownership_domain = "port_channel"
    resource_plan.before = FakeCollection([FakeModel(parent[0])])
    executor = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True)

    assert executor._deploy_pending(plan(resource_plan), supplemental_targets=(parent,), mutation_targets=()) is False
    assert not any(event[0] == "deploy" for event in events)
    assert executor._deployment["status"] == "failed"
    assert executor._deployment["targets"] == [{"interface_name": parent[0], "switch_id": parent[1], "status": "not_attempted"}]
    assert orchestrator.pending_deploys == (parent,)


def test_canonical_delete_queue_tracks_exact_partial_success_and_deploys_accepted_name():
    """IOS-XE wire casing must not make an accepted loopback deletion look skipped."""

    class CanonicalPartialRemove(FakeOrchestrator):
        def delete_bulk(self, models):
            for model in models:
                canonical = (model.interface_name.capitalize(), self.fabric_context.get_switch_id(model.switch_ip))
                self.queue_remove_targets([canonical])
                self.queue_deploy_targets([canonical])

        def remove_pending_queue(self, queue_name):
            assert queue_name == "remove"
            first, second = self.pending_removes
            self.rest_send.record(
                "/interfaceActions/remove",
                return_code=207,
                success=False,
                data={
                    "results": [
                        {"name": first[0], "switchId": first[1], "status": "success"},
                        {"name": second[0], "switchId": second[1], "status": "failed"},
                    ]
                },
            )
            self._removes = [second]

    events = []
    orchestrator = CanonicalPartialRemove("loopback", events)
    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(
        plan(resource(0, orchestrator, deletes=[FakeModel("loopback221"), FakeModel("loopback222")]))
    )

    assert result.failed is True
    assert {item.interface_name: item.status for item in result.items} == {
        "loopback221": "succeeded",
        "loopback222": "failed",
    }
    assert result.deployment["targets"] == [{"interface_name": "Loopback221", "switch_id": "SERIAL1", "status": "succeeded"}]
    assert orchestrator.pending_deploys == (("Loopback222", "SERIAL1"),)


def test_supplemental_and_mutation_deployment_targets_are_deduplicated_into_one_post():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(
        workflow_plan,
        deployment_targets=(("loopback1", "SERIAL1"), ("loopback2", "SERIAL1")),
    )

    deploy_events = [event for event in events if event[0] == "deploy"]
    assert result.failed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert len(deploy_events) == 1
    assert set(deploy_events[0][2]) == {
        ("loopback1", "SERIAL1"),
        ("loopback2", "SERIAL1"),
    }


def test_partial_deployment_only_failure_reports_successful_target_as_changed():
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_deploy=True)
    workflow_plan = plan(resource(0, orchestrator, actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(
        workflow_plan,
        deployment_targets=(("loopback1", "SERIAL1"), ("loopback2", "SERIAL1")),
    )

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.changed is True
    assert result.mutation_requests == 0
    assert result.deploy_requests == 1
    assert result.deployment["status"] == "partial_failure"
    assert {target["interface_name"]: target["status"] for target in result.deployment["targets"]} == {
        "loopback1": "succeeded",
        "loopback2": "failed",
    }


def test_transition_put_precedes_ordinary_updates_and_creates_then_deploys_once():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            transitions=[policy_transition("Ethernet1/1")],
            updates=[FakeModel("Ethernet1/2")],
            creates=[FakeModel("Ethernet1/3")],
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    phase_names = [event[0] for event in events]
    assert result.failed is False
    assert result.status == "completed"
    assert result.mutation_requests == 3
    assert result.deploy_requests == 1
    assert phase_names.index("transition") < phase_names.index("update") < phase_names.index("create") < phase_names.index("deploy")
    transition_item = next(item for item in result.items if item.action == "transition")
    assert transition_item.status == "succeeded"
    assert transition_item.to_dict() == {
        "resource_index": 0,
        "type": "loopback",
        "action": "transition",
        "switch_ip": "192.0.2.1",
        "switch_id": "SERIAL1",
        "interface_name": "Ethernet1/1",
        "status": "succeeded",
        "from_policy_type": "routedHost",
        "to_policy_type": "accessHost",
        "execution_sequence": 1,
    }
    deploy_event = next(event for event in events if event[0] == "deploy")
    assert set(deploy_event[2]) == {
        ("Ethernet1/1", "SERIAL1"),
        ("Ethernet1/2", "SERIAL1"),
        ("Ethernet1/3", "SERIAL1"),
    }


def test_transition_with_deploy_false_stages_one_put_without_physical_deployment():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, transitions=[policy_transition()]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "staged"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert result.deployment["requested"] is False
    assert result.deployment["status"] == "disabled"
    assert [event[0] for event in events].count("transition") == 1
    assert "deploy" not in [event[0] for event in events]


def test_transition_failure_stops_updates_creates_and_deployment():
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_transition=True)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            transitions=[policy_transition("Ethernet1/1")],
            updates=[FakeModel("Ethernet1/2")],
            creates=[FakeModel("Ethernet1/3")],
            actual=("before",),
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    status_by_action = {item.action: item.status for item in result.items}
    assert result.failed is True
    assert result.status == "failed"
    assert result.changed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert status_by_action == {
        "transition": "failed",
        "update": "not_attempted",
        "create": "not_attempted",
    }
    assert result.deployment["status"] == "not_attempted"
    assert not any(event[0] in {"update", "create", "deploy"} for event in events)
    assert events[-2:] == [
        ("dirty", ("SERIAL1", "SERIAL2")),
        ("refresh", ("SERIAL1", "SERIAL2")),
    ]
    assert result.actual_after_by_resource[0].values == ["before"]


def test_dispatched_write_without_response_or_readback_is_uncertain(monkeypatch):
    """A timeout after dispatch cannot be reported as a definite no-change."""
    events = []
    orchestrator = FakeOrchestrator("only", events)
    orchestrator.rest_send.mutation_attempt_count = 0

    def timed_out_update(_model, **_kwargs):
        orchestrator.rest_send.mutation_attempt_count += 1
        raise TimeoutError("write response was lost")

    monkeypatch.setattr(orchestrator, "update", timed_out_update)
    snapshot = FakeSnapshot(events)

    def failed_refresh(_switch_ids):
        raise RuntimeError("authoritative readback unavailable")

    monkeypatch.setattr(snapshot, "refresh", failed_refresh)
    workflow_plan = plan(resource(0, orchestrator, updates=[FakeModel("loopback1")], actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=False).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.changed is True  # Conservative: a controller mutation may have been accepted.
    assert result.mutation_requests == 1
    assert result.items[0].status == "uncertain"
    assert result.actual_after_by_resource == {}
    assert "readback unavailable" in "; ".join(result.errors)


def test_preflight_failure_sends_no_writes_and_leaves_every_item_not_attempted():
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_preflight=True)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1")], actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "failed"
    assert result.changed is False
    assert result.mutation_requests == 0
    assert result.deploy_requests == 0
    assert result.items[0].status == "not_attempted"
    assert not any(event[0] in {"create", "deploy", "dirty", "refresh"} for event in events)


def test_explicit_delete_preflight_is_repeated_immediately_before_writes() -> None:
    """Normal execution refuses a newly unsafe explicit delete before queueing or sending any mutation."""
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_delete_preflight=True)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            deletes=[FakeModel("Ethernet1/1")],
            state="deleted",
            actual=("before",),
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.changed is False
    assert result.mutation_requests == 0
    assert result.deploy_requests == 0
    assert result.items[0].status == "not_attempted"
    assert ("preflight_delete", "only") in events
    assert not any(event[0] in {"delete_bulk", "remove", "deploy"} for event in events)


def test_overridden_delete_does_not_call_explicit_delete_preflight() -> None:
    """Fabric-wide overridden keeps its distinct skip semantics instead of using the explicit-delete refusal hook."""
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_delete_preflight=True)
    workflow_plan = plan(resource(0, orchestrator, deletes=[FakeModel("loopback1")], state="overridden"))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert ("preflight_delete", "only") not in events
    assert ("delete_bulk", "only", ("loopback1",)) in events


def test_ios_xe_physical_delete_uses_selected_family_reset_and_one_consolidated_deploy(
    monkeypatch,
) -> None:
    """A physical delete keeps its IOS-XE reset on the selected family orchestrator."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        PlatformResetFakeOrchestrator,
    )
    events = []
    selected = PlatformResetFakeOrchestrator("access", events)
    desired = FakeModel("GigabitEthernet3")
    routed_proxy = FakeModel("GigabitEthernet3")
    workflow_plan = plan(
        resource(
            0,
            selected,
            deletes=[desired],
            platform_deletes=[routed_proxy],
            state="deleted",
            resource_type="ethernet_access",
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "completed"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert result.items[0].status == "succeeded"
    assert ("platform_delete_bulk", "access", ("GigabitEthernet3",)) in events
    assert ("platform_reset", "access", ("GigabitEthernet3", "SERIAL1")) in events
    deploy_events = [event for event in events if event[0] == "deploy"]
    assert deploy_events == [("deploy", "access", (("GigabitEthernet3", "SERIAL1"),))]
    assert selected.pending_deploys == ()


def test_scheduled_ios_xe_platform_deletes_are_filtered_to_each_dependency_layer(
    monkeypatch,
) -> None:
    """Later IOS-XE resets are neither executed early nor replayed in a later layer."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        PlatformResetFakeOrchestrator,
    )
    events = []
    orchestrator = PlatformResetFakeOrchestrator("access", events)
    first = FakeModel("GigabitEthernet3")
    second = FakeModel("GigabitEthernet4")
    first_proxy = FakeModel("GigabitEthernet3")
    second_proxy = FakeModel("GigabitEthernet4")
    resource_plan = resource(
        0,
        orchestrator,
        deletes=[first, second],
        platform_deletes=[first_proxy, second_proxy],
        state="deleted",
        resource_type="ethernet_access",
    )
    workflow_plan = plan(
        resource_plan,
        execution_layers=(
            (scheduled_operation(resource_plan, "delete", first),),
            (scheduled_operation(resource_plan, "delete", second),),
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert [event for event in events if event[0] == "platform_delete_bulk"] == [
        ("platform_delete_bulk", "access", ("GigabitEthernet3",)),
        ("platform_delete_bulk", "access", ("GigabitEthernet4",)),
    ]
    assert [event for event in events if event[0] == "platform_reset"] == [
        ("platform_reset", "access", ("GigabitEthernet3", "SERIAL1")),
        ("platform_reset", "access", ("GigabitEthernet4", "SERIAL1")),
    ]


def test_ios_xe_explicit_delete_uses_its_family_after_routed_overridden(
    monkeypatch,
) -> None:
    """An earlier routed overridden group cannot capture a later access-family IOS-XE reset."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        PlatformResetFakeOrchestrator,
    )
    events = []
    overridden = OverriddenPlatformResetFakeOrchestrator("routed_overridden", events)
    selected = PlatformResetFakeOrchestrator("access_deleted", events)
    desired = FakeModel("GigabitEthernet4")
    routed_proxy = FakeModel("GigabitEthernet4")
    workflow_plan = plan(
        resource(0, overridden, state="overridden", resource_type="ethernet_routed"),
        resource(
            1,
            selected,
            deletes=[desired],
            platform_deletes=[routed_proxy],
            state="deleted",
            resource_type="ethernet_access",
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert result.items[0].status == "succeeded"
    assert (
        "platform_delete_bulk_skipped",
        "routed_overridden",
        ("GigabitEthernet4",),
    ) not in events
    assert ("platform_delete_bulk", "access_deleted", ("GigabitEthernet4",)) in events
    assert (
        "platform_reset",
        "access_deleted",
        ("GigabitEthernet4", "SERIAL1"),
    ) in events


def test_direct_routed_ios_xe_delete_rechecks_platform_proxy_immediately_before_writes(
    monkeypatch,
) -> None:
    """A newly fabric-owned direct routed target is refused through its IOS-XE proxy before any mutation request."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        PlatformResetFakeOrchestrator,
    )
    events = []
    desired = FakeModel("GigabitEthernet5")
    routed_proxy = FakeModel("GigabitEthernet5")
    routed = PlatformResetPreflightFakeOrchestrator("routed_deleted", events, routed_proxy)
    workflow_plan = plan(
        resource(
            0,
            routed,
            deletes=[desired],
            platform_deletes=[routed_proxy],
            state="deleted",
            resource_type="ethernet_routed",
        ),
        auxiliary_orchestrators=(routed,),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.mutation_requests == 0
    assert result.deploy_requests == 0
    assert result.items[0].status == "not_attempted"
    assert [(event[0], event[1]) for event in events if event[0] == "preflight_delete_models"] == [
        ("preflight_delete_models", "routed_deleted"),
        ("preflight_delete_models", "routed_deleted"),
    ]
    assert not any(event[0] in {"platform_delete_bulk", "platform_reset", "deploy"} for event in events)


def test_family_specific_platform_resets_precede_consolidated_nx_resets(
    monkeypatch,
) -> None:
    """IOS-XE queues stay on their family owners and flush before NX normalize and PUT-reset work."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        OrderedEthernetFakeOrchestrator,
    )
    events = []
    access_xe = OrderedEthernetFakeOrchestrator("access_xe", events, queue_name="platform_reset", reset_profile="iosXeTrunkHost")
    routed_xe = OrderedEthernetFakeOrchestrator(
        "routed_xe",
        events,
        queue_name="platform_reset",
        reset_profile="iosXeRoutedHost",
    )
    nx_normalize = OrderedEthernetFakeOrchestrator("nx_normalize", events, queue_name="normalize")
    nx_reset = OrderedEthernetFakeOrchestrator("nx_reset", events, queue_name="reset")
    workflow_plan = plan(
        resource(
            0,
            access_xe,
            deletes=[FakeModel("GigabitEthernet3")],
            platform_deletes=[FakeModel("GigabitEthernet3")],
            state="deleted",
            resource_type="ethernet_access",
        ),
        resource(
            1,
            routed_xe,
            deletes=[FakeModel("GigabitEthernet4")],
            platform_deletes=[FakeModel("GigabitEthernet4")],
            state="deleted",
            resource_type="ethernet_routed",
        ),
        resource(
            2,
            nx_normalize,
            deletes=[FakeModel("Ethernet1/1")],
            state="deleted",
            resource_type="ethernet_trunk_host",
        ),
        resource(
            3,
            nx_reset,
            deletes=[FakeModel("Ethernet1/2")],
            state="deleted",
            resource_type="ethernet_access",
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 4
    assert result.deploy_requests == 1
    assert {item.status for item in result.items} == {"succeeded"}
    assert [(event[1], event[2], event[3]) for event in events if event[0] == "flush"] == [
        ("access_xe", "platform_reset", "iosXeTrunkHost"),
        ("routed_xe", "platform_reset", "iosXeRoutedHost"),
        ("access_xe", "normalize", "iosXeTrunkHost"),
        ("access_xe", "reset", "iosXeTrunkHost"),
    ]


def test_normalize_retry_uses_queue_drainage_not_response_position(monkeypatch) -> None:
    """Two PR #563 responses for one logical group still produce exact successful delete items."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        RetryingNormalizeFakeOrchestrator,
    )
    events = []
    orchestrator = RetryingNormalizeFakeOrchestrator("access", events)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            deletes=[FakeModel("Ethernet1/1"), FakeModel("Ethernet1/2")],
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 2
    assert result.deploy_requests == 1
    assert {item.status for item in result.items} == {"succeeded"}
    assert [event[0] for event in events if event[0].startswith("normalize_")] == [
        "normalize_first",
        "normalize_retry",
    ]


def test_normalize_exception_without_fresh_response_does_not_consume_stale_success(
    monkeypatch,
) -> None:
    """A transport exception keeps the target failed even when `response_current` contains an older HTTP 207 success."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        NoFreshResponseNormalizeFakeOrchestrator,
    )
    events = []
    orchestrator = NoFreshResponseNormalizeFakeOrchestrator("access", events)
    workflow_plan = plan(resource(0, orchestrator, deletes=[FakeModel("Ethernet1/1")], actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.changed is False
    assert result.mutation_requests == 0
    assert result.deploy_requests == 0
    assert result.items[0].status == "failed"
    assert orchestrator.pending_normalizes == (("Ethernet1/1", "SERIAL1"),)
    assert not any(event[0] == "deploy" for event in events)


def test_preflight_failure_reconciles_equal_vpc_names_by_pair_without_false_change(
    monkeypatch,
):
    """A read-only failed run keeps independent same-name pairs and reports no controller change."""
    switch_map = {
        "192.0.2.1": "SERIAL1",
        "192.0.2.2": "SERIAL2",
        "192.0.2.3": "SERIAL3",
        "192.0.2.4": "SERIAL4",
    }
    peer_ids = ("SERIAL2", "SERIAL1", "SERIAL4", "SERIAL3")
    responses = iter(
        {
            "interfaces": [
                {
                    "interfaceName": "vpc10",
                    "interfaceType": "vpc",
                    "configData": {
                        "mode": "access",
                        "networkOS": {
                            "networkOSType": "nx-os",
                            "policy": {
                                "policyType": "accessVpcHost",
                                "accessVlan": 10,
                                "peerSwitchId": peer_id,
                            },
                        },
                    },
                }
            ]
        }
        for peer_id in peer_ids
    )
    rest_send = RestSend({"fabric_name": "FABRIC1", "check_mode": True})
    context = FabricContext(rest_send=rest_send, fabric_name="FABRIC1")
    context._fabric_summary = {"local": True, "fabricStatus": "default"}
    context._switch_map = switch_map
    context._switch_map_by_id = {switch_id: switch_ip for switch_ip, switch_id in switch_map.items()}
    snapshot = InterfaceStateSnapshot(
        fabric_name="FABRIC1",
        fabric_context=context,
        request=lambda **_kwargs: next(responses),
    )
    planner = InterfaceWorkflowPlanner(
        snapshot=snapshot,
        vpc_pair_by_switch_ip={
            "192.0.2.1": "SERIAL2",
            "192.0.2.2": "SERIAL1",
            "192.0.2.3": "SERIAL4",
            "192.0.2.4": "SERIAL3",
        },
        vpc_discovered_pairs={frozenset({"SERIAL1", "SERIAL2"}), frozenset({"SERIAL3", "SERIAL4"})},
    )
    workflow_plan = planner.plan(
        [
            {
                "type": "vpc_access",
                "state": "merged",
                "config": [
                    {
                        "switch_ip": switch_ip,
                        "interface_name": "vpc10",
                        "config_data": {"network_os": {"policy": {"access_vlan": 20}}},
                    }
                    for switch_ip in ("192.0.2.1", "192.0.2.3")
                ],
            }
        ]
    )
    resource_plan = workflow_plan.resources[0]

    def reject_preflight(_self, _models):
        raise RuntimeError("switch is not capable")

    monkeypatch.setattr(type(resource_plan.orchestrator), "preflight", reject_preflight)

    result = InterfaceWorkflowExecutor(snapshot=snapshot).execute(workflow_plan)

    actual = result.actual_after_by_resource[0]
    assert result.failed is True
    assert result.mutation_requests == 0
    assert snapshot.request_stats["interface_inventory_gets"] == 4
    assert len(actual) == 2
    assert {item.get_identifier_value() for item in actual} == {
        ("192.0.2.1", "vpc10"),
        ("192.0.2.3", "vpc10"),
    }
    assert result.changed is False
    assert result.status == "failed"


def test_preflight_failure_discards_uncommitted_planning_overlay_before_reporting_actual_state():
    rest_send = RestSend({"fabric_name": "FABRIC1", "check_mode": True})
    context = FabricContext(rest_send=rest_send, fabric_name="FABRIC1")
    context._switch_map = {"192.0.2.1": "SERIAL1"}
    context._switch_map_by_id = {"SERIAL1": "192.0.2.1"}
    snapshot = InterfaceStateSnapshot(
        fabric_name="FABRIC1",
        fabric_context=context,
        request=lambda **_kwargs: {
            "interfaces": [
                {
                    "interfaceName": "loopback1",
                    "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
                }
            ]
        },
    )
    snapshot.load_switch("SERIAL1")
    snapshot.apply_overlay(
        "SERIAL1",
        upserts=[
            {
                "interfaceName": "loopback1",
                "configData": {"networkOS": {"policy": {"policyType": "projected"}}},
            }
        ],
    )

    class SnapshotAdapter:
        ownership_domain = "loopback"

        def existing_collection(self, _orchestrator):
            current = snapshot.cached_interface("SERIAL1", "loopback1")
            return FakeCollection(["before" if snapshot.policy_type(current) == "loopback" else "projected"])

    events = []
    orchestrator = FakeOrchestrator("reject", events, fail_preflight=True)
    resource_plan = resource(0, orchestrator, updates=[FakeModel("loopback1")])
    resource_plan.adapter = SnapshotAdapter()

    result = InterfaceWorkflowExecutor(snapshot=snapshot).execute(plan(resource_plan))

    assert result.failed is True
    assert result.status == "failed"
    assert result.changed is False
    assert result.mutation_requests == 0
    assert result.actual_after_by_resource[0].values == ["before"]
    assert snapshot.policy_type(snapshot.cached_interface("SERIAL1", "loopback1")) == "loopback"


def test_overridden_execution_preflight_receives_retained_no_diff_interfaces():
    events = []

    class RecordingOrchestrator(FakeOrchestrator):
        def preflight(self, models):
            events.append(("preflight_models", tuple(model.interface_name for model in models)))

    orchestrator = RecordingOrchestrator("retained", events)
    resource_plan = resource(0, orchestrator, deletes=[FakeModel("loopback20")], state="overridden")
    resource_plan.proposed = FakeCollection([FakeModel("loopback10")])
    executor = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events))

    assert executor._enable_writes_and_preflight(plan(resource_plan)) is True
    assert ("preflight_models", ("loopback10",)) in events


def test_207_exact_success_allowlist_fails_all_identified_non_success_outcomes():
    """HTTP 207 trusts only exact success while retaining target-specific mixed-success evidence."""
    targets = tuple((f"loopback{index}", "SERIAL1") for index in range(1, 7))
    response = {
        "RETURN_CODE": 207,
        "DATA": {
            "results": [
                {"name": "loopback1", "switchId": "SERIAL1", "status": " Success "},
                {
                    "name": "loopback2",
                    "switchId": "SERIAL1",
                    "message": "status omitted",
                },
                {
                    "name": "loopback3",
                    "switchId": "SERIAL1",
                    "status": None,
                    "message": "status null",
                },
                {
                    "name": "loopback4",
                    "switchId": "SERIAL1",
                    "status": "warning",
                    "message": "partially applied",
                },
                {
                    "name": "loopback5",
                    "switchId": "SERIAL1",
                    "status": "notexecuted",
                    "message": "dependency failed",
                },
                {
                    "name": "loopback6",
                    "switchId": "SERIAL1",
                    "status": "futureStatus",
                    "message": "unknown outcome",
                },
            ]
        },
    }

    classified = InterfaceWorkflowExecutor._classify_response(
        targets,
        response,
        {"success": False, "changed": True},
        "bulk create failed",
    )

    assert classified == {
        targets[0]: ("succeeded", None),
        targets[1]: ("failed", "status omitted"),
        targets[2]: ("failed", "status null"),
        targets[3]: ("failed", "partially applied"),
        targets[4]: ("failed", "dependency failed"),
        targets[5]: ("failed", "unknown outcome"),
    }


def test_207_unidentified_non_success_fails_unclassified_targets():
    """An unidentified non-success 207 item fails closed without erasing an identified success."""
    targets = (("loopback1", "SERIAL1"), ("loopback2", "SERIAL1"))
    response = {
        "RETURN_CODE": 207,
        "DATA": {
            "results": [
                {"name": "loopback1", "switchId": "SERIAL1", "status": "success"},
                {"status": "warning", "message": "controller omitted target identity"},
            ]
        },
    }

    classified = InterfaceWorkflowExecutor._classify_response(
        targets,
        response,
        {"success": False, "changed": True},
        "bulk create failed",
    )

    assert classified == {
        targets[0]: ("succeeded", None),
        targets[1]: ("failed", "bulk create failed"),
    }


def test_207_success_result_with_missing_target_outcome_fails_without_uncertain_status():
    """A successful top-level 207 cannot substitute for exact-success evidence for every requested target."""
    targets = (
        ("loopback1", "SERIAL1"),
        ("loopback2", "SERIAL1"),
        ("loopback3", "SERIAL1"),
    )
    response = {
        "RETURN_CODE": 207,
        "DATA": {
            "results": [
                {"name": "loopback1", "switchId": "SERIAL1", "status": "success"},
                {
                    "name": "loopback2",
                    "switchId": "SERIAL1",
                    "status": "failed",
                    "message": "invalid policy",
                },
            ]
        },
    }

    classified = InterfaceWorkflowExecutor._classify_response(
        targets,
        response,
        {"success": True, "changed": True},
        "bulk create failed",
    )

    assert classified == {
        targets[0]: ("succeeded", None),
        targets[1]: ("failed", "invalid policy"),
        targets[2]: ("failed", "bulk create failed"),
    }


def test_normal_return_207_create_omitting_target_fails_end_to_end():
    """A non-raising bulk create still fails when its HTTP 207 omits a requested target."""
    events = []
    orchestrator = NormalReturn207CreateFakeOrchestrator("only", events, omit_last=True)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert {item.interface_name: item.status for item in result.items} == {
        "loopback1": "succeeded",
        "loopback2": "failed",
    }
    assert result.deployment == {
        "requested": True,
        "status": "succeeded",
        "targets": [
            {
                "interface_name": "loopback1",
                "switch_id": "SERIAL1",
                "status": "succeeded",
            }
        ],
    }
    assert result.errors == (
        "resources[0] loopback bulk create failed on SERIAL1: HTTP 207 response did not report exact success for every requested interface.",
    )


def test_normal_return_207_create_with_exact_success_for_every_target_succeeds():
    """A non-raising HTTP 207 remains successful when every requested target has exact success evidence."""
    events = []
    orchestrator = NormalReturn207CreateFakeOrchestrator("only", events, omit_last=False)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "staged"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert {item.status for item in result.items} == {"succeeded"}
    assert result.errors == ()


@pytest.mark.parametrize("accepted_names", [(), ("loopback1",), ("loopback1", "loopback2")])
def test_flat_500_create_recovery_get_only_accepts_exact_queued_targets(accepted_names):
    """A successful recovery GET cannot turn a failed bulk POST into an all-target success."""
    events = []

    class RecoveringCreate(FakeOrchestrator):
        def create_bulk(self, models):
            self.events.append(("create", self.name, tuple(model.interface_name for model in models)))
            self.rest_send.record("/interfaces", success=False, changed=False, return_code=500)
            self.queue_deploy_targets((name, "SERIAL1") for name in accepted_names)
            self.rest_send.record(
                "/interfaces",
                method="GET",
                success=True,
                changed=False,
                data={"interfaces": []},
            )
            raise RuntimeError("bulk create failed after recovery")

    orchestrator = RecoveringCreate("recovering", events)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            creates=[FakeModel("loopback1"), FakeModel("loopback2")],
            actual=("after",) if accepted_names else ("before",),
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.mutation_requests == 1
    assert result.changed is bool(accepted_names)
    assert {item.interface_name: item.status for item in result.items} == {
        name: ("succeeded" if name in accepted_names else "failed") for name in ("loopback1", "loopback2")
    }
    deployed = {entry["interface_name"] for entry in result.deployment["targets"]}
    assert deployed == set(accepted_names)
    assert result.deploy_requests == (1 if accepted_names else 0)


def test_normal_return_207_ethernet_normalize_omitting_target_fails_end_to_end(
    monkeypatch,
):
    """A non-raising Ethernet normalize HTTP 207 is classified against every queued delete."""
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.EthernetBaseOrchestrator",
        NormalReturn207EthernetFakeOrchestrator,
    )
    events = []
    orchestrator = NormalReturn207EthernetFakeOrchestrator("ethernet", events)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            deletes=[FakeModel("Ethernet1/1"), FakeModel("Ethernet1/2")],
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert {item.interface_name: item.status for item in result.items} == {
        "Ethernet1/1": "succeeded",
        "Ethernet1/2": "failed",
    }
    assert result.deployment == {
        "requested": True,
        "status": "succeeded",
        "targets": [
            {
                "interface_name": "Ethernet1/1",
                "switch_id": "SERIAL1",
                "status": "succeeded",
            }
        ],
    }


def test_normal_return_207_deploy_omitting_target_fails_end_to_end():
    """A non-raising deployment HTTP 207 cannot mark an omitted requested target successful."""
    events = []
    orchestrator = NormalReturn207DeployFakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert {item.status for item in result.items} == {"succeeded"}
    assert result.deployment["status"] == "partial_failure"
    assert {entry["interface_name"]: entry["status"] for entry in result.deployment["targets"]} == {
        "loopback1": "succeeded",
        "loopback2": "failed",
    }
    assert result.errors == ("Consolidated interface deployment failed: HTTP 207 response did not report exact success for every requested interface.",)


def test_preview_verified_207_deploy_is_not_rejected_by_second_raw_response_check():
    """The executor accepts exact proof returned by the shared deploy path."""

    events = []
    orchestrator = PreviewVerified207DeployFakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.deployment["status"] == "succeeded"
    assert {entry["status"] for entry in result.deployment["targets"]} == {"succeeded"}


def test_update_result_is_not_replaced_by_later_read_only_preview_post():
    """An exact member preview after a successful PUT is not itself a second mutation result."""

    class PreviewingUpdate(FakeOrchestrator):
        def update(self, model, existing_data=None, **_kwargs):
            super().update(model, existing_data=existing_data)
            self.rest_send.record(
                "/interfaceActions/preview",
                method="POST",
                return_code=207,
                changed=False,
                data={"configurationDiffs": []},
            )

    events = []
    orchestrator = PreviewingUpdate("pc", events)
    workflow_plan = plan(resource(0, orchestrator, updates=[FakeModel("port-channel128")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "staged"
    assert result.mutation_requests == 1
    assert {item.status for item in result.items} == {"succeeded"}


def test_deploy_switch_scoped_207_success_does_not_prove_requested_interfaces():
    """Switch-wide failure implicates its targets; success needs per-interface proof."""
    events = []
    orchestrator = MixedSwitch207DeployFakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, actual=("before",)))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(
        workflow_plan,
        deployment_targets=(
            ("loopback1", "SERIAL1"),
            ("loopback2", "SERIAL1"),
            ("loopback3", "SERIAL2"),
        ),
    )

    assert result.failed is True
    assert result.status == "failed"
    assert result.mutation_requests == 0
    assert result.deploy_requests == 1
    assert result.deployment["status"] == "failed"
    assert {(entry["interface_name"], entry["switch_id"]): entry["status"] for entry in result.deployment["targets"]} == {
        ("loopback1", "SERIAL1"): "failed",
        ("loopback2", "SERIAL1"): "failed",
        ("loopback3", "SERIAL2"): "failed",
    }


def test_bulk_create_matches_loopback_switch_and_policy_request_boundaries():
    """A later loopback policy-group failure does not erase earlier group success evidence."""
    events = []
    orchestrator = PolicyGroupedFakeOrchestrator("only", events)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            creates=[
                FakeModel("loopback1", policy_type="loopback"),
                FakeModel("loopback2", policy_type="loopback"),
                FakeModel("loopback3", policy_type="mplsLoopback"),
            ],
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert [event for event in events if event[0] == "create"] == [
        ("create", "only", ("loopback1", "loopback2"), "loopback"),
        ("create", "only", ("loopback3",), "mplsLoopback"),
    ]
    assert {item.interface_name: item.status for item in result.items} == {
        "loopback1": "succeeded",
        "loopback2": "succeeded",
        "loopback3": "failed",
    }
    assert orchestrator.pending_deploys == (
        ("loopback1", "SERIAL1"),
        ("loopback2", "SERIAL1"),
    )
    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.changed is True
    assert result.mutation_requests == 2
    assert result.deploy_requests == 0


def test_mixed_create_response_deploys_only_the_exact_successful_item():
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_create=True)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    statuses = {item.interface_name: item.status for item in result.items}
    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.changed is True
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert statuses == {"loopback1": "succeeded", "loopback2": "failed"}
    assert result.deployment == {
        "requested": True,
        "status": "succeeded",
        "targets": [
            {
                "interface_name": "loopback1",
                "switch_id": "SERIAL1",
                "status": "succeeded",
            }
        ],
    }
    assert events[-2:] == [
        ("dirty", ("SERIAL1", "SERIAL2")),
        ("refresh", ("SERIAL1", "SERIAL2")),
    ]


def test_mixed_create_batches_independent_families_and_switches_once():
    events = []
    loopback = MixedCreateFakeOrchestrator("loopback", events)
    subinterface = MixedCreateFakeOrchestrator("subinterface", events)
    subinterface.rest_send = loopback.rest_send
    workflow_plan = plan(
        resource(0, loopback, creates=[FakeModel("loopback10")], resource_type="loopback"),
        resource(1, subinterface, creates=[FakeModel("Ethernet1/1.10", switch_ip="192.0.2.2")], resource_type="subinterface_unmanaged"),
    )

    result = InterfaceWorkflowExecutor(snapshot=CompleteFakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert {item.interface_name: item.status for item in result.items} == {"loopback10": "succeeded", "Ethernet1/1.10": "succeeded"}
    assert loopback.pending_deploys == (("loopback10", "SERIAL1"),)
    assert subinterface.pending_deploys == (("Ethernet1/1.10", "SERIAL2"),)
    assert [event for event in events if event[0] == "mixed_create"] == [("mixed_create", ("loopback10", "Ethernet1/1.10"))]


def test_mixed_create_runs_unqualified_singleton_on_established_create_path():
    events = []
    orchestrator = MixedCreateFakeOrchestrator("loopback", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback10"), FakeModel("fallback"), FakeModel("loopback11")]))

    result = InterfaceWorkflowExecutor(snapshot=CompleteFakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 2
    assert [event[0] for event in events if event[0] in {"create", "mixed_create"}] == ["create", "mixed_create"]
    assert [event for event in events if event[0] == "create"] == [("create", "loopback", ("fallback",))]
    assert [event for event in events if event[0] == "mixed_create"] == [("mixed_create", ("loopback10", "loopback11"))]


def test_mixed_create_partial_207_reports_only_exact_accepted_family():
    events = []
    loopback = MixedCreateFakeOrchestrator("loopback", events, fail_name="Ethernet1/1.10")
    subinterface = MixedCreateFakeOrchestrator("subinterface", events)
    subinterface.rest_send = loopback.rest_send
    workflow_plan = plan(
        resource(0, loopback, creates=[FakeModel("loopback10")], resource_type="loopback"),
        resource(1, subinterface, creates=[FakeModel("Ethernet1/1.10", switch_ip="192.0.2.2")], resource_type="subinterface_unmanaged"),
    )

    result = InterfaceWorkflowExecutor(snapshot=CompleteFakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.mutation_requests == 1
    assert {item.interface_name: item.status for item in result.items} == {"loopback10": "succeeded", "Ethernet1/1.10": "failed"}
    assert loopback.pending_deploys == (("loopback10", "SERIAL1"),)
    assert not subinterface.pending_deploys
    rejected = next(item for item in result.items if item.interface_name == "Ethernet1/1.10")
    assert rejected.rejection["source"] == "native_named_sync_rejection_v1"
    assert rejected.rejection["switch_id"] == "SERIAL2"
    assert rejected.rejection["interface_name"] == "Ethernet1/1.10"


def test_mixed_deploy_response_reports_target_outcomes_without_erasing_mutation_success():
    events = []
    orchestrator = FakeOrchestrator("only", events, fail_deploy=True)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    deploy_statuses = {item["interface_name"]: item["status"] for item in result.deployment["targets"]}
    assert result.failed is True
    assert result.status == "partial_failure"
    assert result.changed is True
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert {item.status for item in result.items} == {"succeeded"}
    assert result.deployment["status"] == "partial_failure"
    assert deploy_statuses == {"loopback1": "succeeded", "loopback2": "failed"}


def test_deploy_false_stages_changes_without_sending_deploy_request():
    events = []
    orchestrator = FakeOrchestrator("only", events)
    workflow_plan = plan(resource(0, orchestrator, creates=[FakeModel("loopback1")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.status == "staged"
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert result.deployment["status"] == "disabled"
    assert "deploy" not in [event[0] for event in events]


class CacheAwareFakeVpcOrchestrator(FakeOrchestrator):
    """Exercise the production vPC peer resolver through each executor write phase."""

    fabric_name = "FABRIC1"

    def __init__(self, name, events):
        super().__init__(name, events)
        self._peer_serial_cache = {}

    def _request(self, *, path, verb, not_found_ok=False):
        del verb, not_found_ok
        self.rest_send.record(path, changed=False, method="GET")
        return {"peerSwitchId": "UNSEEDED_PEER"}

    def _resolve_model_peer(self, model):
        switch_id = self.fabric_context.get_switch_id(model.switch_ip)
        return VpcInterfaceBaseOrchestrator._resolve_peer_switch_id(self, model.switch_ip, switch_id)

    def update(self, model, existing_data=None, **_kwargs):
        self._resolve_model_peer(model)
        return super().update(model, existing_data=existing_data)

    def create_bulk(self, models):
        for model in models:
            self._resolve_model_peer(model)
        return super().create_bulk(models)


def test_seeded_shared_vpc_cache_avoids_pair_gets_during_transition_update_and_create():
    events = []
    access = CacheAwareFakeVpcOrchestrator("access", events)
    trunk = CacheAwareFakeVpcOrchestrator("trunk", events)
    shared_cache = {
        "SERIAL1": "SERIAL2",
        "SERIAL2": "SERIAL1",
    }
    VpcInterfaceBaseOrchestrator.share_peer_serial_cache(access, shared_cache)
    VpcInterfaceBaseOrchestrator.share_peer_serial_cache(trunk, shared_cache)
    workflow_plan = plan(
        resource(
            0,
            access,
            transitions=[policy_transition("vpc10")],
            updates=[FakeModel("vpc11")],
        ),
        resource(
            1,
            trunk,
            creates=[FakeModel("vpc20", "192.0.2.2")],
        ),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    responses = [*access.rest_send.responses, *trunk.rest_send.responses]
    assert result.failed is False
    assert result.mutation_requests == 3
    assert access._peer_serial_cache is shared_cache
    assert trunk._peer_serial_cache is shared_cache
    assert all(response["METHOD"] != "GET" for response in responses)
    assert all("/vpcPair" not in response["REQUEST_PATH"] for response in responses)


def test_workflow_bulk_updates_across_resource_groups_use_one_post() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    loopbacks = BulkFake("loopback", events)
    second = BulkFake("second", events)
    workflow_plan = plan(
        resource(0, loopbacks, updates=[FakeModel("loopback1")]),
        resource(1, second, updates=[FakeModel("loopback2")]),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert [event for event in events if event[0] == "bulk_modify"] == [("bulk_modify", "loopback", ("loopback1", "loopback2"))]
    assert all(item.status == "succeeded" for item in result.items)


@pytest.mark.parametrize("bulk_eligible", [False, True])
def test_single_update_passes_previous_model_for_removed_member_deploy_context(bulk_eligible) -> None:
    class PreviousAware(FakeOrchestrator):
        received_previous = None

        def update(self, model, **kwargs):
            self.received_previous = kwargs.get("previous_model")
            return super().update(model)

    class BulkPreviousAware(BulkUpdateOrchestrator, PreviousAware):
        pass

    class BeforeCollection(FakeCollection):
        def __init__(self, previous):
            super().__init__([previous])
            self.previous = previous

        def get(self, identifier):
            return self.previous if identifier == self.previous.get_identifier_value() else None

    events = []
    orchestrator = (BulkPreviousAware if bulk_eligible else PreviousAware)("port-channel", events)
    previous = FakeModel("port-channel901")
    desired = FakeModel("port-channel901")
    resource_plan = resource(0, orchestrator, updates=[desired], resource_type="port_channel_access")
    resource_plan.before = BeforeCollection(previous)

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(plan(resource_plan))

    assert result.failed is False
    assert orchestrator.received_previous is previous


def test_medium_bulk_update_layer_stays_in_one_request() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    loopbacks = BulkFake("loopback", events)
    updates = [FakeModel(f"loopback{index}", "192.0.2.1") for index in range(450)]

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(plan(resource(0, loopbacks, updates=updates)))

    assert result.failed is False
    assert result.mutation_requests == 1
    bulk_events = [event for event in events if event[0] == "bulk_modify"]
    assert len(bulk_events) == 1
    assert len(bulk_events[0][2]) == 450


def test_workflow_mixed_policies_share_one_bulk_update() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    loopbacks = BulkFake("loopback", events)
    svis = BulkFake("svi", events)
    workflow_plan = plan(
        resource(0, loopbacks, updates=[FakeModel("loopback1")]),
        resource(1, svis, updates=[FakeModel("Vlan100")], resource_type="svi"),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert [event for event in events if event[0] == "bulk_modify"] == [("bulk_modify", "loopback", ("loopback1", "Vlan100"))]
    assert loopbacks.pending_deploys == (("loopback1", "SERIAL1"),)
    assert svis.pending_deploys == (("Vlan100", "SERIAL1"),)


@pytest.mark.parametrize("vpc_result_name", ["SERIAL1~SERIAL2~vpc10", "SERIAL2~SERIAL1~vpc10"])
def test_workflow_vpc_pair_qualified_bulk_result_is_exact_success(vpc_result_name) -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    class PairBulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        def prepare_bulk_description_update(self, model, previous):
            payload = super().prepare_bulk_description_update(model, previous)
            payload["interfaceType"] = "vpc"
            payload["configData"]["networkOS"]["policy"].update({"policyType": "accessVpcHost", "peerSwitchId": "SERIAL2"})
            return payload

        def modify_bulk_prepared(self, payloads, **kwargs):
            super().modify_bulk_prepared(payloads, **kwargs)
            for row in self.rest_send.response_current["DATA"]["results"]:
                if row["name"].endswith("~vpc10"):
                    row["name"] = vpc_result_name

    events = []
    vpcs = PairBulkFake("vpc", events)
    loopbacks = BulkFake("loopback", events)
    workflow_plan = plan(
        resource(0, vpcs, updates=[FakeModel("vpc10")], resource_type="vpc_access"),
        resource(1, loopbacks, updates=[FakeModel("loopback1")]),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert all(item.status == "succeeded" for item in result.items)


def test_workflow_interleaved_switch_updates_regroup_within_layer() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    first = BulkFake("first", events)
    second = BulkFake("second", events)
    third = BulkFake("third", events)
    workflow_plan = plan(
        resource(0, first, updates=[FakeModel("loopback1", "192.0.2.1")]),
        resource(1, second, updates=[FakeModel("loopback2", "192.0.2.2")]),
        resource(2, third, updates=[FakeModel("loopback3", "192.0.2.1")]),
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert [event for event in events if event[0] == "bulk_modify"] == [("bulk_modify", "first", ("loopback1", "loopback2", "loopback3"))]


def test_workflow_200_eligible_updates_use_one_request() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    orchestrator = BulkFake("loopback", events)
    models = [FakeModel(f"loopback{index}") for index in range(200)]
    workflow_plan = plan(resource(0, orchestrator, updates=models))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert len([event for event in events if event[0] == "bulk_modify"][0][2]) == 200


def test_workflow_bulk_partial_207_preserves_exact_success() -> None:
    class BulkFake(BulkUpdateOrchestrator, FakeOrchestrator):
        pass

    events = []
    orchestrator = BulkFake("loopback", events)
    orchestrator.fail_bulk_name = "loopback2"
    workflow_plan = plan(resource(0, orchestrator, updates=[FakeModel("loopback1"), FakeModel("loopback2")]))

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events)).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert {item.interface_name: item.status for item in result.items} == {
        "loopback1": "succeeded",
        "loopback2": "failed",
    }
    assert orchestrator.pending_deploys == (("loopback1", "SERIAL1"),)


def test_dot1q_partial_create_deploys_only_the_accepted_port():
    events = []
    orchestrator = FakeOrchestrator("dot1q", events, fail_create=True)
    workflow_plan = plan(
        resource(
            0,
            orchestrator,
            creates=[FakeModel("Ethernet1/40"), FakeModel("Ethernet1/41")],
            resource_type="ethernet_dot1q_tunnel_host",
        )
    )

    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.status == "partial_failure"
    assert {item.interface_name: item.status for item in result.items} == {"Ethernet1/40": "succeeded", "Ethernet1/41": "failed"}
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert result.deployment["targets"] == [{"interface_name": "Ethernet1/40", "switch_id": "SERIAL1", "status": "succeeded"}]


def _dot1q_bulk_workflow(
    monkeypatch,
    targets,
    *,
    outcomes=None,
    reject_empty=False,
    unchanged=False,
    description_only=False,
    from_access=False,
    state="replaced",
    omit_description=False,
    existing_policy=None,
):
    """Use real family planners and payload guards with an in-memory ND transport."""
    from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator

    monkeypatch.setattr(EthernetBaseOrchestrator, "_fabric_link_endpoints", lambda _self: set())
    for hook in ("validate_prerequisites", "preflight", "preflight_create", "preflight_delete"):
        monkeypatch.setattr(EthernetBaseOrchestrator, hook, lambda _self, *_args: None)
    rest = RestSend({"fabric_name": "FABRIC1", "check_mode": True})
    rest.controller_version = "4.3.1.175"
    context = FabricContext(rest_send=rest, fabric_name="FABRIC1")
    context._fabric_summary = {"local": True, "fabricStatus": "default"}
    context._switch_map = {"192.0.2.1": "SERIAL1", "192.0.2.2": "SERIAL2"}
    context._switch_map_by_id = {serial: ip for ip, serial in context._switch_map.items()}
    inventory = {"SERIAL1": {}, "SERIAL2": {}}
    resources = []
    for family, ip, name, description in targets:
        serial = context._switch_map[ip]
        policy_type = "dot1qTunnelHost" if family == "ethernet_dot1q_tunnel_host" else "accessHost"
        mode = "dot1qTunnel" if family == "ethernet_dot1q_tunnel_host" else "access"
        if from_access:
            policy_type, mode = "accessHost", "access"
        policy = {"policyType": policy_type, "accessVlan": 150, "description": "old"}
        policy.update(deepcopy(existing_policy or {}))
        if policy_type == "dot1qTunnelHost":
            policy["ptp"] = False  # ND echoes this field, but it is not writable.
        inventory[serial][name.casefold()] = {
            "interfaceName": name,
            "switchId": serial,
            "interfaceType": "ethernet",
            "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": policy}},
            "operData": {"portChannelId": -1},
        }
        resources.append(
            {
                "type": family,
                "state": state,
                "config": [
                    {
                        "switch_ip": ip,
                        "interface_names": [name],
                        "config_data": {
                            "network_os": {
                                "policy": {
                                    "access_vlan": 150 if unchanged or description_only else 151,
                                    "description": "old" if unchanged else description,
                                }
                            }
                        },
                    }
                ],
            }
        )
    if omit_description:
        for resource_config in resources:
            resource_config["config"][0]["config_data"]["network_os"]["policy"].pop("description")
    reads = []

    def read(**kwargs):
        serial = next(serial for serial in inventory if serial in kwargs["path"])
        reads.append(serial)
        rows = deepcopy(list(inventory[serial].values()))
        if "interfacesSummary" in kwargs["path"]:
            rows = [
                {
                    "interfaceName": row["interfaceName"],
                    "interfaceType": "ethernet",
                    "switchId": serial,
                    "policyType": row["configData"]["networkOS"]["policy"]["policyType"],
                    "editAllowed": True,
                    "rbacAccessible": True,
                    "blockConfig": False,
                    "markDeleted": False,
                    "hasDeletedOverlay": False,
                    "policyChangeSupported": True,
                }
                for row in rows
            ]
        return {"interfaces": rows}

    snapshot = InterfaceStateSnapshot(fabric_name="FABRIC1", fabric_context=context, request=read)

    def sender(params):
        value = RestSend(dict(params, check_mode=True))
        value.controller_version = "4.3.1.175"
        return value

    workflow_plan = InterfaceWorkflowPlanner(snapshot=snapshot, rest_send_factory=sender, run_capability_preflight=False).plan(resources)
    requests = []
    rejected = set()

    def record(owner, path, method, data, code, result_data, *, success):
        response = {"REQUEST_PATH": path, "METHOD": method, "RETURN_CODE": code, "DATA": result_data}
        owner.rest_send.response_current = response
        owner.rest_send.add_response(response)
        result = {"success": success, "changed": success or code == 207}
        owner.rest_send.result_current = result
        owner.rest_send.add_result(result)
        requests.append((method, path, deepcopy(data)))
        return response

    def request(owner, path, verb, data=None, not_found_ok=False, operation_type=None):
        method = getattr(verb, "value", verb)
        if method == "POST" and path.endswith("/interfaceActions/modify"):
            rows = (
                outcomes(data["interfaces"])
                if outcomes
                else [{"name": f"{item['switchId']}~{item['interfaceName']}", "status": "success"} for item in data["interfaces"]]
            )
            record(owner, path, method, data, 207, {"results": rows}, success=True)
            for item in data["interfaces"]:
                name = f"{item['switchId']}~{item['interfaceName']}"
                exact = [row for row in rows if row.get("name") == name]
                if len(exact) == 1 and exact[0].get("status") == "success":
                    inventory[item["switchId"]][item["interfaceName"].casefold()] = deepcopy(item)
            return {"ok": True}
        if method == "PUT":
            policy = data["configData"]["networkOS"]["policy"]
            key = data["switchId"], data["interfaceName"]
            if reject_empty and policy.get("description") == "" and key not in rejected:
                rejected.add(key)
                record(
                    owner,
                    path,
                    method,
                    data,
                    400,
                    {
                        "errors": [
                            {
                                "description": "/configData/networkOS/policy/description: minimum string length is 1",
                            }
                        ]
                    },
                    success=False,
                )
                raise RuntimeError("ND rejected an empty description")
            inventory[data["switchId"]][data["interfaceName"].casefold()] = deepcopy(data)
            record(owner, path, method, data, 200, {}, success=True)
            return {"ok": True}
        pytest.fail(f"Unexpected transport: {method} {path}")

    def deploy(owner, pairs):
        record(owner, "/interfaceActions/deploy", "POST", {"targets": list(pairs)}, 200, {}, success=True)
        return {"ok": True}

    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "_request", request)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "deploy_targets", deploy)
    return workflow_plan, snapshot, requests, reads


@pytest.mark.parametrize(
    "second_ip,second_name",
    [
        ("192.0.2.1", "Ethernet1/41"),
        ("192.0.2.2", "Ethernet1/41"),
        ("192.0.2.2", "Ethernet1/40"),
    ],
)
@pytest.mark.parametrize("description_only", [False, True])
def test_dot1q_existing_updates_batch_with_exact_switch_identity(monkeypatch, second_ip, second_name, description_only):
    targets = [
        ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "first"),
        ("ethernet_dot1q_tunnel_host", second_ip, second_name, "second"),
    ]
    workflow_plan, snapshot, requests, reads = _dot1q_bulk_workflow(monkeypatch, targets, description_only=description_only)

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 1
    assert len(requests) == 2
    body = requests[0][2]["interfaces"]
    second_serial = "SERIAL1" if second_ip == "192.0.2.1" else "SERIAL2"
    assert {(item["switchId"], item["interfaceName"]) for item in body} == {
        ("SERIAL1", "Ethernet1/40"),
        (second_serial, second_name),
    }
    assert all(item["configData"]["mode"] == "dot1qTunnel" for item in body)
    assert all("ptp" not in item["configData"]["networkOS"]["policy"] for item in body)
    assert {item["switch_id"] for item in result.deployment["targets"]} == {"SERIAL1", second_serial}
    assert len(reads) == len({"SERIAL1", second_serial})


@pytest.mark.parametrize("dot_first", [False, True])
@pytest.mark.parametrize("description_only", [False, True])
def test_dot1q_and_access_share_typed_bulk_in_either_source_order(monkeypatch, dot_first, description_only):
    targets = [
        ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "tunnel"),
        ("ethernet_access", "192.0.2.2", "Ethernet1/41", "access"),
    ]
    if not dot_first:
        targets.reverse()
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(monkeypatch, targets, description_only=description_only)

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert len(requests) == 1
    assert {item["configData"]["networkOS"]["policy"]["policyType"] for item in requests[0][2]["interfaces"]} == {"dot1qTunnelHost", "accessHost"}
    assert all("ptp" not in item["configData"]["networkOS"]["policy"] for item in requests[0][2]["interfaces"])


@pytest.mark.parametrize(
    "response_kind,accepted",
    [
        ("partial", {"SERIAL1"}),
        ("missing", {"SERIAL1"}),
        ("wrong-switch", {"SERIAL1"}),
        ("duplicate", {"SERIAL2"}),
        ("ambiguous-name", set()),
    ],
)
def test_dot1q_bulk_207_keeps_only_exact_success_and_never_replays(monkeypatch, response_kind, accepted):
    def outcomes(_payloads):
        first = {"name": "SERIAL1~Ethernet1/40", "status": "success"}
        second = {"name": "SERIAL2~Ethernet1/40", "status": "success"}
        return {
            "partial": [first, dict(second, status="failed")],
            "missing": [first],
            "wrong-switch": [first, dict(second, name="SERIAL9~Ethernet1/40")],
            "duplicate": [first, first, second],
            "ambiguous-name": [{"name": "Ethernet1/40", "status": "success"}],
        }[response_kind]

    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch,
        [
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "first"),
            ("ethernet_dot1q_tunnel_host", "192.0.2.2", "Ethernet1/40", "second"),
        ],
        outcomes=outcomes,
    )

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True).execute(workflow_plan)

    assert result.failed is True
    assert result.mutation_requests == 1
    assert result.deploy_requests == int(bool(accepted))
    assert sum(path.endswith("/interfaceActions/modify") for _verb, path, _data in requests) == 1
    assert not any(verb == "PUT" for verb, _path, _data in requests)
    assert {item.switch_id for item in result.items if item.status == "succeeded"} == accepted
    assert {item["switch_id"] for item in result.deployment["targets"]} == accepted


def test_dot1q_empty_description_keeps_its_individual_retry_while_other_ports_batch(monkeypatch):
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch,
        [
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", ""),
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/41", "first"),
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/42", "second"),
        ],
        reject_empty=True,
    )

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True).execute(workflow_plan)

    assert result.failed is False
    bulk = next(data["interfaces"] for _verb, path, data in requests if path.endswith("/interfaceActions/modify"))
    assert {item["interfaceName"] for item in bulk} == {"Ethernet1/41", "Ethernet1/42"}
    puts = [data for verb, _path, data in requests if verb == "PUT"]
    assert len(puts) == 2
    assert puts[0]["configData"]["networkOS"]["policy"]["description"] == ""
    assert "description" not in puts[1]["configData"]["networkOS"]["policy"]
    assert result.deploy_requests == 1
    assert {item["interface_name"] for item in result.deployment["targets"]} == {"Ethernet1/40", "Ethernet1/41", "Ethernet1/42"}


@pytest.mark.parametrize("unchanged", [False, True])
def test_dot1q_singleton_or_unchanged_request_keeps_the_existing_path(monkeypatch, unchanged):
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch,
        [
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "new"),
        ],
        unchanged=unchanged,
    )

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == int(not unchanged)
    assert result.deploy_requests == 0
    assert len(requests) == int(not unchanged)
    if requests:
        assert requests[0][0] == "PUT"


def test_dot1q_bulk_keeps_dependency_layers_and_one_final_deploy(monkeypatch):
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch, [("ethernet_dot1q_tunnel_host", "192.0.2.1", f"Ethernet1/{number}", "new") for number in range(40, 44)]
    )
    nodes = tuple(scheduled_operation(resource_plan, "update", resource_plan.operations.updates[0]) for resource_plan in workflow_plan.resources)
    workflow_plan = replace(workflow_plan, execution_layers=(nodes[:2], nodes[2:]))

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 2
    assert result.deploy_requests == 1
    bulks = [data["interfaces"] for _verb, path, data in requests if path.endswith("/interfaceActions/modify")]
    assert [{item["interfaceName"] for item in batch} for batch in bulks] == [
        {"Ethernet1/40", "Ethernet1/41"},
        {"Ethernet1/42", "Ethernet1/43"},
    ]
    assert requests[-1][1] == "/interfaceActions/deploy"


def test_dot1q_policy_transitions_keep_separate_updates_and_one_final_deploy(monkeypatch):
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch,
        [
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "first"),
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/41", "second"),
        ],
        from_access=True,
    )

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=True).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 2
    assert result.deploy_requests == 1
    assert [verb for verb, _path, _data in requests] == ["PUT", "PUT", "POST"]
    assert requests[-1][1] == "/interfaceActions/deploy"
    assert {item.action for item in result.items} == {"transition"}


def test_dot1q_merged_omitted_description_preserves_current_fields_and_batches(monkeypatch):
    workflow_plan, snapshot, requests, _reads = _dot1q_bulk_workflow(
        monkeypatch,
        [
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/40", "unused"),
            ("ethernet_dot1q_tunnel_host", "192.0.2.1", "Ethernet1/41", "unused"),
        ],
        state="merged",
        omit_description=True,
        existing_policy={"speed": "1Gb", "bpduGuard": "disable", "orphanPort": True},
    )

    result = InterfaceWorkflowExecutor(snapshot=snapshot, deploy=False).execute(workflow_plan)

    assert result.failed is False
    assert result.mutation_requests == 1
    assert result.deploy_requests == 0
    assert len(requests) == 1
    for payload in requests[0][2]["interfaces"]:
        policy = payload["configData"]["networkOS"]["policy"]
        assert policy["description"] == "old"
        assert policy["speed"] == "1Gb"
        assert policy["bpduGuard"] == "disable"
        assert policy["orphanPort"] is True
        assert policy["accessVlan"] == 151
        assert "ptp" not in policy


@pytest.mark.parametrize("metadata_channel", [10, 11])
def test_ai_ebgp_retirement_accepts_only_the_exact_old_operational_channel(metadata_channel):
    """A detached physical row can retain the old ID until final deployment."""
    events = []
    name, serial = "Ethernet1/1", "SERIAL1"
    original = {
        "interfaceName": name,
        "switchId": serial,
        "interfaceType": "ethernet",
        "configData": {"mode": "trunk", "networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "trunkHost"}}},
        "operData": {"portChannelId": metadata_channel},
    }
    snapshot = SimpleNamespace(
        invalidate_topology_evidence=lambda: None,
        refresh=lambda switches: {serial: {name.casefold(): original}},
    )
    endpoint = SimpleNamespace(set_identifiers=lambda item: events.append(("target", item)), path="/interfaces/Ethernet1/1", verb="PUT")

    def request(*, path, verb, data, **_):
        if "/networkAttachments/query" in path:
            return {"attachments": []}
        events.append((verb, data))

    ethernet = SimpleNamespace(
        state_snapshot=snapshot,
        fabric_name="fabric_1",
        fabric_context=SimpleNamespace(get_switch_record=lambda _serial: {"vpcConfigured": False}),
        rest_send=SimpleNamespace(return_code=200, check_mode=False),
        _fabric_link_endpoints=lambda **_: {},
        _require_ai_ebgp_reset_source=lambda *_: None,
        _has_blocking_child_subinterfaces=lambda *_: False,
        _configure_endpoint=lambda value, **_: value,
        update_endpoint=lambda: endpoint,
        _request=request,
        verify_ai_ebgp_resets=lambda targets, retired_channels: events.append(("verified", targets, retired_channels)),
        queue_deploy_targets=lambda targets: events.append(("queued", targets)),
    )
    retirement = InterfaceMemberRetirement(
        (0, "delete", serial, "port-channel10"), serial, name, "port-channel10", 10, ("access", {"policyType": "accessHost"})
    )
    if metadata_channel == 11:
        with pytest.raises(RuntimeError, match="still claims"):
            stage_member_retirements(ethernet, (retirement,), {})
        assert not events
        return

    stage_member_retirements(ethernet, (retirement,), {})

    assert [event[0] for event in events] == ["target", "PUT", "verified", "queued"]
    assert events[1][1]["configData"]["mode"] == "access"
    assert events[2][1:] == ([(name, serial)], {(name.casefold(), serial): 10})


def test_ai_ebgp_retirement_failure_blocks_fallback_deployment(monkeypatch):
    events = []
    orchestrator = FakeOrchestrator("parent", events)
    model = FakeModel("port-channel10")
    item = resource(0, orchestrator, deletes=[model], state="deleted")
    operation = scheduled_operation(item, "delete", model)
    workflow_plan = plan(item, execution_layers=((operation,),))
    workflow_plan.ai_ebgp_member_retirements = (SimpleNamespace(parent_key=operation.key),)
    workflow_plan.ai_ebgp_retirement_orchestrator = None
    workflow_plan.ai_ebgp_retirement_peers = {}

    def reject(*_):
        raise RuntimeError("preview still contains trunk mode")

    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor.stage_member_retirements", reject)
    result = InterfaceWorkflowExecutor(snapshot=FakeSnapshot(events), deploy=True).execute(workflow_plan)

    assert result.failed
    assert result.status == "partial_failure"
    assert result.items[0].status == "succeeded"
    assert "preview still contains trunk mode" in result.message
    assert result.deploy_requests == 0
