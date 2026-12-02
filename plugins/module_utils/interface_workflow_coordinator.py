# Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Public-module coordination for the aggregate interface workflow."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_vpc_pairs import (
    EpVpcPairsListGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import (
    FabricContext,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_family_adapters import (
    INTERFACE_FAMILY_ADAPTERS,
    InterfaceDeleteStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_performance_profile import InterfacePerformanceProfile
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_contract import (
    desired_equality,
    workflow_contract,
    workflow_options,
    write_receipt,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_observed_satisfaction import observed_satisfaction
from ansible_collections.cisco.nd.plugins.module_utils.interface_preparation_observation import preparation_observation, validate_preparation_plan
from ansible_collections.cisco.nd.plugins.module_utils.interface_preparation_deferred import (
    annotate_deferred_readiness,
    defer_ready_memberships,
    observation_plan,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_state_snapshot import (
    InterfaceStateSnapshot,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_executor import (
    InterfaceWorkflowExecution,
    InterfaceWorkflowExecutor,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_workflow_planner import (
    InterfaceWorkflowPlan,
    VpcStagedDeletionProof,
    LogicalStagedDeletionProof,
    InterfaceWorkflowPlanner,
    InterfaceWorkflowValidationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import ResetMode, reset_mode_for_role, trunk_edge_port_default
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.interface_default_config import (
    InterfaceDefaultConfig,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import (
    EthernetBaseOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import (
    ResponseHandler,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender

PlannerFactory = Callable[..., InterfaceWorkflowPlanner]
ExecutorFactory = Callable[..., InterfaceWorkflowExecutor]
Target = tuple[str, str]
VPC_PAIR_PAGE_SIZE = 500
_CAMEL_WORD_BOUNDARY = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_LETTER_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")
_MISSING = object()
_ADAPTER_BY_WIRE_IDENTITY = {
    (interface_type, policy_type): adapter
    for adapter in INTERFACE_FAMILY_ADAPTERS.values()
    for interface_type in adapter.interface_types
    for policy_type in adapter.policy_types
}


class InterfaceWorkflowExecutionFailed(RuntimeError):
    """Raised with complete output when normal-mode execution is not fully successful."""

    def __init__(self, result: dict[str, Any], message: str) -> None:
        self.result = result
        super().__init__(message)


class InterfaceWorkflowCoordinator:
    """Build one shared snapshot, plan all groups, and coordinate execution."""

    def __init__(
        self,
        module: AnsibleModule,
        planner_factory: PlannerFactory = InterfaceWorkflowPlanner,
        executor_factory: ExecutorFactory = InterfaceWorkflowExecutor,
    ) -> None:
        self.module = module
        self.planner_factory = planner_factory
        self.executor_factory = executor_factory
        self._vpc_pair_gets = 0
        self._snapshot: InterfaceStateSnapshot | None = None
        self._performance_profile = InterfacePerformanceProfile() if module.params.get("profile", False) else None
        self._rest_sends = []
        self._execution_options = workflow_options(module.params)
        self._preparation_deferrals = {}
        self._member_verification_rows = None

    def _new_rest_send(self, params: dict[str, Any] | None = None, *, check_mode: bool | None = None) -> RestSend:
        """Build an authenticated collection REST runtime for this module invocation."""
        sender = Sender()
        sender.ansible_module = self.module
        rest_send_params = dict(params if params is not None else self.module.params)
        rest_send_params["check_mode"] = self.module.check_mode if check_mode is None else check_mode
        rest_send = RestSend(rest_send_params)
        rest_send.sender = sender
        rest_send.response_handler = ResponseHandler()
        rest_send.performance_profile = self._performance_profile
        self._rest_sends.append(rest_send)
        return rest_send

    def attach_contract(self, result):
        """Preserve dispatch facts even when planning or validation rejects."""
        result = dict(result)
        result["workflow_contract"] = workflow_contract(self.module.params)
        result["write_receipt"] = write_receipt(self._rest_sends, params=self.module.params)
        return result

    @staticmethod
    def _request(
        rest_send: RestSend,
        *,
        path: str,
        verb: HttpVerbEnum,
        not_found_ok: bool = False,
    ) -> dict[str, Any]:
        """Send one read request and return its normalized DATA object."""
        rest_send.path = path
        rest_send.verb = verb
        rest_send.commit()
        if not_found_ok and rest_send.return_code == 404:
            return {}
        if rest_send.return_code in (204, 404):
            raise RuntimeError(f"Request failed {rest_send.error_summary}")
        if not rest_send.success:
            raise RuntimeError(f"Request failed {rest_send.error_summary}")
        data = rest_send.response_current.get("DATA", {})
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _uses_vpc(resources: list[dict[str, Any]]) -> bool:
        return any(isinstance(resource, dict) and resource.get("type") in {"vpc_access", "vpc_dot1q_tunnel", "vpc_trunk_host"} for resource in resources)

    @staticmethod
    def _coerce_nonnegative_int(value: Any) -> int | None:
        """Return a non-negative integer response count, or None when unusable."""
        if isinstance(value, bool):
            return None
        try:
            converted = int(value)
        except (TypeError, ValueError):
            return None
        return converted if converted >= 0 else None

    def _vpc_pair_records(
        self,
        *,
        fabric_context: FabricContext,
        rest_send: RestSend,
        view: str | None,
    ) -> list[Any]:
        """Page through one `vpcPairs` view (`intendedPairs`, or the discovered default when `view` is None) and return its records."""
        records: list[Any] = []
        offset = 0
        seen_page_signatures: set[tuple[tuple[str | None, str | None], ...]] = set()
        while True:
            endpoint = EpVpcPairsListGet()
            endpoint.fabric_name = fabric_context.fabric_name
            if view is not None:
                endpoint.endpoint_params.view = view
            endpoint.lucene_params.max = VPC_PAIR_PAGE_SIZE
            endpoint.lucene_params.offset = offset
            endpoint.lucene_params.sort = "switchId:asc"
            self._vpc_pair_gets += 1
            data = self._request(rest_send, path=endpoint.path, verb=endpoint.verb, not_found_ok=True)
            page = data.get("vpcPairs") or data.get("items") or []
            if not isinstance(page, list):
                raise InterfaceWorkflowValidationError("The Nexus Dashboard vPC-pair response must contain a list in 'vpcPairs'.")

            signature = tuple(
                (
                    (
                        (record.get("switchId") or record.get("peer1SwitchId")),
                        (record.get("peerSwitchId") or record.get("peer2SwitchId")),
                    )
                    if isinstance(record, dict)
                    else (None, None)
                )
                for record in page
            )
            if page and signature in seen_page_signatures:
                raise InterfaceWorkflowValidationError(f"The Nexus Dashboard vPC-pair pagination repeated a page at offset {offset}.")
            if page:
                seen_page_signatures.add(signature)
            records.extend(page)

            metadata = data.get("meta") or data.get("metadata") or {}
            counts = metadata.get("counts") if isinstance(metadata, dict) else {}
            counts = counts if isinstance(counts, dict) else {}
            links = metadata.get("links") if isinstance(metadata, dict) else {}
            links = links if isinstance(links, dict) else {}
            next_link = links.get("next")
            next_offset = None
            if next_link:
                if not isinstance(next_link, str):
                    raise InterfaceWorkflowValidationError("The Nexus Dashboard vPC-pair next link must be a URL string.")
                raw_offsets = parse_qs(urlsplit(next_link).query).get("offset", [])
                if len(raw_offsets) != 1:
                    raise InterfaceWorkflowValidationError("The Nexus Dashboard vPC-pair next link lacks one offset.")
                next_offset = self._coerce_nonnegative_int(raw_offsets[0])
                if next_offset is None or next_offset <= offset:
                    raise InterfaceWorkflowValidationError(f"The Nexus Dashboard vPC-pair next link does not advance past offset {offset}.")
            total = self._coerce_nonnegative_int(counts.get("total"))
            remaining = self._coerce_nonnegative_int(counts.get("remaining"))
            if next_offset is not None and (total is not None and offset + len(page) >= total or remaining == 0):
                raise InterfaceWorkflowValidationError("The Nexus Dashboard vPC-pair next link contradicts terminal counts metadata.")
            if total is not None:
                has_next = offset + len(page) < total or next_offset is not None
            elif remaining is not None:
                has_next = remaining > 0 or next_offset is not None
            else:
                has_next = next_offset is not None or len(page) >= VPC_PAIR_PAGE_SIZE
            if not has_next:
                break
            if not page:
                raise InterfaceWorkflowValidationError(f"The Nexus Dashboard vPC-pair response reports more records after empty offset {offset}.")
            offset = next_offset if next_offset is not None else offset + len(page)

        return records

    def _vpc_discovered_pair_keys(
        self,
        *,
        resources: list[dict[str, Any]],
        fabric_context: FabricContext,
        rest_send: RestSend,
    ) -> set[frozenset[str]] | None:
        """
        Return the unordered serial pairs the switches report, for the vPC pair-readiness gate (issue #648).

        None, with no request, when no vPC resource is requested or the workflow only stages intent (`config_actions.deploy` false):
        nothing reaches a switch then, so a pair the switches cannot report yet (pre-provisioned switches) stays preparable.
        """
        if not self._uses_vpc(resources):
            return None
        if not bool((self.module.params.get("config_actions") or {}).get("deploy", False)):
            return None
        keys: set[frozenset[str]] = set()
        for record in self._vpc_pair_records(fabric_context=fabric_context, rest_send=rest_send, view=None):
            if not isinstance(record, dict):
                continue
            first = record.get("switchId")
            second = record.get("peerSwitchId")
            if isinstance(first, str) and first and isinstance(second, str) and second:
                keys.add(frozenset({first, second}))
        return keys

    def _vpc_pair_map(
        self,
        *,
        resources: list[dict[str, Any]],
        fabric_context: FabricContext,
        rest_send: RestSend,
    ) -> dict[str, str]:
        """Return authoritative primary-IP to peer-ID mappings for requested vPC resources."""
        if not self._uses_vpc(resources):
            return {}

        records = self._vpc_pair_records(fabric_context=fabric_context, rest_send=rest_send, view="intendedPairs")

        declared_peer_by_switch_id: dict[str, str] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            first = record.get("switchId") or record.get("peer1SwitchId")
            second = record.get("peerSwitchId") or record.get("peer2SwitchId")
            if not isinstance(first, str) or not first or not isinstance(second, str) or not second:
                continue
            if first.casefold() == second.casefold():
                raise InterfaceWorkflowValidationError(f"The authoritative vPC-pair inventory contains a self-pair for switch '{first}'.")
            existing_peer = declared_peer_by_switch_id.get(first)
            if existing_peer is not None and existing_peer != second:
                raise InterfaceWorkflowValidationError(
                    f"The authoritative vPC-pair inventory contains conflicting mappings for switch '{first}': " f"'{existing_peer}' and '{second}'."
                )
            declared_peer_by_switch_id[first] = second

        for first, second in declared_peer_by_switch_id.items():
            inverse_peer = declared_peer_by_switch_id.get(second)
            if inverse_peer is not None and inverse_peer != first:
                raise InterfaceWorkflowValidationError(
                    "The authoritative vPC-pair inventory contains inverse-inconsistent records: "
                    f"switch '{second}' maps to '{inverse_peer}' instead of '{first}'."
                )

        peer_by_switch_id: dict[str, str] = {}
        for first, second in declared_peer_by_switch_id.items():
            for switch_id, peer_id in ((first, second), (second, first)):
                existing_peer = peer_by_switch_id.get(switch_id)
                if existing_peer is not None and existing_peer != peer_id:
                    raise InterfaceWorkflowValidationError(
                        f"The authoritative vPC-pair inventory contains conflicting mappings for switch '{switch_id}': " f"'{existing_peer}' and '{peer_id}'."
                    )
                peer_by_switch_id[switch_id] = peer_id

        pair_by_switch_ip: dict[str, str] = {}
        for switch_id, peer_id in peer_by_switch_id.items():
            try:
                switch_ip = fabric_context.get_switch_ip(switch_id)
            except RuntimeError:
                continue
            existing_peer = pair_by_switch_ip.get(switch_ip)
            if existing_peer is not None and existing_peer != peer_id:
                raise InterfaceWorkflowValidationError(
                    f"The authoritative vPC-pair inventory contains conflicting mappings for management IP '{switch_ip}': "
                    f"'{existing_peer}' and '{peer_id}'."
                )
            pair_by_switch_ip[switch_ip] = peer_id

        for resource_index, resource in enumerate(resources):
            if not isinstance(resource, dict) or resource.get("type") not in {
                "vpc_access",
                "vpc_dot1q_tunnel",
                "vpc_trunk_host",
            }:
                continue
            for config_index, item in enumerate(resource.get("config") or []):
                switch_ip = item.get("switch_ip") if isinstance(item, dict) else None
                if switch_ip not in pair_by_switch_ip:
                    raise InterfaceWorkflowValidationError(
                        f"resources[{resource_index}].config[{config_index}] switch_ip '{switch_ip}' is not present in the "
                        f"authoritative vPC-pair inventory for fabric '{fabric_context.fabric_name}'."
                    )
        return pair_by_switch_ip

    def _build_plan(self) -> InterfaceWorkflowPlan:
        """Construct the live shared provider and run every adapter before execution."""
        resources = self.module.params.get("resources") or []
        rest_send = self._new_rest_send()
        fabric_name = self.module.params["fabric_name"]
        fabric_context = FabricContext(rest_send=rest_send, fabric_name=fabric_name)
        snapshot = InterfaceStateSnapshot(
            fabric_name=fabric_name,
            fabric_context=fabric_context,
            request=lambda **kwargs: self._request(rest_send, **kwargs),
            performance_profile=self._performance_profile,
        )
        self._snapshot = snapshot
        vpc_pair_by_switch_ip = self._vpc_pair_map(
            resources=resources,
            fabric_context=fabric_context,
            rest_send=rest_send,
        )
        vpc_discovered_pairs = self._vpc_discovered_pair_keys(
            resources=resources,
            fabric_context=fabric_context,
            rest_send=rest_send,
        )
        planner_options = dict(
            snapshot=snapshot,
            rest_send_factory=lambda params: self._new_rest_send(params=params, check_mode=True),
            vpc_pair_by_switch_ip=vpc_pair_by_switch_ip,
            vpc_discovered_pairs=vpc_discovered_pairs,
            run_capability_preflight=True,
        )
        planner = self.planner_factory(**planner_options)
        return planner.plan(resources)

    @classmethod
    def _leaf_changes(cls, before: Any, after: Any, path: str = "") -> list[dict[str, Any]]:
        """Return deterministic changed leaf paths without embedding complete state snapshots."""
        if before is not _MISSING and after is not _MISSING and before == after:
            return []

        before_is_mapping = isinstance(before, Mapping)
        after_is_mapping = isinstance(after, Mapping)
        if before_is_mapping or after_is_mapping:
            if (before is not _MISSING and not before_is_mapping) or (after is not _MISSING and not after_is_mapping):
                return [
                    {
                        "path": path,
                        "before": None if before is _MISSING else before,
                        "after": None if after is _MISSING else after,
                    }
                ]
            before_mapping = before if before_is_mapping else {}
            after_mapping = after if after_is_mapping else {}
            keys = sorted(set(before_mapping) | set(after_mapping), key=str)
            if not keys:
                return [
                    {
                        "path": path,
                        "before": None if before is _MISSING else before,
                        "after": None if after is _MISSING else after,
                    }
                ]
            changes = []
            for key in keys:
                child_path = f"{path}.{key}" if path else str(key)
                changes.extend(
                    cls._leaf_changes(
                        before_mapping.get(key, _MISSING),
                        after_mapping.get(key, _MISSING),
                        child_path,
                    )
                )
            return changes

        return [
            {
                "path": path,
                "before": None if before is _MISSING else before,
                "after": None if after is _MISSING else after,
            }
        ]

    @staticmethod
    def _serialized_target_key(config: Mapping[str, Any]) -> tuple[str, str] | None:
        """Return a case-insensitive switch-IP/interface-name key for serialized target state."""
        switch_ip = config.get("switch_ip")
        interface_name = config.get("interface_name")
        if not isinstance(switch_ip, str) or not switch_ip or not isinstance(interface_name, str) or not interface_name:
            return None
        return switch_ip.casefold(), interface_name.casefold()

    @classmethod
    def _target_index(cls, config: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
        """Index serialized target state without copying full model dictionaries."""
        return {key: item for item in config if (key := cls._serialized_target_key(item)) is not None}

    @staticmethod
    def _execution_item_key(item: Mapping[str, Any]) -> tuple[int, str, str, str] | None:
        """Return the stable key shared by planned operations and executor outcomes."""
        resource_index = item.get("resource_index")
        action = item.get("action")
        switch_ip = item.get("switch_ip")
        interface_name = item.get("interface_name")
        if not isinstance(resource_index, int) or not isinstance(action, str) or not isinstance(switch_ip, str) or not isinstance(interface_name, str):
            return None
        return resource_index, action, switch_ip.casefold(), interface_name.casefold()

    def _operation_result(
        self,
        resource,
        *,
        action: str,
        switch_ip: str,
        switch_id: str,
        interface_name: str,
        before_by_target: Mapping[tuple[str, str], dict[str, Any]],
        after_by_target: Mapping[tuple[str, str], dict[str, Any]],
        execution_items: Mapping[tuple[int, str, str, str], Mapping[str, Any]],
        from_policy_type: str | None = None,
        to_policy_type: str | None = None,
        member_update: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Merge one planned action with its execution status and compact changed paths."""
        execution_key = (resource.resource_index, action, switch_ip.casefold(), interface_name.casefold())
        execution_item = execution_items.get(execution_key, {})
        public_action = action
        if action == "delete" and getattr(resource.adapter, "delete_strategy", None) == InterfaceDeleteStrategy.NORMALIZE:
            public_action = "reset"
        result = {
            "action": public_action,
            "switch_ip": switch_ip,
            "switch_id": switch_id,
            "interface_name": interface_name,
            "status": execution_item.get("status", "planned" if self.module.check_mode else "not_attempted"),
        }
        if from_policy_type is not None:
            result["from_policy_type"] = from_policy_type
        if to_policy_type is not None:
            result["to_policy_type"] = to_policy_type
        if message := execution_item.get("message"):
            result["message"] = message
        if execution_item.get("execution_sequence") is not None:
            result["execution_sequence"] = execution_item["execution_sequence"]
        if isinstance(execution_item.get("rejection"), Mapping):
            result["rejection"] = dict(execution_item["rejection"], request_sha256=workflow_contract(self.module.params)["request_sha256"])
        if member_update is not None:
            result.update(member_update)

        if public_action in {"reset", "transition", "update"}:
            target_key = (switch_ip.casefold(), interface_name.casefold())
            before = before_by_target.get(target_key, _MISSING)
            after = after_by_target.get(target_key, _MISSING)
            changes = self._leaf_changes(before, after)
            if changes:
                result["changes"] = changes
        return result

    @staticmethod
    def _member_update_details(resource, model) -> dict[str, Any] | None:
        """Return truthful effective-state metadata for a PR #561 safe member update."""

        orchestrator = resource.orchestrator
        if not isinstance(orchestrator, EthernetBaseOrchestrator):
            return None
        switch_id = orchestrator.fabric_context.get_switch_id(getattr(model, "switch_ip"))
        intent = orchestrator.member_update_intent(switch_id, getattr(model, "interface_name"))
        if intent is None:
            return None
        config_data = getattr(model, "config_data", None)
        network_os = getattr(config_data, "network_os", None) if config_data is not None else None
        policy = getattr(network_os, "policy", None) if network_os is not None else None
        planned_fields = set(getattr(policy, "model_fields_set", ())) if policy is not None else set()
        return {
            "requested_state": intent.requested_state,
            "effective_state": intent.effective_state,
            "member_limited": True,
            "applied_fields": sorted(intent.requested_fields),
            "suppressed_fields": sorted(planned_fields - intent.requested_fields),
        }

    def _resource_operations(
        self,
        resource,
        *,
        before_config: list[dict[str, Any]],
        after_config: list[dict[str, Any]],
        execution_items: Mapping[tuple[int, str, str, str], Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return one compact, action-tagged operation list for a resource group."""
        before_by_target = self._target_index(before_config)
        after_by_target = self._target_index(after_config)
        context = resource.orchestrator.fabric_context
        operations = []

        for model in resource.operations.deletes:
            switch_ip = getattr(model, "switch_ip")
            interface_name = getattr(model, "interface_name")
            operations.append(
                self._operation_result(
                    resource,
                    action="delete",
                    switch_ip=switch_ip,
                    switch_id=context.get_switch_id(switch_ip),
                    interface_name=interface_name,
                    before_by_target=before_by_target,
                    after_by_target=after_by_target,
                    execution_items=execution_items,
                )
            )

        for transition in resource.transitions:
            operations.append(
                self._operation_result(
                    resource,
                    action="transition",
                    switch_ip=transition.switch_ip,
                    switch_id=transition.switch_id,
                    interface_name=transition.interface_name,
                    before_by_target=before_by_target,
                    after_by_target=after_by_target,
                    execution_items=execution_items,
                    from_policy_type=transition.from_policy_type,
                    to_policy_type=transition.to_policy_type,
                )
            )

        for action, models in (("update", resource.operations.updates), ("create", resource.operations.creates)):
            for model in models:
                switch_ip = getattr(model, "switch_ip")
                interface_name = getattr(model, "interface_name")
                operations.append(
                    self._operation_result(
                        resource,
                        action=action,
                        switch_ip=switch_ip,
                        switch_id=context.get_switch_id(switch_ip),
                        interface_name=interface_name,
                        before_by_target=before_by_target,
                        after_by_target=after_by_target,
                        execution_items=execution_items,
                        member_update=self._member_update_details(resource, model) if action == "update" else None,
                    )
                )
        return operations

    @staticmethod
    def _snake_case_key(value: str) -> str:
        """Convert one controller camelCase key to Ansible snake_case."""
        first_pass = _CAMEL_WORD_BOUNDARY.sub(r"\1_\2", value)
        converted = _CAMEL_LETTER_BOUNDARY.sub(r"\1_\2", first_pass).replace("-", "_").lower()
        return re.sub(r"^i_pv([46])", r"ipv\1", converted)

    @classmethod
    def _snake_case_data(cls, value: Any) -> Any:
        """Recursively normalize controller keys for unknown-policy observations."""
        if isinstance(value, Mapping):
            return {cls._snake_case_key(str(key)): cls._snake_case_data(item) for key, item in value.items()}
        if isinstance(value, list):
            return [cls._snake_case_data(item) for item in value]
        return value

    @staticmethod
    def _canonical_interface_type(value: Any) -> Any:
        """Normalize raw interface-type aliases used by different ND releases."""
        return {"switchVirtualInterface": "svi"}.get(value, value)

    @staticmethod
    def _model_policy_type(model) -> str | None:
        """Return one model policy discriminator, preferring a direct union-aware property."""
        policy_type = getattr(model, "policy_type", None)
        value = getattr(policy_type, "value", policy_type)
        if isinstance(value, str) and value:
            return value
        try:
            return InterfaceStateSnapshot.policy_type(model.to_payload())
        except Exception:  # pylint: disable=broad-except
            return None

    @staticmethod
    def _strip_internal_policy_metadata(result: dict[str, Any]) -> dict[str, Any]:
        """Remove controller routing metadata that is not part of public desired state.

        vPC orchestrators resolve and inject ``peerSwitchId`` only when building a
        mutation payload. The field is absent from the module argument spec, so
        exposing its response-model form in result snapshots would make check mode
        report a false removal when comparing observed and prospective state.
        """
        config_data = result.get("config_data")
        network_os = config_data.get("network_os") if isinstance(config_data, Mapping) else None
        policy = network_os.get("policy") if isinstance(network_os, Mapping) else None
        if isinstance(policy, dict):
            policy.pop("peer_switch_id", None)
            policy.pop("peerSwitchId", None)
        return result

    @classmethod
    def _serialize_model_target(cls, model) -> dict[str, Any]:
        """Serialize a known-family model with an explicit reporting policy discriminator."""
        result = model.to_config()
        policy_type = cls._model_policy_type(model)
        config_data = result.get("config_data")
        network_os = config_data.get("network_os") if isinstance(config_data, Mapping) else None
        policy = network_os.get("policy") if isinstance(network_os, Mapping) else None
        if isinstance(policy, dict):
            policy.pop("policy_type", None)
        if policy_type is not None:
            result["policy_type"] = policy_type
        return cls._strip_internal_policy_metadata(result)

    @classmethod
    def _serialize_raw_target(cls, raw: Mapping[str, Any], switch_ip: str) -> dict[str, Any]:
        """Serialize a raw target through its source-family model when one is known."""
        current = dict(raw)
        interface_type = cls._canonical_interface_type(current.get("interfaceType"))
        current["interfaceType"] = interface_type
        current["switchIp"] = switch_ip
        policy_type = InterfaceStateSnapshot.policy_type(current)
        adapter = _ADAPTER_BY_WIRE_IDENTITY.get((interface_type, policy_type))
        if adapter is not None:
            try:
                return cls._serialize_model_target(adapter.model_class.from_response(current))
            except Exception:  # pylint: disable=broad-except
                # Result formatting must remain forward-compatible with new controller fields.
                pass

        result = {
            "switch_ip": switch_ip,
            "interface_name": current.get("interfaceName"),
            "interface_type": interface_type,
            "policy_type": policy_type,
        }
        config_data = current.get("configData")
        if isinstance(config_data, Mapping):
            result["config_data"] = cls._snake_case_data(config_data)
            network_os = result["config_data"].get("network_os")
            policy = network_os.get("policy") if isinstance(network_os, Mapping) else None
            if isinstance(policy, dict):
                policy.pop("policy_type", None)
        result = {key: value for key, value in result.items() if value is not None}
        return cls._strip_internal_policy_metadata(result)

    @staticmethod
    def _target_key(model) -> Any:
        """Return the family model's switch/IP-aware composite identifier."""
        return model.get_identifier_value()

    @staticmethod
    def _collection_sort_key(model) -> tuple[str, ...]:
        """Return a deterministic string key for full-scope collection presentation."""
        identifier = model.get_identifier_value()
        values = identifier if isinstance(identifier, tuple) else (identifier,)
        return tuple(str(value).casefold() for value in values)

    @classmethod
    def _serialize_family_collection(cls, collection) -> list[dict[str, Any]]:
        """Serialize a full family collection in deterministic identity order."""
        return [cls._strip_internal_policy_metadata(item.to_config()) for item in sorted(collection, key=cls._collection_sort_key)]

    @classmethod
    def _project_collection(cls, resource, collection) -> list[dict[str, Any]]:
        """Select requested identities from a destination-family collection in playbook order."""
        if resource.state == "overridden":
            return [cls._serialize_model_target(item) for item in sorted(collection, key=cls._collection_sort_key)]
        if not hasattr(collection, "get"):
            return collection.to_ansible_config()
        projected = []
        for desired in resource.proposed:
            current = collection.get(cls._target_key(desired))
            if current is not None:
                projected.append(cls._serialize_model_target(current))
        return projected

    @staticmethod
    def _operation_keys(resource) -> set[Any]:
        """Return requested identities with an actual planned mutation."""
        models = (
            *resource.operations.creates,
            *resource.operations.updates,
            *resource.operations.deletes,
            *(transition.desired for transition in resource.transitions),
        )
        return {model.get_identifier_value() for model in models}

    @staticmethod
    def _model_deployment_target(resource, model) -> Target:
        """Return the exact controller deployment identity for one configured model."""
        switch_id = resource.orchestrator.fabric_context.get_switch_id(getattr(model, "switch_ip"))
        return getattr(model, "interface_name"), switch_id

    @classmethod
    def _operation_deployment_targets(cls, plan: InterfaceWorkflowPlan) -> tuple[Target, ...]:
        """Return exact targets that would be queued by the current mutation plan."""
        targets = []
        for resource in plan.resources:
            orchestrator = getattr(resource, "orchestrator", None)
            if getattr(orchestrator, "fabric_context", None) is None:
                continue
            models = (
                *resource.operations.deletes,
                *(transition.desired for transition in resource.transitions),
                *resource.operations.updates,
                *resource.operations.creates,
            )
            for model in models:
                targets.append(cls._model_deployment_target(resource, model))
        return tuple(dict.fromkeys(targets))

    @classmethod
    def _staged_deletions(cls, plan: InterfaceWorkflowPlan) -> list[dict[str, Any]]:
        """Expose strict current non-vPC staging separately from final absence."""
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        staged = {(name.casefold(), switch_id) for name, switch_id in getattr(plan, "staged_delete_targets", ())}
        proofs = {
            (proof.resource_index, proof.resource_type, proof.switch_id, proof.interface_name.casefold()): proof
            for proof in getattr(plan, "logical_staged_deletions", ())
            if isinstance(proof, LogicalStagedDeletionProof)
        }
        result, seen = [], set()
        allowed = {
            "svi",
            "loopback",
            "port_channel_access",
            "port_channel_dot1q_tunnel_host",
            "port_channel_trunk_host",
            "port_channel_routed",
            "subinterface_managed",
            "subinterface_unmanaged",
        }
        for resource in plan.resources:
            if resource.state != "deleted" or resource.resource_type not in allowed or type(resource.resource_index) is not int or resource.resource_index < 0:
                continue
            context = getattr(resource.orchestrator, "fabric_context", None)
            if context is None:
                continue
            operation_keys = cls._operation_keys(resource)
            for desired in resource.proposed:
                name = desired.interface_name
                serial = context.get_switch_id(desired.switch_ip)
                key = resource.resource_index, resource.resource_type, serial, name.casefold()
                if key not in proofs or key in seen or (name.casefold(), serial) not in staged or cls._target_key(desired) in operation_keys:
                    continue
                seen.add(key)
                result.append(
                    {
                        "resource_index": resource.resource_index,
                        "type": resource.resource_type,
                        "state": "deleted",
                        "switch_id": serial,
                        "interface_name": name,
                        "status": "staged",
                        "raw_observation_sha256": proofs[key].raw_observation_sha256,
                        "member_interfaces": list(proofs[key].member_interfaces),
                    }
                )
        return result

    @classmethod
    def _vpc_staged_deletions(cls, plan: InterfaceWorkflowPlan) -> list[dict[str, Any]]:
        """Expose planner-proven pair delete staging without claiming absence.

        Require the dedicated planner record produced only by the exact
        pending two-peer deletion preview, plus its generic staged target.
        Generic logical staging, a zero-operation plan, a raw
        policyless echo and the separate converged-discovery classification do
        not establish this proof. Final raw absence and member/default checks
        remain the caller's responsibility; after_verified is unchanged.
        """
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        staged = {(name.casefold(), switch_id) for name, switch_id in getattr(plan, "staged_delete_targets", ())}
        proved = {
            (proof.resource_index, proof.resource_type, proof.switch_id, proof.interface_name.casefold(), proof.peer_switch_ids): proof
            for proof in getattr(plan, "vpc_staged_deletions", ())
            if isinstance(proof, VpcStagedDeletionProof)
        }
        result = []
        seen = set()
        for resource in plan.resources:
            if (
                resource.state != "deleted"
                or resource.adapter.ownership_domain != "vpc"
                or resource.resource_type not in {"vpc_access", "vpc_dot1q_tunnel", "vpc_trunk_host"}
                or type(resource.resource_index) is not int
                or resource.resource_index < 0
            ):
                continue
            orchestrator = resource.orchestrator
            context = getattr(orchestrator, "fabric_context", None)
            peers = getattr(orchestrator, "_peer_serial_cache", {})
            if context is None or not isinstance(peers, Mapping):
                continue
            operation_keys = cls._operation_keys(resource)
            for desired in resource.proposed:
                name = getattr(desired, "interface_name")
                primary_id = context.get_switch_id(getattr(desired, "switch_ip"))
                if (name.casefold(), primary_id) not in staged or cls._target_key(desired) in operation_keys:
                    continue
                peer_id = peers.get(primary_id)
                if (
                    not isinstance(primary_id, str)
                    or not primary_id
                    or not isinstance(peer_id, str)
                    or not peer_id
                    or primary_id == peer_id
                    or peers.get(peer_id) != primary_id
                ):
                    continue
                pair = tuple(sorted((primary_id, peer_id)))
                proof_key = (resource.resource_index, resource.resource_type, primary_id, name.casefold(), pair)
                proof = proved.get(proof_key)
                if proof is None or tuple(item.switch_id for item in proof.peer_footprints) != pair:
                    continue
                identity = resource.resource_index, primary_id, name.casefold()
                if identity in seen:
                    continue
                seen.add(identity)
                result.append(
                    {
                        "resource_index": resource.resource_index,
                        "type": resource.resource_type,
                        "switch_id": primary_id,
                        "interface_name": name,
                        "peer_switch_ids": list(pair),
                        "peer_footprints": [
                            {
                                "switch_id": item.switch_id,
                                "interface_name": item.interface_name,
                                "running_member_ports": list(item.running_member_ports),
                                "reset_member_ports": list(item.reset_member_ports),
                            }
                            for item in proof.peer_footprints
                        ],
                    }
                )
        return result

    @classmethod
    def _pending_deployment_targets(cls, plan: InterfaceWorkflowPlan) -> tuple[Target, ...]:
        """
        # Summary

        Select the explicit no-mutation targets a deploying workflow still has to deploy: planner-proven staged deletions, requested
        targets on switches the cached inventory reports out of sync or pending, and physical ports already at their switch-role
        default whose reset the controller's preview reports as pending (`_pending_role_default_reset_targets`). The last group is
        never selected on switch-wide sync status.

        ## Raises

        ### InterfaceWorkflowValidationError

        - Propagated from `_pending_role_default_reset_targets`.
        """
        targets = list(getattr(plan, "staged_delete_targets", ()))
        for resource in plan.resources:
            orchestrator = getattr(resource, "orchestrator", None)
            context = getattr(orchestrator, "fabric_context", None)
            if context is None or not hasattr(context, "switch_config_in_sync"):
                continue
            operation_keys = cls._operation_keys(resource)
            deploy_only_keys = {cls._target_key(model) for model in getattr(resource, "deploy_only_deletes", ())}
            for desired in resource.proposed:
                if cls._target_key(desired) in operation_keys or cls._target_key(desired) in deploy_only_keys:
                    continue
                primary_switch_id = context.get_switch_id(getattr(desired, "switch_ip"))
                switch_scope = [primary_switch_id]
                if resource.adapter.ownership_domain == "vpc":
                    peer_switch_id = getattr(orchestrator, "_peer_serial_cache", {}).get(primary_switch_id)
                    if peer_switch_id is not None:
                        switch_scope.append(peer_switch_id)
                if any(context.switch_config_in_sync(switch_id) is False for switch_id in switch_scope):
                    targets.append((getattr(desired, "interface_name"), primary_switch_id))
        targets.extend(cls._pending_role_default_reset_targets(plan))
        return tuple(dict.fromkeys(targets))

    @classmethod
    def _pending_role_default_reset_targets(cls, plan: InterfaceWorkflowPlan) -> list[Target]:
        """
        # Summary

        Return the requested physical deletes that plan no reset because the port already is its switch-role default
        (`InterfaceResourcePlan.deploy_only_deletes`) and whose reset is still pending on that exact switch and port (issue #723).

        Switch-wide sync status is not evidence either way: an out-of-sync switch says nothing about one port, and the cached inventory
        can still read in sync right after an earlier run staged the reset with `config_actions.deploy: false`. The evidence is one
        read-only `interfaceActions/preview` of exactly these ports, sent for the whole workflow: a port is selected only when its own
        row reports pending lines. An empty preview means every port is converged, as in `reconcile_absent_deletes`.

        ## Raises

        ### InterfaceWorkflowValidationError

        - If the preview does not answer for exactly the submitted ports, or a row cannot prove whether configuration is pending.
        """
        pairs: list[Target] = []
        orchestrator = None
        for resource in plan.resources:
            models = getattr(resource, "deploy_only_deletes", ())
            if not models:
                continue
            orchestrator = orchestrator or resource.orchestrator
            pairs.extend(cls._model_deployment_target(resource, model) for model in models)
        pairs = list(dict.fromkeys(pairs))
        if orchestrator is None or not pairs:
            return []
        preview = orchestrator._preview_interfaces({"interfaces": [{"interfaceName": name, "switchId": switch_id} for name, switch_id in pairs]})
        if isinstance(preview, Mapping) and preview.get("configurationDiffs") == []:
            return []
        pending, error = orchestrator._pending_preview_pairs(preview, pairs)
        if error is not None:
            raise InterfaceWorkflowValidationError(
                f"Interface preview cannot determine whether a staged reset is pending for {pairs}: {error}. No interface writes were sent."
            )
        return [pair for pair in pairs if orchestrator._normalized_interface_pair(*pair) in pending]

    @staticmethod
    def _deployment_preview(targets: tuple[Target, ...]) -> list[dict[str, str]]:
        """Serialize exact deployment targets for check-mode output."""
        return [
            {
                "interface_name": interface_name,
                "switch_id": switch_id,
                "status": "would_deploy",
            }
            for interface_name, switch_id in targets
        ]

    def _raw_target(self, resource, desired, *, original: bool) -> tuple[str, dict | None]:
        """Resolve one requested model to its primary raw snapshot record."""
        switch_ip = getattr(desired, "switch_ip")
        switch_id = resource.orchestrator.fabric_context.get_switch_id(switch_ip)
        snapshot = self._snapshot
        if snapshot is None:
            return switch_ip, None
        raw = snapshot.cached_interface(
            switch_id,
            getattr(desired, "interface_name"),
            original=original,
        )
        return switch_ip, raw

    def _supports_raw_projection(self, resource) -> bool:
        """Return whether real snapshot and fabric context are available for result projection."""
        return (
            self._snapshot is not None
            and hasattr(self._snapshot, "cached_interface")
            and getattr(resource, "orchestrator", None) is not None
            and getattr(resource.orchestrator, "fabric_context", None) is not None
        )

    def _target_before(self, resource) -> list[dict[str, Any]]:
        """Return observed initial state for only the requested logical identities."""
        if resource.state == "overridden" or not self._supports_raw_projection(resource):
            return self._project_collection(resource, resource.before)
        projected = []
        for desired in resource.proposed:
            switch_ip, raw = self._raw_target(resource, desired, original=True)
            if raw is not None:
                projected.append(self._serialize_raw_target(raw, switch_ip))
        return projected

    @classmethod
    def _default_ethernet_target(
        cls,
        desired,
        current: Mapping[str, Any] | None = None,
        *,
        retain_auto_negotiation: bool = False,
        mode: ResetMode = "trunk",
        edge_trunk_default: bool = True,
    ) -> dict[str, Any]:
        """
        # Summary

        Return the prospective state after a physical-port reset: the default for the platform and for the switch-role reset `mode`
        (`trunkHost` / `routedHost` on NX-OS, `iosXeTrunkHost` / `iosXeRoutedHost` on IOS-XE; issue #723).

        ## Raises

        None
        """
        interface_name = getattr(desired, "interface_name")
        switch_ip = getattr(desired, "switch_ip")
        network_os = ((current or {}).get("configData") or {}).get("networkOS") or {}
        if network_os.get("networkOSType") == "ios-xe":
            raw = EthernetBaseOrchestrator._xe_reset_payload(interface_name, "", mode)
        elif mode == "routed":
            raw = InterfaceDefaultConfig.to_routed_reset_payload(interface_name, "")
        else:
            raw = InterfaceDefaultConfig().to_payload()
            # The trunk default of an aggregation switch has `portTypeEdgeTrunk` false (issue #728).
            raw["configData"]["networkOS"]["policy"]["portTypeEdgeTrunk"] = edge_trunk_default
            if retain_auto_negotiation:
                raw["configData"]["networkOS"]["policy"]["extraConfig"] = "negotiate auto"
        raw["interfaceName"] = interface_name
        raw["interfaceType"] = "ethernet"
        return cls._serialize_raw_target(raw, switch_ip)

    @staticmethod
    def _role_reset_defaults(resource, desired) -> tuple[ResetMode, bool]:
        """
        # Summary

        Return the reset mode and the trunk default's `portTypeEdgeTrunk` for the switch role of a desired ethernet item (issues #723
        and #728). A resource without an ethernet orchestrator gets the generic trunk default.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        if not isinstance(resource.orchestrator, EthernetBaseOrchestrator):
            return "trunk", True
        context = resource.orchestrator.fabric_context
        role = context.get_switch_role(context.get_switch_id(getattr(desired, "switch_ip")))
        return reset_mode_for_role(role), trunk_edge_port_default(role)

    def _planned_target_after(self, resource) -> list[dict[str, Any]]:
        """Return target-scoped prospective state without changing the shared snapshot."""
        if resource.state == "overridden":
            return self._project_collection(resource, resource.operations.after)
        operation_keys = self._operation_keys(resource)
        projected = []
        for desired in resource.proposed:
            key = self._target_key(desired)
            if key not in operation_keys:
                if self._supports_raw_projection(resource):
                    switch_ip, raw = self._raw_target(resource, desired, original=True)
                    if raw is not None:
                        projected.append(self._serialize_raw_target(raw, switch_ip))
                else:
                    current = resource.operations.after.get(key)
                    if current is not None:
                        projected.append(self._serialize_model_target(current))
                continue
            if resource.state == "deleted":
                if resource.adapter.delete_strategy == InterfaceDeleteStrategy.NORMALIZE:
                    _switch_ip, current = self._raw_target(resource, desired, original=True)
                    retain = isinstance(resource.orchestrator, EthernetBaseOrchestrator) and resource.orchestrator.retains_reset_auto_negotiation(
                        desired, current
                    )
                    mode, edge_trunk = self._role_reset_defaults(resource, desired)
                    projected.append(self._default_ethernet_target(desired, current, retain_auto_negotiation=retain, mode=mode, edge_trunk_default=edge_trunk))
                continue
            if isinstance(resource.orchestrator, EthernetBaseOrchestrator):
                switch_id = resource.orchestrator.fabric_context.get_switch_id(getattr(desired, "switch_ip"))
                member_projection = resource.orchestrator.member_update_projection(
                    switch_id,
                    getattr(desired, "interface_name"),
                )
                if member_projection is not None:
                    projected.append(self._serialize_raw_target(member_projection, getattr(desired, "switch_ip")))
                    continue
            current = resource.operations.after.get(key)
            if current is not None:
                projected.append(self._serialize_model_target(current))
        return projected

    @staticmethod
    def _vpc_peer_reference_matches(raw: Mapping[str, Any], expected_peer_id: str) -> bool:
        """Return whether one vPC record references its authoritative peer, when populated."""
        config_data = raw.get("configData")
        network_os = config_data.get("networkOS") if isinstance(config_data, Mapping) else None
        policy = network_os.get("policy") if isinstance(network_os, Mapping) else None
        configured_peer_id = policy.get("peerSwitchId") if isinstance(policy, Mapping) else None
        return configured_peer_id is None or configured_peer_id == expected_peer_id

    def _vpc_target_is_pair_consistent(self, resource, desired, primary_raw: dict | None) -> bool:
        """Return whether a reconciled vPC target is absent or coherent on both authoritative peers."""
        if not resource.adapter.safety.requires_pair_consistency:
            return True
        snapshot = self._snapshot
        if snapshot is None:
            return False
        context = resource.orchestrator.fabric_context
        primary_id = context.get_switch_id(getattr(desired, "switch_ip"))
        peer_id = getattr(resource.orchestrator, "_peer_serial_cache", {}).get(primary_id)
        if peer_id is None:
            return False
        peer_raw = snapshot.cached_interface(peer_id, getattr(desired, "interface_name"))
        if primary_raw is None or peer_raw is None:
            return primary_raw is None and peer_raw is None
        if not self._vpc_peer_reference_matches(primary_raw, peer_id):
            return False
        if not self._vpc_peer_reference_matches(peer_raw, primary_id):
            return False
        if self._canonical_interface_type(primary_raw.get("interfaceType")) != self._canonical_interface_type(peer_raw.get("interfaceType")):
            return False
        if InterfaceStateSnapshot.policy_type(primary_raw) != InterfaceStateSnapshot.policy_type(peer_raw):
            return False
        return InterfaceWorkflowPlanner._vpc_records_match(primary_id, primary_raw, peer_id, peer_raw)

    def _observed_target_after(self, resource, fallback) -> tuple[list[dict[str, Any]], bool]:
        """Return target state and vPC pair-verification from the cached reconciled snapshot."""
        if not self._supports_raw_projection(resource):
            return self._project_collection(resource, fallback), True
        projected = []
        pair_verified = True
        for desired in resource.proposed:
            switch_ip, raw = self._raw_target(resource, desired, original=False)
            pair_verified = pair_verified and self._vpc_target_is_pair_consistent(resource, desired, raw)
            if raw is not None:
                projected.append(self._serialize_raw_target(raw, switch_ip))
        return projected, pair_verified

    def _observed_overridden_vpc_after(self, resource, fallback) -> tuple[list[dict[str, Any]], bool]:
        """Return complete pair-keyed vPC family state from the refreshed raw snapshot."""
        if resource.adapter.ownership_domain != "vpc" or not self._supports_raw_projection(resource) or not hasattr(self._snapshot, "interfaces_by_identity"):
            return self._project_collection(resource, fallback), True

        context = resource.orchestrator.fabric_context
        peer_by_switch = getattr(resource.orchestrator, "_peer_serial_cache", {})
        grouped: dict[tuple[tuple[str, ...], str], dict[str, dict[str, Any]]] = {}
        for (switch_id, interface_name), raw in self._snapshot.interfaces_by_identity.items():
            interface_type = self._canonical_interface_type(raw.get("interfaceType"))
            policy_type = InterfaceStateSnapshot.policy_type(raw)
            if interface_type not in resource.adapter.interface_types or policy_type not in resource.adapter.policy_types:
                continue
            peer_id = peer_by_switch.get(switch_id)
            scope = tuple(sorted((switch_id, peer_id))) if peer_id is not None else (switch_id,)
            grouped.setdefault((scope, interface_name), {})[switch_id] = raw

        preferred_by_key = {}
        for desired in resource.proposed:
            primary_id = context.get_switch_id(getattr(desired, "switch_ip"))
            peer_id = peer_by_switch.get(primary_id)
            scope = tuple(sorted((primary_id, peer_id))) if peer_id is not None else (primary_id,)
            preferred_by_key[(scope, getattr(desired, "interface_name").lower())] = primary_id

        projected = []
        pair_verified = True
        for key in sorted(grouped):
            scope, _interface_name = key
            records = grouped[key]
            coherent = len(scope) == 2 and set(records) == set(scope)
            if coherent:
                for switch_id, raw in records.items():
                    expected_peer_id = next(candidate for candidate in scope if candidate != switch_id)
                    if not self._vpc_peer_reference_matches(raw, expected_peer_id):
                        coherent = False
                        break
            if coherent:
                first_id, second_id = scope
                coherent = InterfaceWorkflowPlanner._vpc_records_match(first_id, records[first_id], second_id, records[second_id])
            pair_verified = pair_verified and coherent
            selected_id = preferred_by_key.get(key)
            if selected_id not in records:
                selected_id = min(records)
            projected.append(self._serialize_raw_target(records[selected_id], context.get_switch_ip(selected_id)))
        projected.sort(
            key=lambda item: (
                str(item.get("switch_ip", "")).casefold(),
                str(item.get("interface_name", "")).casefold(),
            )
        )
        return projected, pair_verified

    def _resource_result(
        self,
        resource,
        *,
        after,
        execution_items: Mapping[tuple[int, str, str, str], Mapping[str, Any]],
        include_proposed: bool,
        include_family: bool,
        after_verified: bool,
        use_observed_after: bool,
    ) -> dict[str, Any]:
        """Serialize one indexed group without losing repeated resource types."""
        before_config = self._target_before(resource)
        observed_pair_verified = True
        if resource.state == "overridden" and use_observed_after:
            after_config, observed_pair_verified = self._observed_overridden_vpc_after(resource, after)
        elif resource.state == "overridden":
            after_config = self._project_collection(resource, after)
        elif use_observed_after:
            after_config, observed_pair_verified = self._observed_target_after(resource, after)
        else:
            after_config = self._planned_target_after(resource)
        after_verified = after_verified and observed_pair_verified
        result = {
            "resource_index": resource.resource_index,
            "type": resource.resource_type,
            "module": resource.adapter.module_name,
            "state": resource.state,
            "changed": before_config != after_config,
            "planned_changed": resource.changed,
            "before": before_config,
            "after": after_config,
            "after_verified": after_verified,
            "operations": self._resource_operations(
                resource,
                before_config=before_config,
                after_config=after_config,
                execution_items=execution_items,
            ),
        }
        if isinstance(resource.orchestrator, EthernetBaseOrchestrator) and resource.state == "deleted":
            result["reset_auto_negotiation_repairs"] = [
                {"switch_id": switch_id, "interface_name": name} for switch_id, name in resource.orchestrator.reset_auto_negotiation_repairs
            ]
        if include_proposed:
            result["proposed"] = resource.proposed.to_ansible_config()
        if include_family:
            family_before = self._serialize_family_collection(resource.before)
            if resource.state == "overridden" and resource.adapter.ownership_domain == "vpc" and use_observed_after:
                family_after = [{key: value for key, value in item.items() if key != "policy_type"} for item in after_config]
            else:
                family_after = self._serialize_family_collection(after)
            result["family_before"] = family_before
            result["family_after"] = family_after
        return result

    def _format_result(
        self,
        plan: InterfaceWorkflowPlan,
        execution: InterfaceWorkflowExecution | None = None,
        deployment_targets: tuple[Target, ...] = (),
    ) -> dict[str, Any]:
        """Return compact indexed resources plus aggregate read and execution metadata."""
        output_level = self.module.params.get("output_level", "normal")

        if execution is not None:
            execution_result = execution.to_dict()
        else:
            deploy = bool((self.module.params.get("config_actions") or {}).get("deploy", False))
            would_deploy = self.module.check_mode and deploy and bool(deployment_targets)
            execution_result = {
                "status": "check_mode" if self.module.check_mode else "no_change",
                "mutations_sent": 0,
                "deployments_sent": 0,
                "affected_switch_ids": [],
                "items": [],
                "deployment": {
                    "requested": deploy,
                    "status": "would_deploy" if would_deploy else "not_needed",
                    "targets": self._deployment_preview(deployment_targets) if would_deploy else [],
                },
                "errors": [],
                "member_preparations": [
                    {**preparation.to_dict(), "status": "planned" if self.module.check_mode else "not_attempted", "verified_before_membership": False}
                    for preparation in plan.member_preparations
                ],
            }

        raw_execution_items = execution_result.pop("items", [])
        execution_items = {}
        for item in raw_execution_items:
            if not isinstance(item, Mapping):
                continue
            key = self._execution_item_key(item)
            if key is not None:
                execution_items[key] = item

        resource_results = []
        for resource in plan.resources:
            actual = execution.actual_after_by_resource.get(resource.resource_index) if execution is not None else None
            after = actual if actual is not None else resource.operations.after
            after_verified = actual is not None or (execution is None and not self.module.check_mode)
            resource_results.append(
                self._resource_result(
                    resource,
                    after=after,
                    execution_items=execution_items,
                    include_proposed=output_level in {"info", "debug"},
                    include_family=output_level == "debug",
                    after_verified=after_verified,
                    use_observed_after=after_verified,
                )
            )

        request_stats = dict(plan.request_stats)
        if self._snapshot is not None:
            request_stats.update(self._snapshot.request_stats)
        request_stats.pop("mutation_requests", None)
        request_stats.pop("deploy_requests", None)
        request_stats["vpc_pair_gets"] = self._vpc_pair_gets

        if execution is not None:
            observed_projection_changed = any(resource["changed"] and resource["after_verified"] for resource in resource_results)
            changed = execution.changed or observed_projection_changed
        else:
            changed = (plan.changed or bool(deployment_targets)) if self.module.check_mode else False

        result = {
            "changed": changed,
            "planned_changed": plan.changed,
            "mutation_count": plan.mutation_count,
            "target_switch_ids": list(plan.target_switch_ids),
            "vpc_staged_deletions": self._vpc_staged_deletions(plan),
            "staged_deletions": self._staged_deletions(plan),
            "member_preparations": list(execution_result.get("member_preparations", ())),
            "resources": resource_results,
            "request_stats": request_stats,
            "execution": execution_result,
        }
        if self._member_verification_rows is not None and not self.module.check_mode:
            result["member_verifications"] = {
                "version": 1,
                "source": "native_explicit_member_ownership_v1",
                "observed": True,
                "complete": True,
                "request_sha256": workflow_contract(self.module.params)["request_sha256"],
                "members": deepcopy(self._member_verification_rows),
            }
        return result

    def run(self) -> dict[str, Any]:
        return self.attach_contract(self._run())

    def _preparation_observation(self, plan, *, verified=False):
        """Include cache-only preparation proof cost in optional profiling."""
        profile = self._performance_profile
        with profile.phase("preparation_observation") if profile is not None else nullcontext():
            observed = preparation_observation(
                params=self.module.params,
                plan=observation_plan(plan, self._preparation_deferrals) if self._preparation_deferrals else plan,
                snapshot=self._snapshot,
                request_sha256=workflow_contract(self.module.params)["request_sha256"],
                check_mode=self.module.check_mode,
                verified=verified,
            )
            return annotate_deferred_readiness(observed, self._preparation_deferrals)

    def _run(self) -> dict[str, Any]:
        """Plan the complete workflow, then execute only after all validation succeeds."""
        self._member_verification_rows = None
        profile = self._performance_profile
        with profile.phase("planning") if profile is not None else nullcontext():
            plan = self._build_plan()
        if any(preparation.kind in {"missing_inventory", "explicit_host_conversion"} for preparation in getattr(plan, "member_preparations", ())):
            if (self.module.params.get("config_actions") or {}).get("deploy", False) is not False:
                raise InterfaceWorkflowValidationError("Explicit member preparation requires config_actions.deploy=false")
            if (self.module.params.get("verify") or {}).get("enabled") is not True:
                raise InterfaceWorkflowValidationError("Explicit member preparation requires verify.enabled=true")
        deploy = bool((self.module.params.get("config_actions") or {}).get("deploy", False))
        verify = bool((self.module.params.get("verify") or {}).get("enabled", False))
        preparation = self._execution_options.get("preparation_only") is True
        if self._execution_options.get("defer_ready_membership") is True:
            if not preparation:
                raise InterfaceWorkflowValidationError("defer_ready_membership requires preparation_only=true")
            plan, self._preparation_deferrals = defer_ready_memberships(
                params=self.module.params,
                plan=plan,
                snapshot=self._snapshot,
                request_sha256=workflow_contract(self.module.params)["request_sha256"],
            )
        if preparation:
            validate_preparation_plan(params=self.module.params, plan=plan, snapshot=self._snapshot)
        barriers = getattr(plan, "parent_deployment_barriers", ())
        if barriers and not deploy:
            parents = ", ".join(f"{operation.switch_id}/{operation.interface_name}" for operation in barriers)
            raise InterfaceWorkflowValidationError(
                f"Subinterface mutation depends on a same-workflow routed parent that is not yet operationally routed: {parents}. "
                "config_actions.deploy=false cannot establish the required parent deployment and discovery. "
                "Use deploy=true for this workflow or deploy the routed parent in an earlier task. No interface writes were sent."
            )
        pending_deployment_targets = self._pending_deployment_targets(plan) if deploy else ()
        if self.module.check_mode:
            preview_targets = tuple(dict.fromkeys((*self._operation_deployment_targets(plan), *pending_deployment_targets))) if deploy else ()
            with profile.phase("output") if profile is not None else nullcontext():
                result = self._format_result(plan, deployment_targets=preview_targets)
            if self._execution_options.get("observed_satisfaction") is True:
                with profile.phase("observed_satisfaction") if profile is not None else nullcontext():
                    result["observed_satisfaction"] = observed_satisfaction(
                        params=self.module.params,
                        plan=plan,
                        snapshot=self._snapshot,
                        rest_send_factory=lambda params: self._new_rest_send(params=params, check_mode=True),
                        check_mode=self.module.check_mode,
                    )
            if preparation:
                result["preparation_observation"] = self._preparation_observation(plan)
            if profile is not None:
                result["performance_profile"] = profile.to_dict()
            return result
        if not plan.changed and not pending_deployment_targets:
            self._verify_missing_member_success(plan)
            with profile.phase("output") if profile is not None else nullcontext():
                result = self._format_result(plan)
            if self._execution_options["desired_equality"] and not self._preparation_deferrals:
                with profile.phase("desired_equality") if profile is not None else nullcontext():
                    result["desired_equality"] = desired_equality(
                        params=self.module.params,
                        plan=plan,
                        snapshot=self._snapshot,
                        rest_send_factory=lambda params: self._new_rest_send(params=params, check_mode=True),
                    )
            if preparation:
                result["preparation_observation"] = self._preparation_observation(plan, verified=True)
            if profile is not None:
                result["performance_profile"] = profile.to_dict()
            return result
        if self._snapshot is None:
            raise RuntimeError("Interface workflow snapshot was not initialized.")
        executor_options = {"snapshot": self._snapshot, "deploy": deploy, "verify": verify}
        if self._execution_options["member_batching"] != "disabled":
            executor_options["member_batching"] = self._execution_options["member_batching"]
        executor = self.executor_factory(**executor_options)
        try:
            with profile.phase("execution") if profile is not None else nullcontext():
                execution = executor.execute(
                    plan,
                    deployment_targets=pending_deployment_targets,
                )
        except Exception as exc:
            raise self._unexpected_execution_failure(plan, exc) from exc
        try:
            if not execution.failed:
                self._verify_missing_member_success(plan)
            with profile.phase("output") if profile is not None else nullcontext():
                result = self._format_result(plan, execution)
        except Exception as exc:
            raise self._unexpected_execution_failure(plan, exc, execution=execution) from exc
        if execution.failed:
            result["failed"] = True
            if profile is not None:
                result["performance_profile"] = profile.to_dict()
            raise InterfaceWorkflowExecutionFailed(result, execution.message)
        if self._execution_options["desired_equality"] and not self._preparation_deferrals:
            with profile.phase("desired_equality") if profile is not None else nullcontext():
                result["desired_equality"] = (
                    desired_equality(
                        params=self.module.params,
                        plan=plan,
                        snapshot=self._snapshot,
                        rest_send_factory=lambda params: self._new_rest_send(params=params, check_mode=True),
                    )
                    if verify
                    else {
                        "version": 1,
                        "observed": False,
                        "complete": False,
                        "all_satisfied": False,
                        "resources": [],
                        "reason": "verification_disabled",
                        "request_sha256": workflow_contract(self.module.params)["request_sha256"],
                    }
                )
        if preparation:
            result["preparation_observation"] = self._preparation_observation(plan, verified=verify)
        if profile is not None:
            result["performance_profile"] = profile.to_dict()
        return result

    def _verify_missing_member_success(self, plan) -> None:
        """Keep retained-host retries and no-ops bound to actual member intent."""
        expectations = getattr(plan, "missing_member_verifications", ())
        if not expectations or (self.module.params.get("config_actions") or {}).get("deploy") is True:
            return
        from ansible_collections.cisco.nd.plugins.module_utils.interface_missing_member_preparation import refresh_missing_preparations

        rows = refresh_missing_preparations(expectations, self._snapshot, phase="member")
        if not isinstance(rows, (tuple, list)) or len(rows) != len(expectations) or any(not isinstance(row, dict) for row in rows):
            raise RuntimeError("Explicit member verification did not return complete observed ownership")
        self._member_verification_rows = deepcopy(list(rows))

    @staticmethod
    def _unexpected_execution_failure(
        plan: InterfaceWorkflowPlan,
        error: Exception,
        *,
        execution: InterfaceWorkflowExecution | None = None,
    ) -> InterfaceWorkflowExecutionFailed:
        """Preserve write evidence if execution or result projection unexpectedly fails."""
        message = f"Unexpected interface workflow execution error: {error}"
        if execution is None:
            try:
                mutation_requests, deploy_requests, _changed = InterfaceWorkflowExecutor._write_observations(plan)
            except Exception:  # pylint: disable=broad-except
                mutation_requests, deploy_requests = 0, 0
            # The exception may have interrupted the transport before it recorded a
            # response. Once execution starts, controller change is possible.
            changed = True
            ledger = {
                "status": "partial_failure",
                "mutations_sent": mutation_requests,
                "deployments_sent": deploy_requests,
                "affected_switch_ids": list(plan.target_switch_ids),
                "items": [],
                "deployment": {"status": "unknown", "targets": []},
                "errors": [message],
                "state_uncertain": True,
            }
        else:
            changed = execution.changed or bool(execution.mutation_requests or execution.deploy_requests)
            try:
                ledger = execution.to_dict()
            except Exception:  # pylint: disable=broad-except
                ledger = {"mutations_sent": execution.mutation_requests, "deployments_sent": execution.deploy_requests, "items": []}
            ledger["status"] = "partial_failure" if changed else "failed"
            ledger["errors"] = [*ledger.get("errors", []), message]
            ledger["state_uncertain"] = not bool(execution.actual_after_by_resource)
        result = {
            "changed": changed,
            "failed": True,
            "planned_changed": plan.changed,
            "mutation_count": plan.mutation_count,
            "target_switch_ids": list(plan.target_switch_ids),
            "resources": [],
            "request_stats": dict(plan.request_stats),
            "execution": ledger,
        }
        return InterfaceWorkflowExecutionFailed(result, message)
