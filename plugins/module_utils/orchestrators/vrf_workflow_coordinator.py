# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)


"""
VrfWorkflowCoordinator — Parent / child VRF workflow orchestration.

The coordinator is constructed inside nd_manage_vrfs.py and resolves the target
fabric strategy through the Gen-3 REST runtime. For standalone and child fabrics
it runs the state machine directly. For parent fabrics it:
  1. Resolves fabric topology and selects the strategy.
  2. Parses and validates the requested VRF config.
  3. Splits child_fabric_config into per-child in-process tasks.
  4. Runs the parent task via the VRF state machine.
  5. Runs each child task with the child's resolved strategy.
  6. Deploys deferred parent attachment changes, then aggregates results.
"""

from __future__ import annotations

import copy
import time

from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.config_actions.controller import ConfigActionsController
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import RESOURCE_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import get_raw_module_args
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.types import ConfigActions, ConfigActionsContext
from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import VrfChildConfigModel, VrfConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.enums import VrfType, VXLAN_VRF_TYPES
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_attachment_models import VrfAttachmentDetailModel, VrfAttachmentModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_data_models import VrfDataModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrfs import NDVrfOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.config_actions.backends.resource import ResourceConfigActionsBackend
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_attachment_manager import (
    VrfAttachmentManager,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_config_utils import (
    configured_vrf_names,
    vrf_name_filter,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_dependency_checker import (
    VrfDependencyChecker,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.base_vrf import (
    BaseVrfStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_fabric_resolver import (
    VrfFabricResolver,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_state_machine import (
    VrfStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.overlay_deletion_finalizer import (
    OverlayDeletionFinalizer,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.fabric_feature_preflight import (
    preflight_child_feature_tasks,
    preflight_workflow_features,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.redaction import get_redactor
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ValidationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.utils import prune_to_spec


class VrfWorkflowCoordinator:
    """
    Coordinates VRF operations across parent and child fabrics.

    Args:
        module:   The AnsibleModule instance (params, fail_json, check_mode).
        strategy: The resolved BaseVrfStrategy for the target fabric.
    """

    def __init__(
        self,
        module: AnsibleModule,
        strategy: BaseVrfStrategy | None = None,
        initial_workflow_trace: list[dict[str, Any]] | None = None,
    ):
        self.module = module
        self.strategy = strategy
        self.config_actions: ConfigActions | None = None
        # Registered before the fabric probe so its debug log is redacted too.
        get_redactor(module).add_keys(
            VrfDataModel.redaction_keys() | VrfConfigModel.redaction_keys() | VrfAttachmentModel.redaction_keys() | VrfAttachmentDetailModel.redaction_keys()
        )
        get_redactor(module).add_secret_value_keys(VrfDataModel.secret_value_keys())
        self._trace_started_at = time.monotonic()
        self._workflow_trace: list[dict[str, Any]] = []
        if initial_workflow_trace:
            self._workflow_trace.extend(dict(entry) for entry in initial_workflow_trace)

    @property
    def workflow_trace(self) -> list[dict[str, Any]]:
        """Return workflow trace entries collected by the coordinator."""
        return list(self._workflow_trace)

    @property
    def attachments(self) -> VrfAttachmentManager:
        """Return the VRF attachment/deploy manager."""
        if not hasattr(self, "_attachments"):
            self._attachments = VrfAttachmentManager(self)
        return self._attachments

    @property
    def dependencies(self) -> VrfDependencyChecker:
        """Return the VRF dependency checker."""
        if not hasattr(self, "_dependencies"):
            self._dependencies = VrfDependencyChecker(self)
        return self._dependencies

    # ── Entry point ────────────────────────────────────────────

    def run(self) -> dict[str, Any]:
        """
        Execute the workflow appropriate for the resolved fabric type.

        Returns a result dict suitable for module.exit_json(**result).
        """
        module_args: dict = dict(self.module.params)
        self._resolve_config_actions(module_args)
        try:
            if self.strategy is None:
                self.strategy = self._resolve_strategy(module_args)
            self._trace(
                "workflow_start",
                fabric_name=module_args.get("fabric_name"),
                state=module_args.get("state"),
                config_count=len(module_args.get("config") or []),
                strategy=self.strategy.__class__.__name__,
                fabric_type=self.strategy.fabric_type,
                check_mode=self.module.check_mode,
            )
            fabric_type: str = self.strategy.fabric_type
            self._validate_topology_argument_scope(module_args, fabric_type)

            if module_args.get("deletion_mode", "standard") == "finalize":
                result = OverlayDeletionFinalizer(self, "vrf").run(module_args, self.strategy)
            elif self.strategy.is_child:
                result = self._handle_child_workflow(module_args, fabric_type)
            elif self.strategy.is_parent:
                result = self._handle_parent_workflow(module_args, fabric_type)
            else:
                result = self._handle_standalone_workflow(module_args, fabric_type)
        except Exception as exc:
            self._trace("workflow_error", error=repr(exc), exception=type(exc).__name__)
            raise

        if module_args.get("state") == "staged":
            staged_result = ConfigActionsController(
                RESOURCE_CONFIG_ACTIONS,
                ResourceConfigActionsBackend("vrfNames", lambda _payload: None),
            ).execute(
                self.config_actions,
                ConfigActionsContext(
                    fabric_names=(module_args["fabric_name"],),
                    state="staged",
                    check_mode=self.module.check_mode,
                    eligible=False,
                    reason="staged_state",
                ),
            )
            result.setdefault("config_actions", []).append(staged_result.to_result())
        self._trace("workflow_end", changed=result.get("changed"), failed=result.get("failed"))
        return self._attach_workflow_trace(result)

    def _new_rest_send(
        self,
        params: dict[str, Any] | None = None,
        check_mode: bool | None = None,
        timeout: int | None = None,
        send_interval: int | None = None,
    ) -> RestSend:
        """Build a Gen-3 REST runtime for resolver or state-machine calls."""
        sender = Sender()
        sender.ansible_module = self.module

        rest_send_params = dict(params if params is not None else self.module.params)
        rest_send_params["check_mode"] = self.module.check_mode if check_mode is None else check_mode
        rest_send = RestSend(rest_send_params)
        rest_send.sender = sender
        rest_send.response_handler = ResponseHandler()
        if hasattr(self, "_controller_version"):
            rest_send.controller_version = self._controller_version
        if timeout is not None:
            rest_send.timeout = timeout
        if send_interval is not None:
            rest_send.send_interval = send_interval
        return rest_send

    def _resolve_strategy(self, module_args: dict) -> BaseVrfStrategy:
        """Resolve fabric topology with a short-timeout Gen-3 REST probe.

        Topology detection intentionally uses a non-check-mode, single-attempt
        RestSend variant so expected probe misses do not enter the workflow
        retry loop. State-machine operations build their own RestSend instances
        with the module's check mode and default timeout settings.
        """
        rest_send = self._new_rest_send(params=module_args, check_mode=False, timeout=1, send_interval=1)
        resolver = VrfFabricResolver(
            rest_send=rest_send,
            fabric_name=module_args["fabric_name"],
        )
        self._fabric_resolver = resolver
        strategy = resolver.resolve()
        resolver_trace = getattr(resolver, "workflow_trace", None)
        if resolver_trace:
            self._workflow_trace.extend(dict(entry) for entry in resolver_trace)
        return strategy

    def _preflight_fabric_features(
        self,
        sm: NDStateMachine,
        module_args: dict,
        strategy: BaseVrfStrategy,
        *,
        current_attachments: dict | None = None,
        desired_attachments: dict | None = None,
    ) -> None:
        """
        # Summary

        Validate effective VRF payloads and fabric features before any workflow writes.

        ## Raises

        ### NDStateMachineError

        - If an effective write payload or requested feature is unsupported.
        """
        try:
            state = module_args.get("state", "merged")
            if state not in ("gathered", "deleted"):
                # Use the CRUD planner's effective merged/replacement models, not
                # raw intent or every existing VRF. Child tasks also reach this
                # boundary before the parent can detach, deploy, or write CRUD.
                plan = sm._build_plan(state="replaced" if state == "staged" else state)  # pylint: disable=protected-access
                for items, updating in ((plan.creates, False), (plan.updates, True)):
                    for item in items:
                        sm.model_orchestrator.validate_write_payload(item, updating=updating)
            preflight_workflow_features(
                self, sm, module_args, strategy, "VRF", current_attachments=current_attachments, desired_attachments=desired_attachments
            )
        except ValueError as exc:
            raise NDStateMachineError(str(exc)) from exc

    def _preflight_child_feature_tasks(self, child_tasks: dict[str, dict], state: str) -> None:
        """
        # Summary

        Reject invalid child feature writes before the parent workflow mutates anything.

        ## Raises

        ### NDStateMachineError

        - If a child feature requires a disabled fabric setting.
        """
        preflight_child_feature_tasks(child_tasks, state, self._new_state_machine, self._preflight_fabric_features, self._restore_state_machine_params)

    def _trace_enabled(self) -> bool:
        verbosity = self.module._verbosity if hasattr(self.module, "_verbosity") else 0
        params = getattr(self.module, "params", {}) or {}
        return params.get("output_level") == "debug" or verbosity >= 3

    def _trace(self, event: str, **details: Any) -> None:
        if not self._trace_enabled():
            return
        entry = {
            "sequence": len(self._workflow_trace) + 1,
            "elapsed_ms": int((time.monotonic() - self._trace_started_at) * 1000),
            "event": event,
        }
        # Trace entries are returned in the module result and carry raw request payloads.
        entry.update(get_redactor(self.module).redact(details))
        self._workflow_trace.append(entry)

    def _attach_workflow_trace(self, result: dict[str, Any]) -> dict[str, Any]:
        if self._trace_enabled():
            result["workflow_trace"] = list(self._workflow_trace)
        return result

    def _resolve_config_actions(self, module_args: dict) -> ConfigActions:
        """Parse and validate deploy intent before any workflow mutations."""
        try:
            actions = parse_config_actions(
                params=module_args,
                raw_args=get_raw_module_args(),
                policy=RESOURCE_CONFIG_ACTIONS,
                state=module_args.get("state"),
            )
        except ValueError as exc:
            self.module.fail_json(msg=f"Invalid config_actions: {exc}")
            raise
        self.config_actions = actions
        self._trace("config_actions_resolved", config_actions=actions.to_result())
        return actions

    def _validate_topology_argument_scope(
        self,
        module_args: dict,
        fabric_type: str,
    ) -> None:
        """
        Reject topology-scoped task keys before VRF workflow execution.

        Ansible's argument spec is static, but parent/child/standalone scope is
        known only after fabric resolution.  This method provides the second
        layer of argument enforcement before any VRF payload is sent to ND.
        """
        config = module_args.get("config") or []

        if not self.strategy.is_parent:
            for idx, vrf in enumerate(config):
                if vrf.get("child_fabric_config"):
                    self.module.fail_json(
                        msg=(
                            "config[{idx}].child_fabric_config is only valid "
                            "when the target fabric is a multisite or "
                            "multicluster parent. Target fabric "
                            f"'{module_args.get('fabric_name')}' resolved as "
                            f"'{fabric_type}'."
                        ).format(idx=idx)
                    )

        if self.strategy.is_child:
            for idx, vrf in enumerate(config):
                if vrf.get("attach"):
                    self.module.fail_json(
                        msg=(
                            "config[{idx}].attach is not valid when targeting "
                            "a child fabric directly. Run attachment and "
                            "deployment operations against the parent fabric."
                        ).format(idx=idx)
                    )

    # ── Config parsing ─────────────────────────────────────────

    @staticmethod
    def _fabric_l3vni_default(strategy: BaseVrfStrategy) -> bool | None:
        """
        # Summary

        Return the resolved fabric's L3VNI-without-VLAN creation default.

        ## Raises

        None
        """
        fabric_data = getattr(strategy, "fabric_data", None) or {}
        details = fabric_data.get("manageFabricDetails") or fabric_data
        management = details.get("management") if isinstance(details, dict) else None
        value = management.get("l3VniNoVlanDefaultOption") if isinstance(management, dict) else None
        return value if isinstance(value, bool) else None

    @staticmethod
    def _resolve_l3vni_mode(proposed: VrfDataModel, current: VrfDataModel | None, entry: dict[str, Any], fabric_default: bool | None) -> None:
        """
        # Summary

        Resolve omitted mode from VLAN intent, existing state, or a creation default.

        ## Raises

        None
        """
        if entry.get("l3vni_wo_vlan") is not None:
            return
        if any(entry.get(field) is not None for field in ("vlan_id", "vrf_vlan_name", "vrf_intf_desc")):
            mode = False
        elif current is not None:
            fabric_data = current.fabric_data if isinstance(current.fabric_data, dict) else {}
            mode = fabric_data.get("l3VniWithoutVlan")
        else:
            mode = fabric_default
        if isinstance(mode, bool):
            proposed.fabric_data = {**(proposed.fabric_data or {}), "l3VniWithoutVlan": mode}
            entry["l3vni_wo_vlan"] = mode
            if mode and isinstance(proposed.core_data, dict):
                for field in ("vrfVlanName", "vrfInterfaceDescription", "mtu", "ipv6LinkLocal"):
                    proposed.core_data.pop(field, None)

    @staticmethod
    def _resolve_parent_vrf_intent(sm: NDStateMachine, entries: list[dict], state: str, strategy: BaseVrfStrategy) -> None:
        """Preserve existing identity and apply the authoritative parent route-map fallback."""
        for entry in entries:
            identifier = (entry["vrf_name"], strategy.fabric_name)
            proposed = sm.proposed.get(identifier)
            current = sm.existing.get(identifier)
            if proposed is not None:
                sm.model_orchestrator.configure_write_models(proposed, current)
            if proposed is not None and proposed.vrf_id is None and current is not None and current.vrf_id is not None:
                proposed.vrf_id = current.vrf_id
            if state != "merged" and proposed is not None and proposed.vlan_id is None and current is not None and current.vlan_id is not None:
                proposed.vlan_id = current.vlan_id
            if "v6_redist_direct_rmap" in entry:
                continue
            if proposed is None or proposed.vrf_type not in VXLAN_VRF_TYPES:
                continue
            if state == "merged" and current is not None:
                continue
            core = proposed.core_data if isinstance(proposed.core_data, dict) else {}
            proposed.core_data = {**core, "v6VrfRouteMap": core.get("vrfRouteMap", "FABRIC-RMAP-REDIST-SUBNET")}

    def _resolve_standalone_vrf_intent(self, sm: NDStateMachine, entries: list[dict], state: str, strategy: BaseVrfStrategy) -> None:
        """Validate effective definitions and release support while keeping merged intent sparse."""
        fabric_default = self._fabric_l3vni_default(strategy)
        for entry in entries:
            identifier = (entry["vrf_name"], strategy.fabric_name)
            proposed = sm.proposed.get(identifier)
            if proposed is None:
                continue
            current = sm.existing.get(identifier)
            sm.model_orchestrator.configure_write_models(proposed, current)
            if proposed.vrf_id is None and current is not None and current.vrf_id is not None:
                proposed.vrf_id = current.vrf_id
            if proposed.vrf_type in (VrfType.EXTERNAL_CONNECTIVITY.value, VrfType.VXLAN_EXTERNAL.value):
                sm.model_orchestrator.validate_external_vrf_write(
                    proposed,
                    updating=current is not None and sm.existing.get_diff_config(proposed, exclude_unset=state == "merged") == "changed",
                )
                continue
            if proposed.vrf_type not in VXLAN_VRF_TYPES:
                continue

            self._resolve_l3vni_mode(proposed, current, entry, fabric_default)
            if (
                state != "merged"
                and proposed.vlan_id is None
                and current is not None
                and current.vlan_id is not None
                and (proposed.fabric_data or {}).get("l3VniWithoutVlan") is not True
            ):
                proposed.vlan_id = current.vlan_id

            core = proposed.core_data if isinstance(proposed.core_data, dict) else {}
            current_core = current.core_data if current is not None and isinstance(current.core_data, dict) else {}
            if "redist_direct_rmap" in entry and "v6_redist_direct_rmap" not in entry and (state != "merged" or "v6VrfRouteMap" not in current_core):
                proposed.core_data = {**core, "v6VrfRouteMap": entry["redist_direct_rmap"]}

            if (
                state != "merged"
                and current is not None
                and "default_security_group_tag" not in entry
                and proposed.default_security_action in ("enforcedPermit", "enforcedDeny")
                and current.default_security_action in ("enforcedPermit", "enforcedDeny")
                and current.default_security_group_tag is not None
            ):
                proposed.default_security_group_tag = current.default_security_group_tag

            if state == "merged" and current is not None:
                effective = current.model_copy(deep=True).merge(proposed)
            else:
                effective = proposed
            effective_payload = effective.to_payload()
            if effective_payload.get("fabricData", {}).get("l3VniWithoutVlan") is True and set(entry).intersection(
                {"vlan_id", "vrf_vlan_name", "vrf_intf_desc", "vrf_int_mtu", "ipv6_linklocal_enable"}
            ):
                VrfConfigModel.from_config({**entry, "l3vni_wo_vlan": True}, context={"state": state})
            VrfDataModel.normalize_no_vlan(effective_payload)
            public = VrfDataModel.from_config(effective_payload)._public_config_with_bgp_key_type()  # pylint: disable=protected-access
            public_fields = set(getattr(VrfConfigModel, "model_fields", {}))
            public = {key: value for key, value in public.items() if key in public_fields}
            # Gathered omits the write-only password. Restore it only for the
            # pair/dependency check so encrypt-without-password is still rejected.
            password = effective._fabric_bgp_password()  # pylint: disable=protected-access
            if password is not None:
                public["bgp_password"] = password
            if "bgp_password" not in public and "bgp_passwd_encrypt" not in entry:
                public.pop("bgp_passwd_encrypt", None)
            VrfConfigModel.from_config(public, context={"state": state})

    @classmethod
    def _validate_child_vrf_intent(cls, sm: NDStateMachine, entries: list[dict], state: str, strategy: BaseVrfStrategy) -> None:
        """Resolve sparse child types and validate dependencies from cached state."""
        fabric_default = cls._fabric_l3vni_default(strategy)
        for entry in entries:
            identifier = (entry["vrf_name"], strategy.fabric_name)
            proposed = sm.proposed.get(identifier)
            if proposed is None:
                continue
            current = sm.existing.get(identifier)
            if "vrf_type" not in proposed.model_fields_set:
                model_data = proposed.to_payload(exclude_unset=True)
                model_data["vrfType"] = (current.vrf_type if current is not None else None) or NDVrfOrchestrator.default_vrf_type(strategy.fabric_data)
                proposed = VrfDataModel.from_config(model_data, context={"state": state})
                sm.proposed.replace(proposed)
            sm.model_orchestrator.configure_write_models(proposed, current)
            if proposed.vrf_id is None and current is not None and current.vrf_id is not None:
                proposed.vrf_id = current.vrf_id
            if proposed.vrf_type in VXLAN_VRF_TYPES:
                cls._resolve_l3vni_mode(proposed, current, entry, fabric_default)
            effective = current.model_copy(deep=True).merge(proposed) if state == "merged" and current is not None else proposed
            public = effective._public_config_with_bgp_key_type()  # pylint: disable=protected-access
            child_fields = set(getattr(VrfChildConfigModel, "model_fields", {}))
            public = {key: value for key, value in public.items() if key in child_fields}
            public["fabric_name"] = strategy.fabric_name
            password = effective._fabric_bgp_password()  # pylint: disable=protected-access
            if password is not None:
                public["bgp_password"] = password
            if "bgp_password" not in public and "bgp_passwd_encrypt" not in entry:
                public.pop("bgp_passwd_encrypt", None)
            VrfChildConfigModel.from_config(
                public,
                context={"validate_effective": True, "supplied_fields": set(entry), "state": state},
            )

    def _parse_config(
        self,
        config: list[dict],
        model_cls: type,
        state: str,
    ) -> list[dict]:
        """
        Validate each entry in ``config`` against ``model_cls`` and return
        the normalised list (Python field names, None values excluded).

        Omitted L3VNI mode stays unset until existing-state lookup distinguishes
        a new VRF's creation default from an existing VRF's current mode.

        Use ``to_internal_config()`` so tagged secrets keep their real values for
        later request building. ``to_config()`` is display-only and would replace
        those values with the no-log placeholder.

        Validation errors are reported immediately via ``module.fail_json``.
        """
        parsed = []
        for idx, entry in enumerate(config):
            try:
                model = model_cls.from_config(entry, context={"state": state, "defer_dependencies": model_cls is VrfConfigModel and state == "merged"})
                parsed.append(model.to_internal_config(exclude_unset=True))
            except ValidationError as exc:
                self.module.fail_json(msg=(f"config[{idx}] validation failed " f"({model_cls.__name__}, state={state!r}): {exc}"))
        return parsed

    # ── Workflow handlers ─────────────────────────────────────────

    def _handle_standalone_workflow(self, module_args: dict, fabric_type: str) -> dict[str, Any]:
        """
        Direct pass-through to the state machine.

        No child fabric considerations. Applies to standalone fabrics and
        to child fabrics that are targeted directly with state=gathered.
        """
        state = module_args.get("state", "merged")
        self._trace("standalone_workflow_start", state=state, fabric_type=fabric_type)
        module_args["config"] = self._parse_config(module_args.get("config") or [], self.strategy.config_model_cls, state)
        self._trace("standalone_config_parsed", parsed_count=len(module_args["config"]))
        result = self._run_state_machine_with_attachments(module_args)
        result.setdefault("fabric_type", fabric_type)
        result.setdefault("workflow", "Standalone Fabric VRF Processing")
        self._trace("standalone_workflow_end", changed=result.get("changed"), failed=result.get("failed"))
        return result

    def _handle_child_workflow(self, module_args: dict, fabric_type: str) -> dict[str, Any]:
        """
        Enforce the Multisite / Multicluster operational model for child fabrics.

        Only state='gathered' is permitted when the module targets a child fabric
        directly. All write operations must be driven by the parent fabric.
        """
        state = module_args.get("state")
        fabric_name = module_args.get("fabric_name")
        self._trace("child_workflow_start", state=state, fabric_name=fabric_name, fabric_type=fabric_type)

        if state == "gathered":
            module_args["config"] = self._parse_config(module_args.get("config") or [], VrfConfigModel, state)
            self._trace("child_config_parsed", parsed_count=len(module_args["config"]))
            result = self._run_state_machine(module_args)
            result.setdefault("fabric_type", fabric_type)
            result.setdefault(
                "workflow",
                f"{fabric_type.replace('_', ' ').title()} VRF Gathered",
            )
            self._trace("child_workflow_end", changed=result.get("changed"), failed=result.get("failed"))
            return result

        self.module.fail_json(
            msg=(
                f"Attempted '{state}' operation directly on child fabric "
                f"'{fabric_name}'. "
                "Only state='gathered' is allowed on child fabrics. "
                "Run the operation against the parent fabric instead."
            )
        )

    def _handle_parent_workflow(self, module_args: dict, fabric_type: str) -> dict[str, Any]:
        """
        Full parent orchestration: parent fabric first, then all child fabrics.

        Workflow steps:
          1. Parse and validate configs with the resolved VRF model.
          2. Split each VRF's child_fabric_config entries into per-fabric tasks.
          3. Build a clean parent config (child_fabric_config stripped).
          4. Run the parent state machine.
          5. If parent succeeded, execute each child task sequentially in-process.
          6. Deploy deferred parent attachment changes.
          7. Aggregate all results into a structured response.
        """
        log_type = "multicluster" if "multicluster" in fabric_type else "multisite"
        parent_fabric = module_args.get("fabric_name")
        state = module_args.get("state", "merged")
        self._trace("parent_workflow_start", state=state, parent_fabric=parent_fabric, fabric_type=fabric_type)
        config: list[dict] = self._parse_config(module_args.get("config") or [], self.strategy.config_model_cls, state)
        self._trace("parent_config_parsed", parsed_count=len(config))

        # Collect member fabric names for relationship validation
        child_member_names = self.strategy.child_fabric_members()
        child_member_name_set = set(child_member_names)
        child_fabric_data_map: dict[str, dict] = {m.get("fabricName"): m for m in self.strategy.fabric_data.get("members", []) if m.get("fabricName")}
        self._trace("parent_members_resolved", child_members=child_member_names)

        # Step 2 & 3 — split config into parent config + child task groups
        parent_config: list[dict] = []
        child_tasks_dict: dict[str, dict] = {}

        for vrf in config:
            child_configs = vrf.get("child_fabric_config") or []

            if state != "deleted":
                for child_cfg in child_configs:
                    child_fabric_name = child_cfg.get("fabric_name")
                    if child_fabric_name not in child_member_name_set:
                        self.module.fail_json(
                            msg=(
                                f"Fabric '{child_fabric_name}' is not a member of " f"parent fabric '{parent_fabric}'. " f"Known members: {child_member_names}"
                            )
                        )
                    if not self._has_child_vrf_options(child_cfg):
                        self._trace("child_task_skipped_without_child_options", child_fabric=child_fabric_name, state=state)
                        continue
                    child_tasks_dict = self._accumulate_child_task(
                        vrf,
                        child_cfg,
                        child_tasks_dict,
                        child_fabric_data_map.get(child_fabric_name, {}),
                        state,
                    )

            # Parent config: same VRF but without child_fabric_config
            parent_vrf = dict(vrf)
            parent_vrf.pop("child_fabric_config", None)
            parent_config.append(parent_vrf)
        self._trace("parent_child_tasks_built", parent_config_count=len(parent_config), child_task_count=len(child_tasks_dict))

        self._preflight_child_feature_tasks(child_tasks_dict, state)

        # Step 4 — run parent state machine
        parent_module_args = dict(module_args)
        parent_module_args["config"] = parent_config
        self._trace("parent_state_machine_start", config_count=len(parent_config), defer_deploy=True)
        parent_result = self._run_state_machine_with_attachments(
            parent_module_args,
            defer_deploy=True,
        )
        self._trace("parent_state_machine_end", changed=parent_result.get("changed"), failed=parent_result.get("failed"))

        if state == "gathered" and isinstance(parent_result.get("gathered"), list):
            parent_spec = self.strategy.get_argument_spec()
            parent_result["gathered"] = [prune_to_spec(item, parent_spec) for item in parent_result["gathered"]]

        if parent_result.get("changed") and not self.module.check_mode:
            for child_task in child_tasks_dict.values():
                child_task.pop("preflight_state_machine", None)

        # Step 5 — execute child tasks (only if parent succeeded)
        child_results: list[dict] = []
        if not parent_result.get("failed", False) and child_tasks_dict:
            for child_task in child_tasks_dict.values():
                self._trace("child_task_start", child_fabric=child_task["fabric"], config_count=len(child_task["module_args"].get("config") or []))
                child_result = self._run_child_task(child_task)
                child_result["child_fabric"] = child_task["fabric"]
                child_results.append(child_result)
                self._trace(
                    "child_task_end",
                    child_fabric=child_task["fabric"],
                    changed=child_result.get("changed"),
                    failed=child_result.get("failed"),
                    msg=child_result.get("msg"),
                )
                if child_result.get("failed", False):
                    # Abort on first child failure
                    break

        if not parent_result.get("failed", False) and not any(result.get("failed", False) for result in child_results):
            deploy_payloads = self._collect_deferred_deploy_payloads(parent_result, child_results)
            self._trace("parent_deferred_deploys_start", deploy_payload_count=len(deploy_payloads))
            for deploy_payload in deploy_payloads:
                if deploy_payload:
                    detach_cleanup = deploy_payload.get("_vrf_detach_cleanup", False)
                    request_payload = {key: value for key, value in deploy_payload.items() if key != "_vrf_detach_cleanup"}
                    self._trace("parent_deferred_deploy_start", deploy_payload=request_payload)
                    if detach_cleanup and self.module.check_mode:
                        deploy_trace = {"changed": True, "failed": False, "check_mode_deploy_payloads": [request_payload]}
                    elif detach_cleanup:
                        deploy_trace = self._deploy_vrf_attachments(parent_module_args, self.strategy, request_payload)
                    else:
                        deploy_trace = self._run_vrf_config_actions(parent_module_args, self.strategy, request_payload)
                    self._merge_api_trace(parent_result, deploy_trace)
                    self._trace("parent_deferred_deploy_end", deploy_payload=request_payload)
                    if parent_result.get("failed", False):
                        break

        # Step 6 — aggregate and structure results
        result = self._build_structured_result(parent_result, child_results, parent_fabric, fabric_type, log_type)
        self._trace("parent_workflow_end", changed=result.get("changed"), failed=result.get("failed"), child_result_count=len(child_results))
        return result

    # ── Config splitting helpers ──────────────────────────────────

    @staticmethod
    def _has_child_vrf_options(child_cfg: dict[str, Any]) -> bool:
        """Return True when a child_fabric_config entry contains fabric-data options."""
        return any(key != "fabric_name" and value is not None for key, value in child_cfg.items())

    def _accumulate_child_task(
        self,
        parent_vrf: dict,
        child_cfg: dict,
        child_tasks_dict: dict,
        child_fabric_data: dict,
        state: str,
    ) -> dict:
        """
        Merge one child_fabric_config entry into the running child_tasks_dict,
        grouping configs by child fabric name.

        Multiple VRFs that target the same child fabric are batched into a
        single task entry so only one module call is needed per child fabric.
        """
        child_cfg = copy.deepcopy(child_cfg)
        child_fabric_name: str = child_cfg.pop("fabric_name")

        # Inherit the VRF name from the parent VRF definition
        child_cfg["vrf_name"] = parent_vrf.get("vrf_name")

        if child_fabric_name in child_tasks_dict:
            # Append to existing child task (batch multiple VRFs together)
            child_tasks_dict[child_fabric_name]["module_args"]["config"].append(child_cfg)
            child_tasks_dict[child_fabric_name]["vrf_list"].append(child_cfg["vrf_name"])
        else:
            # First VRF for this child: create a new task entry
            child_module_args = self.strategy.build_child_task_args(
                child_fabric_name=child_fabric_name,
                vrf_configs=[child_cfg],
                state=state,
            )
            child_tasks_dict[child_fabric_name] = {
                "fabric": child_fabric_name,
                "module_args": child_module_args,
                "vrf_list": [child_cfg["vrf_name"]],
                "strategy": VrfFabricResolver.strategy_from_fabric_details(child_fabric_name, child_fabric_data),
            }
        self._trace("child_task_accumulated", child_fabric=child_fabric_name, state=state)

        return child_tasks_dict

    # ── State machine runner ──────────────────────────────────────

    def _run_state_machine(self, module_args: dict, strategy: BaseVrfStrategy | None = None) -> dict[str, Any]:
        """
        Run NDStateMachine for the given module_args and return the result dict.

        ``strategy`` defaults to ``self.strategy`` (the resolved fabric strategy).
        Pass an explicit strategy when running child fabric tasks so the
        orchestrator uses the child's endpoint configuration instead of the
        parent's.

        VRF-specific payload transformation is kept here so the shared state
        machine does not need to know about VRF playbook field aliases.
        """
        self._trace(
            "state_machine_basic_start",
            fabric_name=(strategy or self.strategy).fabric_name,
            strategy=(strategy or self.strategy).__class__.__name__,
            state=module_args.get("state"),
            config_count=len(module_args.get("config") or []),
        )
        try:
            result = self._vrf_state_machine().run_basic(module_args, strategy=strategy)
        except Exception as exc:
            self._trace("state_machine_basic_error", error=repr(exc), exception=type(exc).__name__)
            raise
        self._trace("state_machine_basic_end", changed=result.get("changed"), failed=result.get("failed"))
        return result

    def _vrf_state_machine(self) -> VrfStateMachine:
        """Return the VRF-specific state machine wrapper for this coordinator."""
        if not hasattr(self, "_vrf_state_machine_instance"):
            self._vrf_state_machine_instance = VrfStateMachine(self)
        return self._vrf_state_machine_instance

    def _new_state_machine(self, module_args: dict, strategy: BaseVrfStrategy | None = None) -> tuple[NDStateMachine, Any, Any]:
        """
        Build a VRF state machine after applying VRF config transformation.

        NDStateMachine initialization performs the current-state query.  Callers
        that need that current state directly, such as VRF delete-all, should
        use this helper rather than issuing a second query.
        """
        active_strategy = strategy or self.strategy
        state = module_args.get("state", "merged")
        original_config = self.module.params.get("config")
        original_state = self.module.params.get("state")
        initialized = False
        try:
            self.module.params["config"] = module_args.get("config") or []
            self.module.params["state"] = state

            rest_send_params = dict(self.module.params)
            rest_send = self._new_rest_send(rest_send_params)
            if state in ("merged", "replaced", "overridden", "staged"):
                if not hasattr(self, "_controller_version"):
                    self._controller_version = rest_send.controller_version
                rest_send.controller_version = self._controller_version
            orchestrator = NDVrfOrchestrator(
                rest_send=rest_send,
                strategy=active_strategy,
                trace_hook=self._trace,
            )
            self.module.params["config"] = orchestrator.prepare_config_data(module_args.get("config") or [])
            self.module.params["state"] = state
            self._trace(
                "state_machine_init_start",
                fabric_name=active_strategy.fabric_name,
                strategy=active_strategy.__class__.__name__,
                state=state,
                prepared_config_count=len(self.module.params["config"] or []),
            )
            sm = NDStateMachine(module=self.module, model_orchestrator=orchestrator)
            if state in ("merged", "replaced", "overridden", "staged"):
                if active_strategy.is_parent:
                    self._resolve_parent_vrf_intent(sm, module_args.get("config") or [], "replaced" if state == "staged" else state, active_strategy)
                elif active_strategy.is_child:
                    self._validate_child_vrf_intent(sm, module_args.get("config") or [], "replaced" if state == "staged" else state, active_strategy)
                elif not active_strategy.is_child:
                    self._resolve_standalone_vrf_intent(sm, module_args.get("config") or [], "replaced" if state == "staged" else state, active_strategy)
            self._trace(
                "state_machine_init_end",
                fabric_name=active_strategy.fabric_name,
                strategy=active_strategy.__class__.__name__,
                state=state,
                existing_count=len(sm.existing),
                proposed_count=len(sm.proposed),
            )
            initialized = True
            return sm, original_config, original_state
        finally:
            if not initialized:
                self._restore_state_machine_params(original_config, original_state)

    def _restore_state_machine_params(self, original_config: Any, original_state: Any) -> None:
        """Restore module params saved by ``_new_state_machine``."""
        self.module.params["config"] = original_config
        self.module.params["state"] = original_state

    def _format_state_machine_output(self, sm: NDStateMachine) -> dict[str, Any]:
        """Format state-machine output using the module verbosity contract."""
        verbosity = self.module._verbosity if hasattr(self.module, "_verbosity") else 0
        if self.module.params.get("output_level") == "debug":
            verbosity = max(verbosity, 3)
        return sm.output.format_with_verbosity(verbosity, sm.results)

    def _run_state_machine_with_attachments(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy | None = None,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run VRF CRUD plus attachment/deploy side effects for parent scopes.

        The Manage API treats VRF definition, attachment, and deployment as
        separate endpoints.  Keep attach/deploy out of the VRF payload and
        apply them around the normal state machine.
        """
        self._trace(
            "state_machine_with_attachments_start",
            fabric_name=(strategy or self.strategy).fabric_name,
            strategy=(strategy or self.strategy).__class__.__name__,
            state=module_args.get("state"),
            config_count=len(module_args.get("config") or []),
            defer_deploy=defer_deploy,
        )
        try:
            result = self._vrf_state_machine().run(module_args, strategy=strategy, defer_deploy=defer_deploy)
        except Exception as exc:
            self._trace("state_machine_with_attachments_error", error=repr(exc), exception=type(exc).__name__)
            raise
        self._trace("state_machine_with_attachments_end", changed=result.get("changed"), failed=result.get("failed"))
        return result

    def _run_overridden_state_machine_with_attachments(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run overridden using the state machine's initial current-state query.

        The pre-delete and pre-attach phases need to know which VRFs currently
        exist before ``manage_state`` deletes omitted items.  Use
        ``sm.existing`` from NDStateMachine initialization instead of querying
        current VRFs separately and then building a second state machine later.
        """
        return self._vrf_state_machine().run_overridden(module_args, strategy, defer_deploy=defer_deploy)

    def _run_deleted_state_machine_with_detach_deploy(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> dict[str, Any]:
        """
        Detach and deploy current VRF attachments before removing the VRF.

        ND rejects VRF removal while attached or pending attachment changes are
        present.  For ``state=deleted`` the requested ``attach`` block and
        per-VRF ``deploy`` boolean are intentionally ignored; only
        ``config_actions.type`` controls the scope of the required cleanup deploy.
        """
        return self._vrf_state_machine().run_deleted(module_args, strategy)

    def _delete_all_existing_vrfs(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> dict[str, Any]:
        """
        Delete all VRFs currently present on the target fabric.

        ``config=[]`` means "delete what exists".  The current VRFs come from
        NDStateMachine initialization, which has already queried the fabric;
        do not issue another current-state query or rewrite proposed config.
        """
        return self._vrf_state_machine().delete_all_existing_vrfs(module_args, strategy)

    # ── Attachment / deployment helpers ──────────────────────────

    def _new_vrf_orchestrator(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> tuple[NDVrfOrchestrator, Results]:
        """Create a REST-capable orchestrator that records API trace data."""
        original_config = self.module.params.get("config")
        original_state = self.module.params.get("state")
        try:
            self.module.params["config"] = module_args.get("config") or []
            self.module.params["state"] = module_args.get("state", "merged")

            rest_send_params = dict(self.module.params)
            rest_send = self._new_rest_send(rest_send_params)

            results = Results()
            results.redactor = get_redactor(self.module)
            orchestrator = NDVrfOrchestrator(
                rest_send=rest_send,
                strategy=strategy,
                results=results,
                trace_hook=self._trace,
            )
            return orchestrator, results
        finally:
            self.module.params["config"] = original_config
            self.module.params["state"] = original_state

    def _finalize_api_trace(
        self,
        results: Results,
        deploy_targets: dict[str, set[str]] | None = None,
    ) -> dict[str, Any]:
        """Convert collected API calls into a compact mergeable structure."""
        results.build_final_result()
        final = results.final_result or {}
        return {
            "changed": final.get("changed", False),
            "failed": final.get("failed", False),
            "final": final,
            "deploy_targets": deploy_targets or {},
        }

    def _merge_api_trace(
        self,
        result: dict[str, Any],
        trace: dict[str, Any],
        prepend: bool = False,
    ) -> None:
        """Merge attachment/deploy API trace into a state-machine result."""
        if not trace:
            return
        final = trace.get("final") or {}
        if trace.get("changed") or final.get("changed"):
            result["changed"] = True
        if trace.get("failed") or final.get("failed"):
            result["failed"] = True
        for key in ("check_mode_attachment_payloads", "check_mode_deploy_payloads"):
            payloads = trace.get(key)
            if payloads:
                result.setdefault(key, [])
                if prepend:
                    result[key] = payloads + result[key]
                else:
                    result[key].extend(payloads)
        config_action_results = trace.get("config_actions") or []
        if config_action_results:
            result.setdefault("config_actions", []).extend(config_action_results)

        verbosity = self.module._verbosity if hasattr(self.module, "_verbosity") else 0
        if self.module.params.get("output_level") == "debug":
            verbosity = max(verbosity, 3)
        if verbosity < 2:
            return

        field_map = {
            "path": "api_paths",
            "verb": "api_verbs",
        }
        if verbosity >= 3:
            field_map.update(
                {
                    "response": "api_response",
                    "result": "api_result",
                    "diff": "api_diff",
                    "metadata": "api_metadata",
                    "payload": "api_payload",
                }
            )

        verbosity_levels = final.get("verbosity_level", [])
        indices = [i for i, level in enumerate(verbosity_levels) if level <= verbosity]
        for final_key, result_key in field_map.items():
            values = final.get(final_key, [])
            selected = [values[i] for i in indices if i < len(values)]
            if selected:
                result.setdefault(result_key, [])
                if prepend:
                    result[result_key] = selected + result[result_key]
                else:
                    result[result_key].extend(selected)

    def _apply_attachment_phase(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        phase: str,
        desired: dict[tuple[str, str], dict[str, Any]] | None = None,
        current_vrf_names: list[str] | None = None,
        current: dict[tuple[str, str], dict[str, Any]] | None = None,
        attachment_details: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Attach or detach VRFs according to state and phase."""
        return self.attachments.apply_phase(module_args, strategy, phase, desired, current_vrf_names, current, attachment_details)

    def _attachment_map_after_detach(
        self,
        current: dict[tuple[str, str], dict[str, Any]],
        payloads: list[dict[str, Any]],
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """
        Return the cached attachment map after applying detach payloads.

        Replaced/overridden flows run a pre-detach phase followed by a
        post-attach phase.  The post phase does not need another ND query when
        the only intervening attachment operation was the detach payload we
        just sent.
        """
        return self.attachments.attachment_map_after_detach(current, payloads)

    def _apply_deleted_attachment_phase(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str] | None = None,
        attachment_details: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Detach all current attachments for deleted VRFs, independent of config.

        This uses the attachment query endpoint directly instead of the desired
        attach map because a delete task should converge what is currently on
        ND, not what the playbook happens to include under ``attach``.
        """
        return self.attachments.apply_deleted_phase(module_args, strategy, vrf_names, attachment_details)

    def _filter_attachment_details_by_vrf(
        self,
        attachments: list[dict[str, Any]],
        vrf_names: list[str] | set[str],
    ) -> list[dict[str, Any]]:
        """Return attachment rows for the requested VRF names."""
        return self.attachments.filter_attachment_details_by_vrf(attachments, vrf_names)

    def _attachment_has_pending_delete_work(self, attachment: dict[str, Any]) -> bool:
        """Return True for an already-detached row that still needs deploy."""
        return self.attachments.attachment_has_pending_delete_work(attachment)

    def _configured_vrf_names(self, config: list[dict]) -> list[str]:
        """Return configured VRF names in stable order."""
        return configured_vrf_names(config)

    def _desired_attachment_map(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Build desired attachment payloads keyed by (vrfName, switchId)."""
        return self.attachments.desired_attachment_map(module_args, strategy)

    def _resolve_switch_ids(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        config: list[dict],
    ) -> dict[str, str]:
        """Resolve configured switch IPs to ND switchId values."""
        return self.attachments.resolve_switch_ids(module_args, strategy, config)

    def _switch_ip_candidates(self, switch: dict[str, Any]) -> set[str]:
        """Extract known management/IP fields from a switch inventory item."""
        return self.attachments.switch_ip_candidates(switch)

    def _attachment_instance_values(self, attachment: dict[str, Any]) -> dict[str, Any]:
        """Map playbook attach fields to ND instanceValues."""
        return self.attachments.attachment_instance_values(attachment)

    def _current_attachment_map(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str] | None,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Gathered ND and key attached VRF attachments by (vrfName, switchId)."""
        return self.attachments.current_attachment_map(module_args, strategy, vrf_names)

    def _attachment_map_from_details(
        self,
        attachments: list[dict[str, Any]],
        vrf_names: list[str] | set[str] | None = None,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Key attached VRF attachment rows by (vrfName, switchId)."""
        return self.attachments.attachment_map_from_details(attachments, vrf_names)

    def _current_attachment_details(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str] | None,
    ) -> list[dict[str, Any]]:
        """Gathered all attachment details, including pending detach entries."""
        return self.attachments.current_attachment_details(module_args, strategy, vrf_names)

    def _current_attachment_details_ignore_missing(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str] | None,
    ) -> list[dict[str, Any]]:
        """Gathered attachment details while treating absent deleted VRFs as empty."""
        return self.attachments.current_attachment_details_ignore_missing(module_args, strategy, vrf_names)

    @staticmethod
    def _is_vrf_not_found_error(error: Exception) -> bool:
        """Return True for ND's attachment-query error when a VRF is absent."""
        return VrfAttachmentManager.is_vrf_not_found_error(error)

    def _ensure_vrfs_have_no_networks(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str],
    ) -> None:
        """Fail before VRF deletion when networks still reference the VRFs."""
        self.dependencies.ensure_no_networks(module_args, strategy, vrf_names)

    def _current_networks_for_vrfs(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str],
    ) -> list[dict[str, Any]]:
        """Gather networks referencing the requested VRFs."""
        return self.dependencies.current_networks_for_vrfs(module_args, strategy, vrf_names)

    def _query_networks_for_vrfs(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str],
        use_filter: bool,
    ) -> list[dict[str, Any]]:
        """Query the networks endpoint, optionally scoped by VRF filter."""
        return self.dependencies.query_networks_for_vrfs(module_args, strategy, vrf_names, use_filter)

    def _vrf_name_filter(self, vrf_names: list[str]) -> str:
        """Build a URL-safe Lucene filter for VRF names."""
        return vrf_name_filter(vrf_names)

    def _planned_detach_payloads(
        self,
        state: str,
        config: list[dict],
        current: dict[tuple[str, str], dict[str, Any]],
        desired: dict[tuple[str, str], dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Compute detach payloads for deleted/replaced/overridden states."""
        return self.attachments.planned_detach_payloads(state, config, current, desired)

    def _planned_attach_payloads(
        self,
        current: dict[tuple[str, str], dict[str, Any]],
        desired: dict[tuple[str, str], dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Compute attach payloads for missing or changed desired attachments."""
        return self.attachments.planned_attach_payloads(current, desired)

    def _expand_desired_attachments_with_vpc_peers(
        self,
        desired: dict[tuple[str, str], dict[str, Any]],
        attachment_details: Any,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Add vPC peer attachments using existing attachment-query rows."""
        return self.attachments.expand_desired_attachments_with_vpc_peers(desired, attachment_details)

    def _attachment_matches(
        self,
        existing: dict[str, Any],
        desired: dict[str, Any],
    ) -> bool:
        """Return True when existing attachment satisfies desired fields."""
        return self.attachments.attachment_matches(existing, desired)

    def _post_vrf_attachments(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        payloads: list[dict[str, Any]],
        deploy_targets: dict[str, set[str]],
        operation_type: OperationType,
    ) -> dict[str, Any]:
        """Send attach/detach payload and return mergeable API trace."""
        if self.module.check_mode:
            return {
                "changed": True,
                "failed": False,
                "deploy_targets": deploy_targets,
                "payloads": payloads,
                "check_mode_attachment_payloads": payloads,
            }
        return self.attachments.post_vrf_attachments(module_args, strategy, payloads, deploy_targets, operation_type)

    def _record_deploy_target(
        self,
        deploy_targets: dict[str, set[str]],
        vrf_name: str | None,
        switch_id: str | None,
    ) -> None:
        """Record one VRF/switch pair for a later VRF deployment request."""
        self.attachments.record_deploy_target(deploy_targets, vrf_name, switch_id)

    def _build_deploy_payloads(
        self,
        config: list[dict],
        *target_maps: dict[str, set[str]],
    ) -> list[dict[str, Any]]:
        """Build deploy requests from one or more VRF/switch maps."""
        return self.attachments.build_deploy_payloads(config, *target_maps, actions=getattr(self, "config_actions", None))

    def _build_detach_deploy_payloads(self, deploy_targets: dict[str, set[str]]) -> list[dict[str, Any]]:
        """Build resource-filtered deploys for mandatory switch-scoped detach work."""
        return self.attachments.build_detach_deploy_payloads(deploy_targets)

    def _build_pending_vrf_deploy_payloads(
        self,
        result: dict[str, Any],
        config: list[dict],
        module_args: dict,
        strategy: BaseVrfStrategy,
        existing_names: set[str] | None = None,
        actions: ConfigActions | None = None,
    ) -> list[dict[str, Any]]:
        """Build a deploy request for configured VRFs already pending in ND."""
        return self.attachments.build_pending_vrf_deploy_payloads(
            result,
            config,
            module_args,
            strategy,
            existing_names=existing_names,
            actions=actions if actions is not None else getattr(self, "config_actions", None),
        )

    def _build_pending_vrf_deploy_targets(
        self,
        result: dict[str, Any],
        config: list[dict],
        module_args: dict,
        strategy: BaseVrfStrategy,
        existing_names: set[str] | None = None,
        changed_names: set[str] | None = None,
    ) -> dict[str, set[str]]:
        """Collect changed or pending VRF targets before selecting deploy scope."""
        return self.attachments.build_pending_vrf_deploy_targets(
            result, config, module_args, strategy, existing_names, actions=getattr(self, "config_actions", None), changed_names=changed_names
        )

    def _query_current_vrfs(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> list[dict[str, Any]]:
        """Gathered current VRF records for the target fabric."""
        vrfs, _trace = self._query_current_vrfs_with_trace(module_args, strategy)
        return vrfs

    def _query_current_vrfs_with_trace(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Gather current VRF records and return the associated API trace."""
        orchestrator, results = self._new_vrf_orchestrator(module_args, strategy)
        data = orchestrator.query_all()
        if isinstance(data, list):
            vrfs = data
        elif isinstance(data, dict):
            vrfs = data.get("vrfs") or data.get("items") or []
        else:
            vrfs = []
        return vrfs, self._finalize_api_trace(results)

    def _query_current_vrfs_by_names(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str],
    ) -> list[dict[str, Any]]:
        """Gather selected current VRF records for the target fabric."""
        orchestrator, _results = self._new_vrf_orchestrator(module_args, strategy)
        data = orchestrator.query_by_names(vrf_names)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return data.get("vrfs") or data.get("items") or []
        return []

    def _wait_for_vrfs_delete_ready(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        vrf_names: list[str],
    ) -> None:
        """Wait for VRFs with switch-scoped cleanup to become deletable."""
        if self.module.check_mode:
            return
        self.attachments.wait_for_vrfs_delete_ready(module_args, strategy, vrf_names)

    def _deploy_vrf_attachments(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        deploy_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Deploy pending VRF attachment changes once."""
        if self.module.check_mode:
            return {
                "changed": True,
                "failed": False,
                "check_mode_deploy_payloads": [deploy_payload],
            }
        return self.attachments.deploy_vrf_attachments(module_args, strategy, deploy_payload)

    def _deploy_vrf_switches(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        deploy_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Deploy pending fabric configuration to the selected switches."""
        if self.module.check_mode:
            return {"changed": True, "failed": False, "check_mode_deploy_payloads": [deploy_payload]}
        return self.attachments.deploy_vrf_switches(module_args, strategy, deploy_payload)

    def _run_vrf_config_actions(self, module_args: dict, strategy: BaseVrfStrategy, deploy_payload: dict[str, Any]) -> dict[str, Any]:
        """Execute or plan one optional VRF deploy through the shared controller."""
        actions = getattr(self, "config_actions", None) or parse_config_actions(
            params=module_args, raw_args={}, policy=RESOURCE_CONFIG_ACTIONS, state=module_args.get("state")
        )
        resources = tuple(deploy_payload.get("vrfNames") or ())
        switch_ids = tuple(deploy_payload.get("switchIds") or ())
        backend = ResourceConfigActionsBackend(
            "vrfNames",
            lambda payload: self._deploy_vrf_attachments(module_args, strategy, payload),
            switch_deploy=lambda payload: self._deploy_vrf_switches(module_args, strategy, payload),
        )
        result = ConfigActionsController(RESOURCE_CONFIG_ACTIONS, backend).execute(
            actions,
            ConfigActionsContext(
                fabric_names=(strategy.fabric_name,),
                state=module_args.get("state"),
                check_mode=self.module.check_mode,
                switch_ids=switch_ids,
                resources=resources,
            ),
        )
        if result.status == "failed":
            failed = next((step for step in result.actions if step.status == "failed"), None)
            raise RuntimeError(f"VRF config action deploy failed: {failed.error if failed else result.reason}")
        trace: dict[str, Any] = {}
        for step in result.actions:
            if step.status == "completed" and isinstance(step.response, dict):
                trace = dict(step.response)
                break
        trace["config_actions"] = [result.to_result()]
        if result.status == "planned":
            trace.update(changed=True, failed=False, check_mode_deploy_payloads=[deploy_payload])
        return trace

    # ── Child task runner ─────────────────────────────────────────

    def _run_child_task(self, child_task: dict) -> dict[str, Any]:
        """
        Execute a child fabric VRF task via its own orchestrator instance.

        Builds the child strategy from the ``fabric_details`` injected by the
        parent strategy's ``build_child_task_args()``, then runs
        ``_run_state_machine`` with that strategy.  No module re-invocation
        or subprocess is needed — the same state machine path used for
        standalone and parent fabrics is reused here.
        """
        module_args = child_task["module_args"]
        child_strategy = child_task["strategy"]
        trace_start = len(self._workflow_trace)
        try:
            prepared = child_task.get("preflight_state_machine")
            result = (
                self._vrf_state_machine().run_basic(module_args, strategy=child_strategy, prebuilt_sm=prepared)
                if prepared is not None
                else self._run_state_machine(module_args, strategy=child_strategy)
            )
        except Exception as exc:
            self._trace(
                "child_task_error",
                child_fabric=child_task.get("fabric"),
                error=repr(exc),
                exception=type(exc).__name__,
            )
            child_trace = self._workflow_trace[trace_start:]
            return {
                "changed": False,
                "failed": True,
                "msg": str(exc),
                "exception": type(exc).__name__,
                "fabric_type": getattr(child_strategy, "fabric_type", "unknown_child"),
                "proposed": copy.deepcopy(module_args.get("config") or []),
                "workflow_trace": list(child_trace),
            }
        result.setdefault("fabric_type", child_strategy.fabric_type)
        child_trace = self._workflow_trace[trace_start:]
        if child_trace:
            result.setdefault("workflow_trace", list(child_trace))
        return result

    @staticmethod
    def _collect_deferred_deploy_payloads(parent_result: dict[str, Any], child_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Pop and de-duplicate deferred deploy payloads from parent and child results."""
        payloads: list[dict[str, Any]] = []
        for result in [parent_result, *child_results]:
            payloads.extend(result.pop("_deferred_deploy_payloads", []) or [])
            payload = result.pop("_deferred_deploy_payload", None)
            if payload:
                payloads.append(payload)

        unique_payloads: list[dict[str, Any]] = []
        seen: set[str] = set()
        for payload in payloads:
            key = repr(payload)
            if key in seen:
                continue
            seen.add(key)
            unique_payloads.append(payload)
        return unique_payloads

    # ── Result aggregation ────────────────────────────────────────

    def _scoped_fabric_result(
        self,
        result: dict[str, Any],
        fabric: str,
        fabric_type: str,
    ) -> dict[str, Any]:
        """
        Return a parent/child scoped result without dropping state-machine data.

        NDStateMachine already formats standalone results with before/after,
        diff, and API trace fields.  Parent workflows should expose that same
        shape under parent_fabric and each child_fabrics entry.
        """
        scoped = copy.deepcopy(result)
        scoped.pop("child_fabric", None)
        scoped["fabric_name"] = fabric
        scoped["fabric_type"] = fabric_type
        scoped.setdefault("invocation", result.get("invocation"))
        return scoped

    def _build_structured_result(
        self,
        parent_result: dict,
        child_results: list[dict],
        parent_fabric: str,
        fabric_type: str,
        log_type: str,
    ) -> dict[str, Any]:
        """
        Combine parent and child results into a single structured response dict.

        Parent-only (no children processed):
            Augments parent_result with fabric_type and workflow metadata.

        Parent-with-children:
            Returns a comprehensive dict with separate parent_fabric and
            child_fabrics sections, plus aggregated changed / failed status.
        """
        if not child_results:
            parent_result.setdefault("fabric_type", fabric_type)
            parent_result.setdefault(
                "workflow",
                f"{log_type.capitalize()} Parent without Child Fabric Processing",
            )
            return parent_result

        structured: dict[str, Any] = {
            "changed": parent_result.get("changed", False),
            "failed": parent_result.get("failed", False),
            "output_level": parent_result.get("output_level") or self.module.params.get("output_level", "normal"),
            "fabric_type": fabric_type,
            "workflow": f"{log_type.capitalize()} Parent with Child Fabric Processing",
            "parent_fabric": self._scoped_fabric_result(
                parent_result,
                parent_fabric,
                fabric_type,
            ),
            "child_fabrics": [],
        }

        for child_result in child_results:
            child_entry = self._scoped_fabric_result(
                child_result,
                child_result.get("child_fabric"),
                child_result.get("fabric_type", "standalone"),
            )
            structured["child_fabrics"].append(child_entry)

            if child_result.get("changed", False):
                structured["changed"] = True

            if child_result.get("failed", False):
                structured["failed"] = True
                structured["msg"] = f"Child fabric task failed for " f"'{child_result.get('child_fabric')}': " f"{child_result.get('msg', 'Unknown error')}"

        return structured
