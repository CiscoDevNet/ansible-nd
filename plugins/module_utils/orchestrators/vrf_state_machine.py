# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
VRF-specific state machine wrapper.

The generic NDStateMachine owns single-resource CRUD diffing for VRF objects.
This wrapper owns the VRF-specific workflow around that CRUD phase:

  - pre-detach for replaced/overridden/deleted
  - generic VRF state machine execution
  - post-attach for merged/replaced/overridden
  - deploy of pending attachment changes

The ``staged`` state defaults to overridden attachment scope but maps the CRUD
phase to replaced and suppresses deploy. Listed scope preserves attachments on
omitted VRFs.

It deliberately composes the generic NDStateMachine through the workflow
coordinator helpers instead of changing the shared state-machine contract.
"""

# pylint: disable=protected-access

from __future__ import annotations

from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_deploy_targets import RequestedSwitchTargets
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_state import combine_post_attachment_plans
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_vpc_peer_expander import VpcAttachmentIndex
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_config_utils import deploy_enabled_by_vrf
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.base_vrf import (
    BaseVrfStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.staged_state_helpers import (
    crud_module_args,
    prepare_crud_state,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.overlay_deletion_finalizer import (
    OverlayDeletionFinalizer,
)


class VrfStateMachine:
    """
    Execute VRF definition, attachment, and deploy workflows.

    ``coordinator`` is expected to provide the low-level REST, attachment, and
    output helpers. Keeping those helpers injected lets this refactor avoid
    changing endpoint behavior while moving the workflow sequencing into a
    VRF-specific state machine layer.
    """

    def __init__(self, coordinator: Any):
        self.coordinator = coordinator

    def _trace(self, event: str, **details: Any) -> None:
        trace = getattr(self.coordinator, "_trace", None)
        if trace is not None:
            trace(event, **details)

    def _check_mode(self) -> bool:
        """Return True when the owning Ansible module is running in check mode."""
        return bool(getattr(getattr(self.coordinator, "module", None), "check_mode", False))

    def run_basic(self, module_args: dict, strategy: BaseVrfStrategy | None = None, prebuilt_sm: Any = None) -> dict[str, Any]:
        """
        Run only the generic NDStateMachine-backed VRF CRUD/gathered flow.
        """
        state = module_args.get("state", "merged")
        if prebuilt_sm is None:
            sm, original_config, original_state = self.coordinator._new_state_machine(crud_module_args(module_args), strategy)
        else:
            sm = prebuilt_sm
            original_config = self.coordinator.module.params.get("config")
            original_state = self.coordinator.module.params.get("state")
        try:
            prepare_crud_state(sm, state)
            if state != "gathered":
                self.coordinator._preflight_fabric_features(sm, module_args, strategy or self.coordinator.strategy)
                self._trace("manage_state_start", state=state)
                sm.manage_state()
                self._trace("manage_state_end", state=state)

            return self.coordinator._format_state_machine_output(sm)
        finally:
            self.coordinator._restore_state_machine_params(original_config, original_state)

    def run(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy | None = None,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run VRF CRUD plus attachment/deploy side effects.
        """
        active_strategy = strategy or self.coordinator.strategy
        state = module_args.get("state", "merged")

        if active_strategy.is_child or state == "gathered":
            return self.run_basic(module_args, strategy=active_strategy)

        if state == "deleted":
            return self.run_deleted(module_args, active_strategy)

        return self._run_state_machine_aware_with_attachments(module_args, active_strategy, defer_deploy)

    def run_overridden(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run overridden using the state machine's initial current-state query.
        """
        return self._run_state_machine_aware_with_attachments(module_args, strategy, defer_deploy)

    def _run_state_machine_aware_with_attachments(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run write states using the state machine's cached VRF inventory.

        The pre-detach phase must only query attachments for VRFs that already
        exist. First-create ``state=replaced`` tasks can then create the VRF
        before the post-attach phase runs. The ``staged`` state runs CRUD as
        replaced to suppress deletes regardless of attachment scope.
        """
        state = module_args.get("state", "merged")
        config = module_args.get("config") or []
        desired_vrf_names = self.coordinator._configured_vrf_names(config)
        detach_omitted = state == "overridden" or (state == "staged" and module_args.get("staged_attachment_scope") != "listed")

        sm, original_config, original_state = self.coordinator._new_state_machine(module_args, strategy)
        try:
            prepare_crud_state(sm, state)
            desired_attachments = self.coordinator._desired_attachment_map(module_args, strategy)
            requested_attachments = dict(desired_attachments)
            current_vrf_names = self._vrf_names_from_models(sm.existing)
            current_vrf_name_set = set(current_vrf_names)
            desired_vrf_name_set = set(desired_vrf_names)
            current_desired_vrf_names = [vrf_name for vrf_name in desired_vrf_names if vrf_name in current_vrf_name_set]
            if detach_omitted:
                attachment_query_vrf_names = current_vrf_names
            elif state in ("replaced", "staged") or desired_attachments:
                attachment_query_vrf_names = current_desired_vrf_names
            else:
                attachment_query_vrf_names = []
            current_attachment_details = (
                self.coordinator._current_attachment_details_ignore_missing(
                    module_args,
                    strategy,
                    attachment_query_vrf_names,
                )
                if attachment_query_vrf_names
                else []
            )
            current_desired_attachments = self.coordinator._attachment_map_from_details(
                current_attachment_details,
                current_desired_vrf_names,
            )
            manager = self.coordinator.attachments
            peers = VpcAttachmentIndex(current_attachment_details, "vrfName")
            existing_desired = {key: row for key, row in desired_attachments.items() if key[0] in current_vrf_name_set}
            new_desired = {key: row for key, row in desired_attachments.items() if key[0] not in current_vrf_name_set}
            pre_plan = manager.plan_phase(
                module_args,
                strategy,
                "pre",
                existing_desired,
                current_desired_vrf_names,
                current_desired_attachments,
                current_attachment_details,
                peers=peers,
            )
            existing_desired = pre_plan.get("desired", existing_desired)
            current_attachments = manager.attachment_map_after_detach(current_desired_attachments, pre_plan.get("payloads", []))
            post_plan = manager.plan_phase(
                module_args,
                strategy,
                "post",
                existing_desired,
                current_desired_vrf_names,
                current_attachments,
                current_attachment_details,
                peers=peers,
            )
            self.coordinator._preflight_fabric_features(
                sm,
                module_args,
                strategy,
                attachment_names={row["vrfName"] for row in post_plan.get("payloads", [])} | {key[0] for key in new_desired},
            )

            pre_delete_traces: list[dict[str, Any]] = []
            if detach_omitted:
                omitted_vrf_names = [vrf_name for vrf_name in current_vrf_names if vrf_name not in desired_vrf_name_set]
                pre_delete_traces = self._prepare_overridden_deletions(
                    module_args,
                    strategy,
                    omitted_vrf_names,
                    current_attachment_details,
                )

            self._trace("attachment_phase_pre_start", state=state)
            pre_attach = self.coordinator._apply_attachment_phase(
                module_args,
                strategy,
                phase="pre",
                desired=desired_attachments,
                current_vrf_names=current_desired_vrf_names,
                current=current_desired_attachments,
                attachment_details=current_attachment_details,
                plan=pre_plan,
            )
            self._trace("attachment_phase_pre_end", changed=pre_attach.get("changed"), payload_count=len(pre_attach.get("payloads", [])))
            desired_attachments = {**existing_desired, **new_desired}

            self._trace("manage_state_start", state=state)
            sm.manage_state()
            self._trace("manage_state_end", state=state)
            result = self.coordinator._format_state_machine_output(sm)

            self._prepend_traces(result, pre_delete_traces + [pre_attach])

            if result.get("failed", False):
                return result

            post_attachment_details = list(current_attachment_details or [])
            new_current = {}
            new_attachment_details = []
            new_desired_vrf_names = [vrf_name for vrf_name in desired_vrf_names if vrf_name not in current_vrf_name_set]
            if new_desired and not self._check_mode():
                self._trace("attachment_phase_post_new_current_query_start", vrf_names=new_desired_vrf_names)
                new_attachment_details = self.coordinator._current_attachment_details(
                    module_args,
                    strategy,
                    new_desired_vrf_names,
                )
                post_attachment_details.extend(new_attachment_details)
                new_current = self.coordinator._attachment_map_from_details(new_attachment_details, new_desired_vrf_names)
                self._trace(
                    "attachment_phase_post_new_current_query_end",
                    vrf_names=new_desired_vrf_names,
                    attachment_count=len(new_attachment_details or []),
                    current_count=len(current_attachments) + len(new_current),
                )

            if new_desired:
                new_plan = manager.plan_phase(
                    module_args,
                    strategy,
                    "post",
                    new_desired,
                    new_desired_vrf_names,
                    new_current,
                    new_attachment_details,
                )
                post_plan = combine_post_attachment_plans(post_plan, new_plan)
            self._trace("attachment_phase_post_start", state=state)
            post_attach = self.coordinator._apply_attachment_phase(
                module_args,
                strategy,
                phase="post",
                desired=desired_attachments,
                current_vrf_names=desired_vrf_names,
                current={**current_attachments, **new_current},
                attachment_details=post_attachment_details,
                plan=post_plan,
            )
            self._trace("attachment_phase_post_end", changed=post_attach.get("changed"), payload_count=len(post_attach.get("payloads", [])))
            self.coordinator._merge_api_trace(result, post_attach)

            if state == "staged":
                return result

            return self._deploy_after_attachment_changes(
                result,
                config,
                module_args,
                strategy,
                pre_attach,
                post_attach,
                defer_deploy,
                existing_names=current_vrf_name_set if self._check_mode() else None,
                requested_attachments=requested_attachments,
                changed_vrf_names=set(self._vrf_names_from_models(getattr(sm, "sent", ()))),
            )
        finally:
            self.coordinator._restore_state_machine_params(original_config, original_state)

    def _deploy_after_attachment_changes(
        self,
        result: dict[str, Any],
        config: list[dict],
        module_args: dict,
        strategy: BaseVrfStrategy,
        pre_attach: dict[str, Any],
        post_attach: dict[str, Any],
        defer_deploy: bool,
        existing_names: set[str] | None = None,
        requested_attachments: dict[tuple[str, str], dict[str, Any]] | None = None,
        changed_vrf_names: set[str] | None = None,
    ) -> dict[str, Any]:
        """Deploy or defer pending work produced by attachment phases."""
        pre_targets = pre_attach.get("deploy_targets", {})
        post_targets = post_attach.get("deploy_targets", {})
        actions = getattr(self.coordinator, "config_actions", None)
        switch_scope = bool(actions and actions.type == "switch")
        detach_payloads = self.coordinator._build_detach_deploy_payloads(pre_targets) if pre_targets else []
        changed_kwargs = {"changed_names": changed_vrf_names} if changed_vrf_names else {}
        if requested_attachments and switch_scope:
            selection = RequestedSwitchTargets(requested_attachments)

            def pending_targets() -> dict[str, set[str]]:
                return self.coordinator._build_pending_vrf_deploy_targets(result, config, module_args, strategy, existing_names, **changed_kwargs)

            selected_targets = selection.select(post_targets, pending_targets if actions.deploy_requested() else None)
            deploy_payloads = self.coordinator._build_deploy_payloads(config, selected_targets)
        else:
            if not switch_scope and actions and actions.deploy_requested():
                pending_targets = self.coordinator._build_pending_vrf_deploy_targets(result, config, module_args, strategy, existing_names, **changed_kwargs)
                # Detaches have their own mandatory resource-filtered deploy.
                # Do not repeat those switches in the optional resource deploy.
                peer_exclusions = post_attach.get("peer_replay_deploy_exclusions", {})
                pending_targets = {
                    name: set(switch_ids).difference(
                        pre_targets.get(name, ()),
                        # A definition write can independently require deployment on both peers.
                        () if name in (changed_vrf_names or ()) else peer_exclusions.get(name, ()),
                    )
                    for name, switch_ids in pending_targets.items()
                }
                deploy_payloads = self.coordinator._build_deploy_payloads(config, post_targets, pending_targets)
            else:
                deploy_payloads = self.coordinator._build_deploy_payloads(config, post_targets)
                if not deploy_payloads and not detach_payloads:
                    if changed_vrf_names:
                        targets = self.coordinator._build_pending_vrf_deploy_targets(result, config, module_args, strategy, existing_names, **changed_kwargs)
                        deploy_payloads = self.coordinator._build_deploy_payloads(config, targets)
                    else:
                        deploy_payloads = self.coordinator._build_pending_vrf_deploy_payloads(
                            result,
                            config,
                            module_args,
                            strategy,
                            existing_names,
                        )
            self._trace("deploy_payloads_from_result", payload_count=len(deploy_payloads), payloads=deploy_payloads)
            if not deploy_payloads and not detach_payloads and result.get("changed") and actions and actions.deploy_requested():
                # A newly simulated or unattached resource may not yet have a
                # controller status. Report a skipped deploy instead of silence.
                names = changed_vrf_names or self.coordinator._configured_vrf_names(config)
                deploy_enabled = deploy_enabled_by_vrf(config, actions)
                deploy_payloads = self.coordinator._build_deploy_payloads(config, {name: set() for name in names if deploy_enabled.get(name, False)})
        self._trace("deploy_payloads_from_attachments", payload_count=len(deploy_payloads), payloads=deploy_payloads)
        if not deploy_payloads and not detach_payloads:
            return result

        if defer_deploy:
            result["_deferred_deploy_payloads"] = [{"_vrf_detach_cleanup": True, **payload} for payload in detach_payloads] + deploy_payloads
            return result

        if self._check_mode() and detach_payloads:
            self.coordinator._merge_api_trace(result, {"changed": True, "failed": False, "check_mode_deploy_payloads": detach_payloads})
        elif not self._check_mode():
            for detach_payload in detach_payloads:
                self._trace("detach_cleanup_deploy_start", deploy_payload=detach_payload)
                detach_trace = self.coordinator._deploy_vrf_attachments(module_args, strategy, detach_payload)
                self.coordinator._merge_api_trace(result, detach_trace)
                self._trace("detach_cleanup_deploy_end", deploy_payload=detach_payload)
                if result.get("failed", False):
                    return result

        for deploy_payload in deploy_payloads:
            self._trace("deploy_start", deploy_payload=deploy_payload)
            deploy = getattr(self.coordinator, "_run_vrf_config_actions", self.coordinator._deploy_vrf_attachments)
            deploy_trace = deploy(
                module_args,
                strategy,
                deploy_payload,
            )
            self.coordinator._merge_api_trace(result, deploy_trace)
            self._trace("deploy_end", deploy_payload=deploy_payload)
        return result

    def _prepare_overridden_deletions(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        omitted_vrf_names: list[str],
        current_attachment_details: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Detach/deploy omitted VRFs before overridden deletes them."""
        if not omitted_vrf_names:
            return []

        if module_args.get("state") != "staged":
            self.coordinator._ensure_vrfs_have_no_networks(module_args, strategy, omitted_vrf_names)
        omitted_attachment_details = (
            self.coordinator._filter_attachment_details_by_vrf(
                current_attachment_details,
                omitted_vrf_names,
            )
            if current_attachment_details is not None
            else None
        )
        detach_trace = self.coordinator._apply_deleted_attachment_phase(
            module_args,
            strategy,
            omitted_vrf_names,
            attachment_details=omitted_attachment_details,
        )
        if module_args.get("state") == "staged":
            return [detach_trace] if detach_trace else []
        return self._deploy_detach_traces(module_args, strategy, detach_trace)

    def run_deleted(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> dict[str, Any]:
        """
        Detach and deploy current VRF attachments before removing the VRF.
        """
        if module_args.get("deletion_mode", "standard") == "finalize":
            return OverlayDeletionFinalizer(self.coordinator, "vrf").run(module_args, strategy)
        config = module_args.get("config") or []

        if not config:
            return self.delete_all_existing_vrfs(module_args, strategy)

        configured_vrf_names = self.coordinator._configured_vrf_names(config)
        current_vrfs = self.coordinator._query_current_vrfs(module_args, strategy)
        current_vrf_names = set(self._vrf_names_from_records(current_vrfs))
        existing_vrf_names = [vrf_name for vrf_name in configured_vrf_names if vrf_name in current_vrf_names]
        self._trace(
            "delete_existing_vrfs_resolved",
            configured_count=len(configured_vrf_names),
            existing_count=len(existing_vrf_names),
            existing_vrf_names=existing_vrf_names,
        )

        if not existing_vrf_names:
            self._trace("delete_no_existing_vrfs_skip_detach")
            result = self.coordinator._run_state_machine(module_args, strategy=strategy)
            self._trace("delete_manage_state_end", changed=result.get("changed"), failed=result.get("failed"))
            return result

        self._trace("delete_dependency_check_start", vrf_count=len(existing_vrf_names))
        self.coordinator._ensure_vrfs_have_no_networks(
            module_args,
            strategy,
            existing_vrf_names,
        )
        self._trace("delete_dependency_check_end", vrf_count=len(existing_vrf_names))
        self._trace("delete_detach_phase_start", vrf_count=len(existing_vrf_names))
        detach_trace = self.coordinator._apply_deleted_attachment_phase(module_args, strategy, existing_vrf_names)
        self._trace("delete_detach_phase_end", changed=detach_trace.get("changed"), payload_count=len(detach_trace.get("payloads", [])))
        traces = self._deploy_detach_traces(module_args, strategy, detach_trace)

        self._trace("delete_manage_state_start", vrf_count=len(config))
        result = self.coordinator._run_state_machine(module_args, strategy=strategy)
        self._trace("delete_manage_state_end", changed=result.get("changed"), failed=result.get("failed"))
        self._prepend_traces(result, traces)
        return result

    @staticmethod
    def _vrf_names_from_records(vrfs: list[dict[str, Any]]) -> list[str]:
        """Return VRF names from current-state records."""
        names: list[str] = []
        for vrf in vrfs:
            name = vrf.get("vrf_name") or vrf.get("vrfName")
            if name:
                names.append(name)
        return names

    def delete_all_existing_vrfs(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
    ) -> dict[str, Any]:
        """
        Delete all VRFs currently present on the target fabric.
        """
        sm, original_config, original_state = self.coordinator._new_state_machine(module_args, strategy)
        try:
            items_to_delete = list(sm.existing)
            target_vrf_names = [self._vrf_name_from_model(item) for item in items_to_delete]
            traces: list[dict[str, Any]] = []

            if items_to_delete:
                target_args = dict(module_args)
                target_args["config"] = [{"vrf_name": vrf_name} for vrf_name in target_vrf_names]

                self.coordinator._ensure_vrfs_have_no_networks(target_args, strategy, target_vrf_names)
                detach_trace = self.coordinator._apply_deleted_attachment_phase(target_args, strategy, target_vrf_names)
                traces = self._deploy_detach_traces(target_args, strategy, detach_trace)

                sm._delete_items(items_to_delete)  # pylint: disable=protected-access

            result = self.coordinator._format_state_machine_output(sm)
            self._prepend_traces(result, traces)
            return result
        finally:
            self.coordinator._restore_state_machine_params(original_config, original_state)

    def _deploy_detach_traces(
        self,
        module_args: dict,
        strategy: BaseVrfStrategy,
        detach_trace: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Return detach and deploy traces, waiting only for VRFs with cleanup deployments."""
        traces = [detach_trace] if detach_trace else []
        detach_targets = detach_trace.get("deploy_targets", {}) if detach_trace else {}
        deploy_payloads = self.coordinator._build_detach_deploy_payloads(detach_targets) if detach_targets else []
        self._trace("delete_deploy_payloads_built", payload_count=len(deploy_payloads), payloads=deploy_payloads)
        if self._check_mode():
            if deploy_payloads:
                traces.append(
                    {
                        "changed": True,
                        "failed": False,
                        "check_mode_deploy_payloads": deploy_payloads,
                    }
                )
            return traces

        deployed_vrf_names: set[str] = set()
        for deploy_payload in deploy_payloads:
            self._trace("delete_deploy_start", deploy_payload=deploy_payload)
            traces.append(
                self.coordinator._deploy_vrf_attachments(
                    module_args,
                    strategy,
                    deploy_payload,
                )
            )
            deployed_vrf_names.update(deploy_payload["vrfNames"])
            self._trace("delete_deploy_end", deploy_payload=deploy_payload)

        if deployed_vrf_names:
            wait_vrf_names = sorted(deployed_vrf_names)
            self._trace("delete_wait_ready_start", vrf_names=wait_vrf_names)
            self.coordinator._wait_for_vrfs_delete_ready(module_args, strategy, wait_vrf_names)
            self._trace("delete_wait_ready_end", vrf_names=wait_vrf_names)
        return traces

    def _prepend_traces(self, result: dict[str, Any], traces: list[dict[str, Any]]) -> None:
        """Merge traces before the state-machine trace in result order."""
        for trace in reversed(traces):
            if trace:
                self.coordinator._merge_api_trace(result, trace, prepend=True)

    @staticmethod
    def _vrf_name_from_model(item: Any) -> str:
        """Extract the VRF name from a state-machine model instance."""
        vrf_name = getattr(item, "vrf_name", None)
        if vrf_name:
            return vrf_name
        identifier = item.get_identifier_value()
        if isinstance(identifier, tuple):
            return identifier[0]
        return identifier

    def _vrf_names_from_models(self, items: Any) -> list[str]:
        """Return unique VRF names from state-machine model instances."""
        vrf_names: list[str] = []
        seen: set[str] = set()
        for item in items:
            vrf_name = self._vrf_name_from_model(item)
            if vrf_name and vrf_name not in seen:
                vrf_names.append(vrf_name)
                seen.add(vrf_name)
        return vrf_names
