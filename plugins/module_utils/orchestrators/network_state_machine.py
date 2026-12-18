# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Network-specific state machine wrapper.

The generic NDStateMachine owns single-resource CRUD diffing for Network objects.
This wrapper owns the Network-specific workflow around that CRUD phase:

  - pre-detach for replaced/overridden/deleted
  - generic Network state machine execution
  - post-attach for merged/replaced/overridden
  - deploy of pending attachment changes

The ``staged`` state follows overridden attachment handling but maps the CRUD
phase to replaced and suppresses deploy so omitted Networks are detached
without deploy or delete calls.

It deliberately composes the generic NDStateMachine through the workflow
coordinator helpers instead of changing the shared state-machine contract.
"""

# pylint: disable=protected-access

from __future__ import annotations

from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_deploy_targets import RequestedSwitchTargets
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_state import combine_post_attachment_plans
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_vpc_peer_expander import VpcAttachmentIndex
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.base_network import (
    BaseNetworkStrategy,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.overlay_deletion_finalizer import OverlayDeletionFinalizer
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_staging_effects import NetworkStagingEffects
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.staged_state_helpers import (
    crud_module_args,
    prepare_crud_state,
)


class NetworkStateMachine:
    """
    Execute Network definition, attachment, and deploy workflows.

    ``coordinator`` is expected to provide the low-level REST, attachment, and
    output helpers. Keeping those helpers injected lets this refactor avoid
    changing endpoint behavior while moving the workflow sequencing into a
    Network-specific state machine layer.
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

    def run_basic(self, module_args: dict, strategy: BaseNetworkStrategy | None = None, prebuilt_sm: Any = None) -> dict[str, Any]:
        """
        Run only the generic NDStateMachine-backed Network CRUD/gathered flow.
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
        strategy: BaseNetworkStrategy | None = None,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run Network CRUD plus attachment/deploy side effects.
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
        strategy: BaseNetworkStrategy,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run overridden using the state machine's initial current-state query.
        """
        return self._run_state_machine_aware_with_attachments(module_args, strategy, defer_deploy)

    def _run_state_machine_aware_with_attachments(
        self,
        module_args: dict,
        strategy: BaseNetworkStrategy,
        defer_deploy: bool = False,
    ) -> dict[str, Any]:
        """
        Run write states using the state machine's cached Network inventory.

        The pre-detach phase must only query attachments for Networks that
        already exist. First-create ``state=replaced`` tasks can then create
        the Network before the post-attach phase runs. The ``staged`` state
        uses overridden detach scope but runs CRUD as replaced to suppress
        deletes.
        """
        state = module_args.get("state", "merged")
        config = [dict(network) for network in module_args.get("config") or []]
        original_digest = getattr(self.coordinator, "_network_staging_request_sha256", None)
        effects = (
            NetworkStagingEffects(module_args, strategy, self._check_mode(), original_digest if isinstance(original_digest, str) else None)
            if state == "staged"
            else None
        )
        if effects is not None:
            self.coordinator._network_staging_effects = effects
        desired_attachments = self.coordinator._desired_attachment_map(module_args, strategy)
        requested_attachments = dict(desired_attachments)
        desired_network_names = self.coordinator._configured_network_names(config)

        sm, original_config, original_state = self.coordinator._new_state_machine(module_args, strategy)
        try:
            prepare_crud_state(sm, state)
            current_network_names = self._network_names_from_models(sm.existing)
            current_network_name_set = set(current_network_names)
            desired_network_name_set = set(desired_network_names)
            current_desired_network_names = [network_name for network_name in desired_network_names if network_name in current_network_name_set]
            detach_omitted = state == "overridden" or (state == "staged" and module_args.get("staged_attachment_scope") != "listed")
            if detach_omitted:
                attachment_query_network_names = current_network_names
            elif state in ("replaced", "staged") or desired_attachments:
                attachment_query_network_names = current_desired_network_names
            else:
                attachment_query_network_names = []
            current_attachment_details = (
                self.coordinator._current_attachment_details_ignore_missing(
                    module_args,
                    strategy,
                    attachment_query_network_names,
                )
                if attachment_query_network_names
                else []
            )
            current_desired_attachments = self.coordinator._attachment_map_from_details(
                current_attachment_details,
                current_desired_network_names,
            )
            manager = self.coordinator.attachments
            peers = VpcAttachmentIndex(current_attachment_details, "networkName")
            existing_desired = {key: row for key, row in desired_attachments.items() if key[0] in current_network_name_set}
            new_desired = {key: row for key, row in desired_attachments.items() if key[0] not in current_network_name_set}
            manager.validate_existing_vpc_vlan_changes(current_desired_attachments, existing_desired, peers)
            pre_plan = manager.plan_phase(
                module_args,
                strategy,
                "pre",
                existing_desired,
                current_desired_network_names,
                current_desired_attachments,
                current_attachment_details,
                peers=peers,
            )
            existing_desired = pre_plan.get("desired", existing_desired)
            current_attachments = manager.attachment_map_after_detach(current_desired_attachments, pre_plan.get("payloads", []), peers)
            post_plan = manager.plan_phase(
                module_args,
                strategy,
                "post",
                existing_desired,
                current_desired_network_names,
                current_attachments,
                current_attachment_details,
                peers=peers,
            )
            self.coordinator._preflight_fabric_features(
                sm,
                module_args,
                strategy,
                attachment_names={row["networkName"] for row in post_plan.get("payloads", [])} | {key[0] for key in new_desired},
            )
            manager.validate_planned_attachments(module_args, strategy, post_plan.get("payloads", []))

            pre_delete_traces: list[dict[str, Any]] = []
            if detach_omitted:
                omitted_network_names = [network_name for network_name in current_network_names if network_name not in desired_network_name_set]
                pre_delete_traces = self._prepare_overridden_deletions(
                    module_args,
                    strategy,
                    omitted_network_names,
                    current_attachment_details,
                )

            self._trace("attachment_phase_pre_start", state=state)
            pre_attach = self.coordinator._apply_attachment_phase(
                module_args,
                strategy,
                phase="pre",
                desired=desired_attachments,
                current_network_names=current_desired_network_names,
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
                if effects is not None:
                    result["network_staging_effects"] = effects.finish(result, sm, current_attachment_details, desired_attachments, [])
                return result

            post_attachment_details = list(current_attachment_details or [])
            new_current = {}
            new_attachment_details = []
            new_desired_network_names = [network_name for network_name in desired_network_names if network_name not in current_network_name_set]
            if new_desired and not self._check_mode():
                self._trace("attachment_phase_post_new_current_query_start", network_names=new_desired_network_names)
                new_attachment_details = self.coordinator._current_attachment_details(
                    module_args,
                    strategy,
                    new_desired_network_names,
                )
                post_attachment_details.extend(new_attachment_details)
                new_current = self.coordinator._attachment_map_from_details(new_attachment_details, new_desired_network_names)
                self._trace(
                    "attachment_phase_post_new_current_query_end",
                    network_names=new_desired_network_names,
                    attachment_count=len(new_attachment_details or []),
                    current_count=len(current_attachments) + len(new_current),
                )

            if new_desired:
                new_plan = manager.plan_phase(
                    module_args,
                    strategy,
                    "post",
                    new_desired,
                    new_desired_network_names,
                    new_current,
                    new_attachment_details,
                )
                if not self._check_mode():
                    manager.validate_planned_attachments(module_args, strategy, new_plan.get("payloads", []))
                post_plan = combine_post_attachment_plans(post_plan, new_plan)
            post_plan["interfaces_validated"] = True
            self._trace("attachment_phase_post_start", state=state)
            post_attach = self.coordinator._apply_attachment_phase(
                module_args,
                strategy,
                phase="post",
                desired=desired_attachments,
                current_network_names=desired_network_names,
                current={**current_attachments, **new_current},
                attachment_details=post_attachment_details,
                plan=post_plan,
            )
            self._trace("attachment_phase_post_end", changed=post_attach.get("changed"), payload_count=len(post_attach.get("payloads", [])))
            self.coordinator._merge_api_trace(result, post_attach)

            if state == "staged":
                result["network_staging_effects"] = effects.finish(result, sm, current_attachment_details, desired_attachments, post_attachment_details)
                return result

            return self._deploy_after_attachment_changes(
                result,
                config,
                module_args,
                strategy,
                pre_attach,
                post_attach,
                defer_deploy,
                existing_names=current_network_name_set,
                requested_attachments=requested_attachments,
                changed_network_names=set(self._network_names_from_models(getattr(sm, "sent", None) or [])),
            )
        finally:
            self.coordinator._restore_state_machine_params(original_config, original_state)

    def _deploy_after_attachment_changes(
        self,
        result: dict[str, Any],
        config: list[dict],
        module_args: dict,
        strategy: BaseNetworkStrategy,
        pre_attach: dict[str, Any],
        post_attach: dict[str, Any],
        defer_deploy: bool,
        existing_names: set[str] | None = None,
        requested_attachments: dict[tuple[str, str], dict[str, Any]] | None = None,
        changed_network_names: set[str] | None = None,
    ) -> dict[str, Any]:
        """
        Deploy or defer pending work produced by attachment phases.

        ## Raises

        ### ValueError

        - If an attachment removal has no affected switch ID for undeploy.
        """
        detach_targets = pre_attach.get("deploy_targets", {})
        detach_payloads = self.coordinator._build_delete_deploy_payloads(detach_targets) if detach_targets else []
        if detach_targets and not detach_payloads:
            raise ValueError("Cannot deploy Network attachment removals without affected switch IDs.")
        post_targets = post_attach.get("deploy_targets", {})
        actions = getattr(self.coordinator, "config_actions", None)
        if requested_attachments and actions and actions.type == "switch":
            selection = RequestedSwitchTargets(requested_attachments)

            def pending_targets() -> dict[str, set[str]]:
                pending_result = result
                if self._should_query_pending_networks(result, config):
                    self._trace("deploy_pending_query_start")
                    current_networks, query_trace = self.coordinator._query_current_networks_with_trace(module_args, strategy)
                    self.coordinator._merge_api_trace(result, query_trace)
                    pending_result = {"after": current_networks}
                if changed_network_names:
                    return self.coordinator._build_pending_network_deploy_targets(
                        pending_result, config, module_args, strategy, existing_names, changed_names=changed_network_names
                    )
                return self.coordinator._build_pending_network_deploy_targets(pending_result, config, module_args, strategy, existing_names)

            find_pending = actions.deploy_requested()
            selected_targets = selection.select(post_targets, pending_targets if find_pending else None)
            deploy_payloads = self.coordinator._build_deploy_payloads(config, {}, selected_targets)
        elif actions and actions.type in ("resource", "switch"):
            pending_result = result
            if self._should_query_pending_networks(result, config):
                self._trace("deploy_pending_query_start")
                current_networks, query_trace = self.coordinator._query_current_networks_with_trace(module_args, strategy)
                self.coordinator._merge_api_trace(result, query_trace)
                pending_result = {"after": current_networks}
            if changed_network_names:
                pending = self.coordinator._build_pending_network_deploy_targets(
                    pending_result, config, module_args, strategy, existing_names, changed_names=changed_network_names
                )
            else:
                pending = self.coordinator._build_pending_network_deploy_targets(pending_result, config, module_args, strategy, existing_names)
            if actions.type == "resource":
                # Detaches have a mandatory resource-scoped deploy already;
                # only independently pending switches need an optional one.
                pending = {name: set(ids).difference(detach_targets.get(name, set())) for name, ids in pending.items()}
            # New resources with no attachments still need a no_targets action,
            # including when check mode has no controller status for them yet.
            if changed_network_names is None and result.get("changed") and existing_names is not None:
                for name in set(self.coordinator._configured_network_names(config)) - existing_names:
                    pending.setdefault(name, set())
            deploy_payloads = self.coordinator._build_deploy_payloads(config, post_targets, pending)
        else:
            deploy_payloads = self.coordinator._build_deploy_payloads(config, {}, post_targets)
            if not deploy_payloads and not detach_targets:
                deploy_payloads = self.coordinator._build_pending_network_deploy_payloads(
                    result,
                    config,
                    module_args,
                    strategy,
                    existing_names,
                )
                self._trace("deploy_payloads_from_result", payload_count=len(deploy_payloads), payloads=deploy_payloads)
            if not deploy_payloads and not detach_targets and self._should_query_pending_networks(result, config):
                self._trace("deploy_pending_query_start")
                current_networks, query_trace = self.coordinator._query_current_networks_with_trace(module_args, strategy)
                self.coordinator._merge_api_trace(result, query_trace)
                deploy_payloads = self.coordinator._build_pending_network_deploy_payloads(
                    {"after": current_networks},
                    config,
                    module_args,
                    strategy,
                    existing_names,
                )
                self._trace("deploy_pending_query_end", current_count=len(current_networks), payload_count=len(deploy_payloads), payloads=deploy_payloads)
        self._trace("deploy_payloads_from_attachments", payload_count=len(deploy_payloads), payloads=deploy_payloads)
        if not deploy_payloads and not detach_payloads:
            return result

        if defer_deploy:
            result["_deferred_deploy_payloads"] = [{"_undeploy": True, **payload} for payload in detach_payloads] + deploy_payloads
            return result

        if self._check_mode() and detach_payloads:
            self.coordinator._merge_api_trace(
                result,
                {"changed": True, "failed": False, "check_mode_deploy_payloads": detach_payloads},
            )
        elif not self._check_mode():
            for deploy_payload in detach_payloads:
                self._trace("undeploy_start", deploy_payload=deploy_payload)
                deploy_trace = self.coordinator._deploy_network_attachments(module_args, strategy, deploy_payload, undeploy=True)
                self.coordinator._merge_api_trace(result, deploy_trace)
                self._trace("undeploy_end", deploy_payload=deploy_payload)

        for deploy_payload in deploy_payloads:
            self._trace("deploy_start", deploy_payload=deploy_payload)
            deploy = getattr(self.coordinator, "_run_network_config_actions", self.coordinator._deploy_network_attachments)
            deploy_trace = deploy(
                module_args,
                strategy,
                deploy_payload,
            )
            self.coordinator._merge_api_trace(result, deploy_trace)
            self._trace("deploy_end", deploy_payload=deploy_payload)
        return result

    def _should_query_pending_networks(self, result: dict[str, Any], config: list[dict]) -> bool:
        """
        Return True when the current result is not enough to prove there is no
        pending deploy work for deploy-enabled Networks.
        """
        deploy_enabled = self.coordinator._deploy_enabled_by_network(config)
        network_names = self.coordinator._configured_network_names(config)
        deploy_enabled_names = {network_name for network_name in network_names if deploy_enabled.get(network_name, True)}
        if not deploy_enabled_names:
            return False

        after = result.get("after") or []
        if not after:
            return True

        after_names = {network.get("network_name") or network.get("networkName") for network in after if isinstance(network, dict)}
        return not deploy_enabled_names.issubset(after_names)

    def _prepare_overridden_deletions(
        self,
        module_args: dict,
        strategy: BaseNetworkStrategy,
        omitted_network_names: list[str],
        current_attachment_details: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Detach/deploy omitted Networks before overridden deletes them."""
        if not omitted_network_names:
            return []

        if module_args.get("state") != "staged":
            self.coordinator._ensure_networks_have_no_networks(module_args, strategy, omitted_network_names)
        omitted_attachment_details = (
            self.coordinator._filter_attachment_details_by_network(
                current_attachment_details,
                omitted_network_names,
            )
            if current_attachment_details is not None
            else None
        )
        detach_trace = self.coordinator._apply_deleted_attachment_phase(
            module_args,
            strategy,
            omitted_network_names,
            attachment_details=omitted_attachment_details,
        )
        if module_args.get("state") == "staged":
            return [detach_trace] if detach_trace else []
        return self._deploy_detach_traces(module_args, strategy, detach_trace)

    def run_deleted(
        self,
        module_args: dict,
        strategy: BaseNetworkStrategy,
    ) -> dict[str, Any]:
        """
        Detach and deploy current Network attachments before removing the Network.
        """
        if module_args.get("deletion_mode", "standard") == "finalize":
            return OverlayDeletionFinalizer(self.coordinator, "network").run(module_args, strategy)
        config = module_args.get("config") or []

        if not config:
            return self.delete_all_existing_networks(module_args, strategy)

        requested_network_names = self.coordinator._configured_network_names(config)
        current_networks = self.coordinator._query_current_networks(module_args, strategy)
        current_network_names = {network.get("networkName") or network.get("network_name") for network in current_networks}
        target_network_names = [network_name for network_name in requested_network_names if network_name in current_network_names]
        self._trace(
            "delete_existing_networks_resolved",
            configured_count=len(requested_network_names),
            existing_count=len(target_network_names),
            existing_network_names=target_network_names,
        )

        if not target_network_names:
            self._trace("delete_no_existing_networks_skip_detach")
            result = self.coordinator._run_state_machine(module_args, strategy=strategy)
            self._trace("delete_manage_state_end", changed=result.get("changed"), failed=result.get("failed"))
            return result

        self._trace("delete_dependency_check_start", network_count=len(target_network_names))
        self.coordinator._ensure_networks_have_no_networks(
            module_args,
            strategy,
            target_network_names,
        )
        self._trace("delete_dependency_check_end", network_count=len(target_network_names))
        self._trace("delete_detach_phase_start", network_count=len(target_network_names))
        detach_trace = self.coordinator._apply_deleted_attachment_phase(module_args, strategy, target_network_names)
        self._trace("delete_detach_phase_end", changed=detach_trace.get("changed"), payload_count=len(detach_trace.get("payloads", [])))
        traces = self._deploy_detach_traces(module_args, strategy, detach_trace)

        self._trace("delete_manage_state_start", network_count=len(config))
        result = self.coordinator._run_state_machine(module_args, strategy=strategy)
        self._trace("delete_manage_state_end", changed=result.get("changed"), failed=result.get("failed"))
        self._prepend_traces(result, traces)
        return result

    def delete_all_existing_networks(
        self,
        module_args: dict,
        strategy: BaseNetworkStrategy,
    ) -> dict[str, Any]:
        """
        Delete all Networks currently present on the target fabric.
        """
        sm, original_config, original_state = self.coordinator._new_state_machine(module_args, strategy)
        try:
            items_to_delete = list(sm.existing)
            target_network_names = [self._network_name_from_model(item) for item in items_to_delete]
            traces: list[dict[str, Any]] = []

            if items_to_delete:
                target_args = dict(module_args)
                target_args["config"] = [{"network_name": network_name} for network_name in target_network_names]

                self._trace("delete_dependency_check_start", network_count=len(target_network_names))
                self.coordinator._ensure_networks_have_no_networks(target_args, strategy, target_network_names)
                self._trace("delete_dependency_check_end", network_count=len(target_network_names))
                self._trace("delete_detach_phase_start", network_count=len(target_network_names))
                detach_trace = self.coordinator._apply_deleted_attachment_phase(target_args, strategy, target_network_names)
                self._trace("delete_detach_phase_end", changed=detach_trace.get("changed"), payload_count=len(detach_trace.get("payloads", [])))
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
        strategy: BaseNetworkStrategy,
        detach_trace: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Return detach and deploy traces, waiting only for Networks with cleanup deployments."""
        traces = [detach_trace] if detach_trace else []
        delete_deploy_targets: dict[str, set[str]] = {}
        for network_name, switch_ids in (detach_trace.get("deploy_targets", {}) if detach_trace else {}).items():
            delete_deploy_targets.setdefault(network_name, set()).update(switch_ids or set())

        deploy_payloads = self.coordinator._build_delete_deploy_payloads(delete_deploy_targets)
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

        deployed_network_names: set[str] = set()
        for deploy_payload in deploy_payloads:
            self._trace("delete_deploy_start", deploy_payload=deploy_payload)
            traces.append(
                self.coordinator._deploy_network_attachments(
                    module_args,
                    strategy,
                    deploy_payload,
                    undeploy=True,
                )
            )
            deployed_network_names.update(deploy_payload["networkNames"])
            self._trace("delete_deploy_end", deploy_payload=deploy_payload)

        if deployed_network_names:
            target_network_names = sorted(deployed_network_names)
            self._trace("delete_wait_ready_start", network_names=target_network_names)
            self.coordinator._wait_for_networks_delete_ready(module_args, strategy, target_network_names)
            self._trace("delete_wait_ready_end", network_names=target_network_names)
        return traces

    def _prepend_traces(self, result: dict[str, Any], traces: list[dict[str, Any]]) -> None:
        """Merge traces before the state-machine trace in result order."""
        for trace in reversed(traces):
            if trace:
                self.coordinator._merge_api_trace(result, trace, prepend=True)

    @staticmethod
    def _network_name_from_model(item: Any) -> str:
        """Extract the Network name from a state-machine model instance."""
        network_name = getattr(item, "network_name", None)
        if network_name:
            return network_name
        identifier = item.get_identifier_value()
        if isinstance(identifier, tuple):
            return identifier[0]
        return identifier

    def _network_names_from_models(self, items: Any) -> list[str]:
        """Return unique Network names from state-machine model instances."""
        network_names: list[str] = []
        seen: set[str] = set()
        for item in items:
            network_name = self._network_name_from_model(item)
            if network_name and network_name not in seen:
                network_names.append(network_name)
                seen.add(network_name)
        return network_names
