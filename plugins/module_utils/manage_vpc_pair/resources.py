# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Sivakami Sivaraman sivakasi@cisco.com
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import json
import time
from typing import Any, Callable

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import (
    NDStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import (
    NDConfigCollection,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_vpc_pair import (
    VpcPairOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.exceptions import (
    VpcPairResourceError,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.common import (
    _normalize_pair_identity_for_compare,
    get_config_actions,
    get_verify_iterations,
    get_verify_settings,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.actions import (
    strip_inherited_details_for_blocked_fabric,
    validate_proposed_details_support,
    validate_proposed_fabric_peering_support,
    warn_if_virtual_peer_link_ignored,
)
from ansible_collections.cisco.nd.plugins.module_utils.utils import issubset

"""
State-machine resource service for nd_manage_vpc_pair.

Note:
- This file does not define endpoint paths directly.
- Runtime endpoint path usage is centralized in `runtime_endpoints.py`.
"""


RunStateHandler = Callable[[Any], dict[str, Any]]
DeployHandler = Callable[[Any, str, dict[str, Any]], dict[str, Any]]
NeedsDeployHandler = Callable[[dict[str, Any], Any], bool]

POST_APPLY_REFRESH_RETRY_DELAY_SECONDS = 1


class VpcPairStateMachine(NDStateMachine):
    """NDStateMachine adapter with state handling for nd_manage_vpc_pair."""

    def __init__(self, module: AnsibleModule) -> None:
        """
        Initialize VpcPairStateMachine.

        Creates the underlying NDStateMachine with VpcPairOrchestrator, binds
        the state machine back to the orchestrator, and initializes log/result
        containers.

        Args:
            module: AnsibleModule instance with validated params
        """
        self.fabric_type: str | None = None
        self.fabric_peering_support: dict[str, dict[str, Any] | None] = {}
        super().__init__(module=module, model_orchestrator=VpcPairOrchestrator)
        self.model_orchestrator.bind_state_machine(self)

        self.current_identifier = None
        self.existing_config: dict[str, Any] = {}
        self.proposed_config: dict[str, Any] = {}
        self.logs: list[dict[str, Any]] = []
        self.result: dict[str, Any] = {}

    def format_log(
        self,
        identifier: Any,
        status: str,
        before_data: Any | None = None,
        after_data: Any | None = None,
        sent_payload_data: Any | None = None,
    ) -> None:
        """
        Collect operation log entries expected by nd_manage_vpc_pair flows.

        Args:
            identifier: Pair identifier tuple (switch_id, peer_switch_id)
            status: Operation status (created, updated, deleted, no_change)
            before_data: Optional before-state dict for the pair
            after_data: Optional after-state dict for the pair
            sent_payload_data: Optional API payload that was sent
        """
        log_entry: dict[str, Any] = {"identifier": identifier, "status": status}
        if before_data is not None:
            log_entry["before"] = before_data
        if after_data is not None:
            log_entry["after"] = after_data
        if sent_payload_data is not None:
            log_entry["sent_payload"] = sent_payload_data
        self.logs.append(log_entry)

    def add_logs_and_outputs(self) -> None:
        """
        Build final result payload compatible with nd_manage_vpc_pair runtime.

        Walks the operation log to build before, after, current, diff,
        created, deleted, and updated. The service refreshes controller
        state after configuration actions finish.
        """
        self.output.assign(
            after=getattr(self, "existing", None),
            before=getattr(self, "before", None),
            proposed=getattr(self, "proposed", None),
            logs=self.logs,
        )

        formatted = self.output.format()
        if "current" not in formatted:
            if self.module.params.get("state") == "gathered":
                # Shared gathered output leaves ``after`` empty and prunes keys
                # against playbook names (peer1/peer2_switch_id), dropping the
                # runtime aliases switch_id/peer_switch_id. Preserve those IDs
                # from the validated collection for the vPC runner and validator.
                formatted["current"] = self.existing.to_ansible_config()
            else:
                formatted["current"] = formatted.get("after", [])
        formatted.setdefault("response", [])
        formatted.setdefault("result", [])
        class_diff = self._build_class_diff()
        changed_by_class_diff = bool(class_diff["created"] or class_diff["deleted"] or class_diff["updated"])
        formatted["changed"] = bool(formatted.get("changed")) or changed_by_class_diff
        formatted["created"] = class_diff["created"]
        formatted["deleted"] = class_diff["deleted"]
        formatted["updated"] = class_diff["updated"]
        formatted["class_diff"] = class_diff

        if self.logs and "logs" not in formatted:
            formatted["logs"] = self.logs
        self.result = formatted

    def _refresh_after_state(self, *, changed: bool, for_deploy: bool = False) -> NDConfigCollection | None:
        """
        Optionally refresh the final "after" state from controller query.

        Enabled by default for write states to better reflect live controller
        state when verify.enabled=true.

        Skipped when:
        - State is gathered (read-only)
        - Running in check mode
        - verify.enabled is False
        """
        state = self.module.params.get("state")
        if self.module.check_mode or not changed or state not in ("merged", "replaced", "overridden", "deleted"):
            return None
        if not get_verify_settings(self.module)["enabled"]:
            return None

        verify_attempts = get_verify_iterations(self.module)
        refresh_errors: list[str] = []
        refresh_delete_targets = state == "deleted" and for_deploy
        for attempt in range(1, verify_attempts + 1):
            if refresh_delete_targets:
                self.module.params["_post_apply_refresh"] = True
            try:
                if state == "deleted" and not for_deploy:
                    response_data = self.model_orchestrator.query_all(verify_post_delete=True)
                else:
                    response_data = self.model_orchestrator.query_all()
                return NDConfigCollection.from_api_response(
                    response_data=response_data,
                    model_class=self.model_class,
                )
            except Exception as exc:
                refresh_errors.append(str(exc))
                if attempt < verify_attempts:
                    self.module.warn("Post-apply refresh attempt " f"{attempt}/{verify_attempts} failed: {exc}. " "Retrying...")
                    time.sleep(POST_APPLY_REFRESH_RETRY_DELAY_SECONDS)
                    continue

                raise VpcPairResourceError(
                    msg=(
                        "Failed to refresh vPC switch deployment targets after write operation."
                        if for_deploy
                        else "Failed to refresh final after-state from controller query after write operation."
                    ),
                    attempts=verify_attempts,
                    retry_delay_seconds=POST_APPLY_REFRESH_RETRY_DELAY_SECONDS,
                    refresh_errors=refresh_errors,
                    changed=changed,
                    **({} if for_deploy else {"verification_failed": True}),
                )
            finally:
                if refresh_delete_targets:
                    self.module.params.pop("_post_apply_refresh", None)

    @staticmethod
    def _identifier_to_key(identifier: Any) -> str:
        """
        Build a stable key for de-duplicating identifiers in class diff output.

        Args:
            identifier: Pair identifier (tuple, string, or any serializable value)

        Returns:
            JSON string representation of the identifier for use as dict key.
        """
        try:
            return json.dumps(identifier, sort_keys=True, default=str)
        except Exception:
            return str(identifier)

    @staticmethod
    def _extract_changed_properties(log_entry: dict[str, Any]) -> list[str]:
        """
        Best-effort changed-property extraction for update operations.

        Args:
            log_entry: Single log entry dict with before/after/sent_payload keys

        Returns:
            Sorted list of property names that changed between before and after.
            Falls back to sent_payload keys if before/after comparison yields nothing.
        """
        before = log_entry.get("before")
        after = log_entry.get("after")
        sent_payload = log_entry.get("sent_payload")

        changed = []
        if isinstance(before, dict) and isinstance(after, dict):
            all_keys = set(before.keys()) | set(after.keys())
            changed = [key for key in all_keys if before.get(key) != after.get(key)]

        if not changed and isinstance(sent_payload, dict):
            changed = list(sent_payload.keys())

        return sorted(set(changed))

    def _build_class_diff(self) -> dict[str, list[Any]]:
        """
        Build class-level diff with created/deleted/updated entries.

        Walks all log entries, deduplicates by identifier key, and sorts each
        into created/deleted/updated buckets based on operation status.

        Returns:
            Dict with 'created', 'deleted', 'updated' lists of identifiers.
        """
        created: list[Any] = []
        deleted: list[Any] = []
        updated: list[dict[str, Any]] = []

        created_seen = set()
        deleted_seen = set()
        updated_map: dict[str, dict[str, Any]] = {}

        for log_entry in self.logs:
            status = log_entry.get("status")
            identifier = log_entry.get("identifier")
            key = self._identifier_to_key(identifier)

            if status == "created":
                if key not in created_seen:
                    created_seen.add(key)
                    created.append(identifier)
            elif status == "deleted":
                if key not in deleted_seen:
                    deleted_seen.add(key)
                    deleted.append(identifier)
            elif status == "updated":
                changed_props = self._extract_changed_properties(log_entry)
                entry = updated_map.get(key)
                if entry is None:
                    entry = {"identifier": identifier}
                    if changed_props:
                        entry["changed_properties"] = changed_props
                    updated_map[key] = entry
                elif changed_props:
                    merged = set(entry.get("changed_properties", [])) | set(changed_props)
                    entry["changed_properties"] = sorted(merged)

        updated.extend(updated_map.values())
        return {"created": created, "deleted": deleted, "updated": updated}

    def manage_state(
        self,
        state: str,
        new_configs: list[dict[str, Any]],
        unwanted_keys: list[Any] | None = None,
        override_exceptions: list[Any] | None = None,
    ) -> None:
        """
        Execute state reconciliation for the given state and config items.

        Builds proposed and previous NDConfigCollection objects, then dispatches
        to create/update or delete handlers based on state.

        Args:
            state: Desired state (merged, replaced, overridden, deleted)
            new_configs: List of config dicts from playbook
            unwanted_keys: Optional keys to exclude from diff comparison
            override_exceptions: Optional identifiers to skip during override deletions

        Raises:
            VpcPairResourceError: On validation or processing failures
        """
        unwanted_keys = unwanted_keys or []
        override_exceptions = override_exceptions or []

        self.state = state
        if hasattr(self, "params") and isinstance(getattr(self, "params"), dict):
            self.params["state"] = state
        else:
            self.module.params["state"] = state
        self.ansible_config = new_configs or []

        try:
            self.proposed = NDConfigCollection.from_ansible_config(
                data=self.ansible_config,
                model_class=self.model_class,
            )
            self.previous = self.existing.copy()
        except Exception as e:
            if isinstance(e, VpcPairResourceError):
                raise
            error_details = {"error": str(e)}
            if hasattr(e, "errors"):
                error_details["validation_errors"] = e.errors()
            raise VpcPairResourceError(
                msg=f"Failed to prepare configurations: {e}",
                **error_details,
            )

        if state in ["merged", "replaced", "overridden"]:
            self._manage_create_update_state(state, unwanted_keys)
            if state == "overridden":
                self._manage_vpc_override_deletions(override_exceptions)
        elif state == "deleted":
            self._manage_delete_state()
        else:
            raise VpcPairResourceError(msg=f"Invalid state: {state}")

    def _manage_create_update_state(self, state: str, unwanted_keys: list[Any]) -> None:
        """
        Process proposed config items for create or update operations.

        Loops over each proposed config item, diffs against existing state.
        Creates new pairs, updates changed pairs, and skips unchanged pairs.

        Args:
            state: Current state (merged, replaced, overridden)
            unwanted_keys: Keys to exclude from diff comparison

        Raises:
            VpcPairResourceError: If create/update fails for an item
        """
        for proposed_item in self.proposed:
            identifier = proposed_item.get_identifier_value()
            try:
                self.current_identifier = identifier

                # Preflight: validate vpc_pair_details against fabric support
                # using only the fields the user explicitly supplied, before the
                # diff/no_diff decision so idempotent requests (values already
                # matching controller state) are validated too.
                validate_proposed_details_support(self, proposed_item)
                # Same raw-intent preflight for use_virtual_peer_link: warn on
                # unsupported fabric peering in check mode and on no-diff runs too.
                validate_proposed_fabric_peering_support(self, proposed_item)

                existing_item = self.existing.get(identifier)
                self.existing_config = existing_item.model_dump(by_alias=True, exclude_none=True) if existing_item else {}

                if not existing_item:
                    diff_status = "new"
                else:
                    existing_diff = existing_item.to_diff_dict()
                    proposed_diff = proposed_item.to_diff_dict(exclude_unset=(state == "merged"))
                    proposed_diff, existing_diff = _normalize_pair_identity_for_compare(proposed_diff, existing_diff)

                    if unwanted_keys:
                        for key in unwanted_keys:
                            existing_diff.pop(key, None)
                            proposed_diff.pop(key, None)

                    diff_status = "no_diff" if issubset(proposed_diff, existing_diff) else "changed"

                if diff_status == "no_diff":
                    self.format_log(
                        identifier=identifier,
                        status="no_change",
                        after_data=self.existing_config,
                    )
                    continue

                if state == "merged" and existing_item:
                    final_item = self.existing.merge(proposed_item)
                else:
                    if existing_item:
                        self.existing.replace(proposed_item)
                    else:
                        self.existing.add(proposed_item)
                    final_item = proposed_item

                self.proposed_config = final_item.to_payload()

                # On blocked iBGP/eBGP VXLAN fabrics, drop any vpc_pair_details
                # inherited from existing controller state via merge() so an
                # unsupported field is never sent back to Nexus Dashboard.
                strip_inherited_details_for_blocked_fabric(self, proposed_item)

                if diff_status == "changed":
                    response = self.model_orchestrator.update(final_item)
                    operation_status = "updated"
                else:
                    response = self.model_orchestrator.create(final_item)
                    operation_status = "created"

                # TODO(4.2.1) TBD: Report, from controller evidence, when ND accepted
                # the pair but silently dropped an explicitly requested virtual peer link.
                warn_if_virtual_peer_link_ignored(self, proposed_item)

                self.sent.add(final_item)
                if not self.module.check_mode:
                    sent_payload = self.proposed_config
                else:
                    sent_payload = None

                self.format_log(
                    identifier=identifier,
                    status=operation_status,
                    after_data=(response if not self.module.check_mode else final_item.model_dump(by_alias=True, exclude_none=True)),
                    sent_payload_data=sent_payload,
                )
            except VpcPairResourceError as e:
                # Preserve detailed context from vPC handlers instead of losing
                # it in generic state-machine wrapping layers.
                error_msg = f"Failed to process {identifier}: {e.msg}"
                self.format_log(
                    identifier=identifier,
                    status="no_change",
                    after_data=self.existing_config,
                )
                if not self.module.params.get("ignore_errors", False):
                    error_details = dict(getattr(e, "details", {}) or {})
                    error_details.setdefault("identifier", str(identifier))
                    error_details.setdefault("error", str(e))
                    raise VpcPairResourceError(msg=error_msg, **error_details)
            except Exception as e:
                error_msg = f"Failed to process {identifier}: {e}"
                self.format_log(
                    identifier=identifier,
                    status="no_change",
                    after_data=self.existing_config,
                )
                if not self.module.params.get("ignore_errors", False):
                    raise VpcPairResourceError(
                        msg=error_msg,
                        identifier=str(identifier),
                        error=str(e),
                    )

    def _manage_vpc_override_deletions(self, override_exceptions: list[Any]) -> None:
        """
        Delete pairs that exist on controller but are not in proposed config.

        Used by overridden state to remove unspecified pairs.

        Args:
            override_exceptions: List of identifiers to skip (not delete)

        Raises:
            VpcPairResourceError: If deletion fails for a pair
        """
        diff_identifiers = self.previous.get_diff_identifiers(self.proposed)
        for identifier in diff_identifiers:
            if identifier in override_exceptions:
                continue

            try:
                self.current_identifier = identifier
                existing_item = self.existing.get(identifier)
                if not existing_item:
                    continue
                self.existing_config = existing_item.model_dump(by_alias=True, exclude_none=True)
                delete_changed = self.model_orchestrator.delete(existing_item)
                if delete_changed is not False:
                    self.existing.delete(identifier)
                self.format_log(
                    identifier=identifier,
                    status="deleted" if delete_changed is not False else "no_change",
                    after_data={} if delete_changed is not False else self.existing_config,
                )
            except VpcPairResourceError as e:
                error_msg = f"Failed to delete {identifier}: {e.msg}"
                if not self.module.params.get("ignore_errors", False):
                    error_details = dict(getattr(e, "details", {}) or {})
                    error_details.setdefault("identifier", str(identifier))
                    error_details.setdefault("error", str(e))
                    raise VpcPairResourceError(msg=error_msg, **error_details)
            except Exception as e:
                error_msg = f"Failed to delete {identifier}: {e}"
                if not self.module.params.get("ignore_errors", False):
                    raise VpcPairResourceError(
                        msg=error_msg,
                        identifier=str(identifier),
                        error=str(e),
                    )

    def _manage_delete_state(self) -> None:
        """
        Process proposed config items for delete operations.

        Loops over each proposed delete item, finds matching existing pair,
        calls orchestrator.delete(), and removes from collection.

        Raises:
            VpcPairResourceError: If deletion fails for an item
        """
        for proposed_item in self.proposed:
            identifier = proposed_item.get_identifier_value()
            try:
                self.current_identifier = identifier
                existing_item = self.existing.get(identifier)
                if not existing_item:
                    self.format_log(identifier=identifier, status="no_change", after_data={})
                    continue

                self.existing_config = existing_item.model_dump(by_alias=True, exclude_none=True)
                delete_changed = self.model_orchestrator.delete(existing_item)
                if delete_changed is not False:
                    self.existing.delete(identifier)
                self.format_log(
                    identifier=identifier,
                    status="deleted" if delete_changed is not False else "no_change",
                    after_data={} if delete_changed is not False else self.existing_config,
                )
            except VpcPairResourceError as e:
                error_msg = f"Failed to delete {identifier}: {e.msg}"
                if not self.module.params.get("ignore_errors", False):
                    error_details = dict(getattr(e, "details", {}) or {})
                    error_details.setdefault("identifier", str(identifier))
                    error_details.setdefault("error", str(e))
                    raise VpcPairResourceError(msg=error_msg, **error_details)
            except Exception as e:
                error_msg = f"Failed to delete {identifier}: {e}"
                if not self.module.params.get("ignore_errors", False):
                    raise VpcPairResourceError(
                        msg=error_msg,
                        identifier=str(identifier),
                        error=str(e),
                    )


class VpcPairResourceService:
    """
    Runtime service for nd_manage_vpc_pair execution flow.

    Orchestrates state management and optional deployment while keeping module
    entrypoint thin.
    """

    def __init__(
        self,
        module: AnsibleModule,
        run_state_handler: RunStateHandler,
        deploy_handler: DeployHandler,
        needs_deployment_handler: NeedsDeployHandler,
    ) -> None:
        """
        Initialize VpcPairResourceService.

        Args:
            module: AnsibleModule instance with validated params
            run_state_handler: Callback for state execution (run_vpc_module)
            deploy_handler: Callback for config actions (custom_vpc_deploy)
            needs_deployment_handler: Callback to check if actions are needed (_needs_deployment)
        """
        self.module = module
        self.run_state_handler = run_state_handler
        self.deploy_handler = deploy_handler
        self.needs_deployment_handler = needs_deployment_handler

    def execute(self, fabric_name: str) -> dict[str, Any]:
        """
        Execute the full vpc_pair module lifecycle.

        Creates VpcPairStateMachine, runs state handler, optionally executes
        config save/deploy actions.

        Args:
            fabric_name: Fabric name to operate on

        Returns:
            Dict with complete module result including before, after, current,
            changed, deployment info, and ip_to_sn_mapping.
        """
        nd_manage_vpc_pair = VpcPairStateMachine(module=self.module)
        result = self.run_state_handler(nd_manage_vpc_pair)

        if "_ip_to_sn_mapping" in self.module.params:
            result["ip_to_sn_mapping"] = self.module.params["_ip_to_sn_mapping"]

        config_actions = get_config_actions(self.module)
        if config_actions.get("save", False) or config_actions.get("deploy", False):
            if result.get("changed") and config_actions.get("deploy") and config_actions["type"] == "switch":
                # The vPC reader also refreshes pair sync evidence used to pick
                # deploy targets when switch inventory still reports in-sync.
                nd_manage_vpc_pair._refresh_after_state(changed=True, for_deploy=True)
            deploy_result = self.deploy_handler(nd_manage_vpc_pair, fabric_name, result)
            result["deployment"] = deploy_result
            result["deployment_needed"] = deploy_result.get(
                "deployment_needed",
                self.needs_deployment_handler(result, nd_manage_vpc_pair),
            )
            # A deploy that actually pushed config (e.g. deploying a previously
            # staged, still out-of-sync pair) must surface as a module-level
            # change even when the declarative state produced no diff. Idempotent
            # no-op runs return deploy_result changed=False, so repeated runs stay
            # unchanged.
            if deploy_result.get("changed"):
                result["changed"] = True

        try:
            observed = nd_manage_vpc_pair._refresh_after_state(changed=bool(result.get("changed")))
        except VpcPairResourceError as error:
            error.details = {**result, "after_status": "projected", **error.details}
            raise
        if observed is not None:
            result["after"] = result["current"] = observed.to_ansible_config()
            result["after_status"] = "observed"

        return result
