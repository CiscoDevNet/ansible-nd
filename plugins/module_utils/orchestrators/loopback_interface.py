# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Loopback interface orchestrator for Nexus Dashboard.

This module provides `LoopbackInterfaceOrchestrator`, which implements CRUD operations
for loopback interfaces via the ND Manage Interfaces API. Supports configuring interfaces
across multiple switches in a single task.

Each mutation operation (create, update, delete) is followed by a deploy call to persist
changes to the switch. Deploy and remove operations are batched per-switch and executed
in bulk after all mutations are complete.

Uses `FabricContext` for pre-flight validation (fabric existence, deployment-freeze check)
and switch IP-to-serial resolution. The model structure mirrors the API payload, so the
orchestrator only needs to inject `switchId` and filter `query_all` results by interface type.

`query_all` manages the union of NX-OS (`loopback`, `ipfmLoopback`, `mplsLoopback` — see `LoopbackPolicyTypeEnum`) and
IOS-XE (`iosXeLoopback`, `iosXeLoopbackShutNoshut`, `iosXeUnderlayLoopback`, `iosXeInternalLoopback`, `csrLoopback`,
`csr1kvLoopback` — see `XeLoopbackPolicyTypeEnum`) managed loopback policy types. Note that IOS-XE's
`iosXeUnderlayLoopback` is user-creatable (unlike NX-OS's `underlayLoopback`, which is system-provisioned), so it is
included here. `userDefined` and other system-provisioned policy types (e.g. NX-OS `underlayLoopback`) are excluded.
The `csrLoopback` branch's wire name is lab-verified (2026-07-18): the ND 4.2.1 OpenAPI READ schema lists it as
`csrIntLoopback`, but the wire echoes `csrLoopback` on reads too (drift recorded in the bug-tracker vault).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, ClassVar

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import NDEndpointBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import (
    EpManageInterfacesGet,
    EpManageInterfacesListGet,
    EpManageInterfacesPost,
    EpManageInterfacesPut,
    EpManageInterfacesRemove,
)
from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import GatheredLuceneSpec
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.enums import (
    LoopbackPolicyTypeEnum,
    XeLoopbackPolicyTypeEnum,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import (
    LoopbackConfigDataModel,
    LoopbackInterfaceModel,
    NexusLoopbackNetworkOSModel,
    NexusLoopbackPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_reconciliation import (
    MutationOutcome,
    MutationResourceOutcome,
    MutationResult,
    MutationResultError,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import BulkCreateGroupKey, BulkCreateItem, NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import MutationResponseType, ResponseType
from ansible_collections.cisco.nd.plugins.module_utils.types import IdentifierKey
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.validations.manage_fabric_bgp_validation import (
    parse_controller_version,
)

# VRF of the inert placeholder loopback created ahead of an `mplsLoopback` PUT; `_is_mpls_placeholder` recognizes it by this value.
MPLS_PLACEHOLDER_VRF = "management"


class LoopbackInterfaceOrchestrator(NDBaseInterfaceOrchestrator[LoopbackInterfaceModel]):
    """
    # Summary

    Orchestrator for loopback interface CRUD operations on Nexus Dashboard.

    Supports configuring interfaces across multiple switches in a single task. Each config item
    includes a `switch_ip` that is resolved to a `switchId` via `FabricContext`.

    Overrides the base orchestrator to handle the ND interfaces API, which requires `fabric_name` and `switch_sn`
    on every endpoint, injects `switchId` into payloads, and defers deploy calls for bulk execution.

    Mutation methods (`create`, `update`) queue deploys instead of executing them immediately. Call `deploy_pending`
    after all mutations are complete to deploy all changes in a single API call. `delete` queues interfaces for bulk
    removal via `remove_pending`.

    For `state: overridden`, `query_all` queries ALL switches in the fabric to enable fabric-wide convergence.

    Uses `FabricContext` for pre-flight validation and switch resolution.

    ## Raises

    ### RuntimeError

    - Via `validate_prerequisites` if the fabric does not exist or is owned by
      another controller.
    - For mutation states, also if the fabric is in deployment-freeze mode.
    - Read-only gathered operations remain permitted during deployment freeze.
    - Via `preflight` if a `csrLoopback` would be created or transitioned to on an ND 4.3.1-or-later controller.
    - Via `_resolve_switch_id` if no switch matches the given IP in the fabric.
    - Via `create` if the create API request fails, or if the response's per-item `results[]` reports a failure.
    - Via `create_bulk` if any create API request fails, or if a response's per-item `results[]` reports a failure.
    - Via `create` / `create_bulk` if an `mplsLoopback` placeholder create or its conversion PUT fails; unconverted placeholders are removed first.
    - Via `preflight` if an interface would become `mplsLoopback` while MPLS Handoff is disabled on the fabric.
    - Via `update` if the update API request fails.
    - Via `remove_pending` if the bulk remove API request fails.
    - Via `deploy_pending` if the bulk deploy API request fails.
    - Via `query_one` if the query API request fails.
    - Via `query_all` if the query API request fails.
    """

    _MANAGED_POLICY_TYPES: ClassVar[frozenset[str]] = frozenset(
        {policy_type.value for policy_type in LoopbackPolicyTypeEnum} | {policy_type.value for policy_type in XeLoopbackPolicyTypeEnum}
    )
    model_class: ClassVar[type[NDBaseModel]] = LoopbackInterfaceModel
    supports_bulk_create: ClassVar[bool] = True
    supports_bulk_full_modify: ClassVar[bool] = True
    supports_bulk_modify_create: ClassVar[bool] = True
    supports_bulk_delete: ClassVar[bool] = True
    interface_type: ClassVar[str] = "loopback"
    staged_delete_echo_interface_types: ClassVar[frozenset[str]] = frozenset({"loopback"})
    interface_mode: ClassVar[str] = "managed"
    # TODO(4.2.1) ios-xe-loopback-remove-case: Recheck whether ND removal
    # accepts lowercase names and still generates device-side deletion.
    # IOS-XE needs the switch-canonical Loopback<N> spelling on the removal wire.
    # Lowercase removal drops intent without generating `no interface Loopback<N>`.
    xe_removal_requires_discovery: ClassVar[bool] = True
    supports_gathered_server_filtering: ClassVar[bool] = True
    gathered_lucene_spec: ClassVar[GatheredLuceneSpec] = GatheredLuceneSpec(
        base_terms=(("interfaceType", "loopback"),),
        field_map={
            ("interface_name",): "interfaceName",
        },
    )

    create_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPost
    update_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPut
    delete_endpoint: type[NDEndpointBaseModel] = NDEndpointBaseModel  # unused; delete() uses bulk remove
    query_one_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesGet
    query_all_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesListGet
    create_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesPost
    delete_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesRemove

    # First ND release whose request gateway rejects the `csrLoopback` policy; see `_check_csr_loopback_writable`.
    CSR_LOOPBACK_REJECTED_FROM: ClassVar[tuple[int, int, int]] = (4, 3, 1)

    def preflight_delete(self, model_instances: Sequence[LoopbackInterfaceModel]) -> None:
        """Check IOS-XE delete spelling, ownership, and discovery before removal."""
        pairs = []
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            self._switch_interfaces(switch_id)
            self._delete_side_name(model_instance.interface_name, switch_id)
            pairs.append((model_instance.interface_name, switch_id))
        self._check_xe_removal_discovered(pairs)

    def _check_overridden_removals_discovered(self, model_instances: Sequence[LoopbackInterfaceModel]) -> None:
        """Apply the same IOS-XE delete checks to managed loopbacks removed by override."""
        if self.rest_send.params.get("state") != "overridden":
            return
        proposed = {(model.switch_ip, model.interface_name.strip().lower()) for model in model_instances}
        switch_map = self.fabric_context.switch_map
        pairs = []
        for iface in self.query_all() or []:
            switch_ip = iface.get("switchIp")
            name = str(iface.get("interfaceName") or "")
            if switch_ip in switch_map and (switch_ip, name.strip().lower()) not in proposed:
                switch_id = switch_map[switch_ip]
                self._delete_side_name(name, switch_id)
                pairs.append((name, switch_id))
        self._check_xe_removal_discovered(pairs)

    def _delete_side_name(self, name: str, switch_id: str) -> str:
        """Use canonical IOS-XE spelling so ND queues an actual switch-side remove."""
        # Normal state planning and the delete preflight have already loaded
        # the complete switch inventory. Do not add a GET during queueing.
        record = self._switch_interfaces_cache.get(switch_id, {}).get(name.strip().lower())
        if not isinstance(record, dict) or record.get("interfaceType") != "loopback":
            return name
        config_data = record.get("configData") or {}
        network_os = config_data.get("networkOS") or {}
        if network_os.get("networkOSType") != "ios-xe":
            return name
        if config_data.get("mode") == "unknown" and not network_os.get("policy"):
            raise RuntimeError(
                f"Cannot delete IOS-XE loopback {name} on {switch_id}: "
                "Nexus Dashboard has only an operational-only row and no policy from which to generate a device removal."
            )
        if not network_os.get("policy"):
            raise RuntimeError(f"Cannot delete IOS-XE loopback {name} on {switch_id}: managed policy is missing")
        match = re.fullmatch(r"loopback([0-9]+)", name.strip(), flags=re.IGNORECASE)
        if match is None:
            raise RuntimeError(f"Cannot safely canonicalize IOS-XE loopback name {name!r} on {switch_id}")
        return f"Loopback{match.group(1)}"

    def preflight_safety(self, model_instances: Sequence[LoopbackInterfaceModel]) -> None:
        """
        # Summary

        Local safety checks for the proposed loopbacks: the shared switch-resolution and platform checks, then the `csrLoopback`
        release check (`_check_csr_loopback_writable`), then the MPLS Handoff precondition for interfaces that would become
        `mplsLoopback` (`_check_mpls_handoff`). This is the hook every execution path shares: the standalone module reaches it through
        `NDBaseInterfaceOrchestrator.preflight` (`NDStateMachine.manage_state`, in check mode too), and the `nd_interfaces_workflow`
        planner calls it directly for its check-mode plan, so a dry run through either path refuses what a normal run refuses (PR #596
        review). The release check adds no request: the controller version is cached on the connection and the interface inventory is
        the one `query_all` already loaded.

        ## Raises

        ### RuntimeError

        - Propagated from `NDBaseInterfaceOrchestrator.preflight_safety`.
        - Propagated from `_check_csr_loopback_writable`.
        - Propagated from `_check_mpls_handoff`.
        """
        super().preflight_safety(model_instances)
        self._check_csr_loopback_writable(model_instances)
        self._check_mpls_handoff(model_instances)

    def _check_csr_loopback_writable(self, model_instances: Sequence[LoopbackInterfaceModel]) -> None:
        """
        # Summary

        Refuse, before any write, a `csrLoopback` that would be created or transitioned to on an ND 4.3.1-or-later controller.
        "Would be" means the proposed item carries `policyType: csrLoopback` and the switch's interface inventory (already cached by
        `query_all`, so this adds no request) either lacks the interface or holds it under another policy type. A `csrLoopback` that
        already exists as such is left alone: re-stating it issues no write. Releases below 4.3.1, and an unknown controller version,
        skip the check.

        ## Raises

        ### RuntimeError

        - If one or more interfaces would become `csrLoopback` on a controller at or above `CSR_LOOPBACK_REJECTED_FROM`.
        - Via `_resolve_switch_id` if no switch matches a model's `switch_ip` in the fabric.
        - Via `_switch_interfaces` if the interface-list request fails.
        """
        # TODO(4.3.1) csr-loopback-read-schema-name-drift
        # ND 4.3.1 validates the IOS-XE loopback policy against both halves of an inconsistent schema: the per-branch enum demands
        # `csrIntLoopback` while the discriminator mapping only accepts `csrLoopback`, so every typed csrLoopback POST and PUT is
        # rejected with HTTP 400 (4.2.1 accepts `csrLoopback`). The module cannot write the policy on 4.3.1 at all; fail here with the
        # cause instead of surfacing ND's opaque "Request validation failed". Tracked as CiscoDevNet/ansible-nd#632.
        raw_version = self.rest_send.controller_version
        version = parse_controller_version(raw_version)
        if version is None or version < self.CSR_LOOPBACK_REJECTED_FROM:
            return
        csr_value = XeLoopbackPolicyTypeEnum.CSR_LOOPBACK.value
        becoming: list[str] = []
        for model_instance in model_instances:
            if self._desired_policy_type(model_instance) != csr_value:
                continue
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing = self._switch_interfaces(switch_id).get(model_instance.interface_name.strip().lower()) or {}
            existing_policy = ((existing.get("configData") or {}).get("networkOS") or {}).get("policy") or {}
            if existing_policy.get("policyType") == csr_value:
                continue
            becoming.append(f"{model_instance.interface_name} ({model_instance.switch_ip})")
        if not becoming:
            return
        raise RuntimeError(
            f"ND {raw_version} rejects the csrLoopback loopback policy on create and update (its schema enum and discriminator "
            f"mapping disagree on the policy name; CiscoDevNet/ansible-nd#632), so csrLoopback cannot be configured on ND "
            f"{'.'.join(str(part) for part in self.CSR_LOOPBACK_REJECTED_FROM)} or later. Affected: {', '.join(becoming)}. "
            "Use another IOS-XE loopback policy type, or a controller release below 4.3.1."
        )

    def _check_mpls_handoff(self, model_instances: Sequence[LoopbackInterfaceModel]) -> None:
        """
        # Summary

        Refuse an interface that would become `mplsLoopback` while the fabric's MPLS Handoff setting is disabled. "Would become" means
        the interface is absent on the controller or present with a different policy type; it is read from the per-switch inventory
        `query_all` already cached (`_switch_interfaces`), so the selection adds no request.

        The setting is `management.mplsHandoff` in the full fabric body (`FabricContext.fabric_details`); the fabric summary does not
        carry it. That body is fetched once per run, and only when at least one interface would become `mplsLoopback`: a re-run where
        every `mplsLoopback` already exists, and a task that names none, send nothing.

        Only an explicit `false` is refused. A fabric body with no `mplsHandoff` key gives no evidence either way, so the check is
        skipped and ND answers the write. Switch role is not checked: ND does not enforce it. Under `state: merged` an existing interface
        with another policy type is skipped, because the merge guard (`NDBaseModel.merge`) refuses that change and names `state: replaced`.

        ## Raises

        ### RuntimeError

        - If one or more interfaces would become `mplsLoopback` and `management.mplsHandoff` is `false`.
        - Via `_resolve_switch_id` if no switch matches a model's `switch_ip` in the fabric.
        - Via `FabricContext.fabric_details` if the fabric details request fails.
        """
        # TODO(4.2.1) mpls-loopback-create-requires-mpls-handoff
        # With MPLS Handoff disabled, MPLS_LOOPBACK_IP_POOL is empty and ND fails the write with "[MPLS_LOOPBACK_IP_POOL] is an empty
        # pool" even when an explicit `ip` is supplied: HTTP 500 on the 4.2.1 create, HTTP 400 on the 4.3.1 PUT. Neither names the fix,
        # and without this check the failure arrives only after the placeholder POST was sent and rolled back.
        mpls_value = LoopbackPolicyTypeEnum.MPLS_LOOPBACK.value
        merged = self.rest_send.params.get("state") == "merged"
        becoming: list[str] = []
        for model_instance in model_instances:
            if model_instance.policy_type != mpls_value:
                continue
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing = self._switch_interfaces(switch_id).get(model_instance.interface_name.lower()) or {}
            existing_policy = ((existing.get("configData") or {}).get("networkOS") or {}).get("policy") or {}
            if existing_policy.get("policyType") == mpls_value:
                continue
            if merged and existing_policy.get("policyType"):
                # `state: merged` never changes an existing interface's policy type (`NDBaseModel.merge` refuses it and names
                # `state: replaced`), so the handoff setting is irrelevant for this item. Leave it to that guard.
                continue
            becoming.append(f"{model_instance.interface_name} ({model_instance.switch_ip})")
        if not becoming:
            return
        details = self.fabric_context.fabric_details
        management = details.get("management") if isinstance(details, dict) else None
        if not isinstance(management, dict) or management.get("mplsHandoff") is not False:
            return
        raise RuntimeError(
            f"MPLS Handoff is disabled on fabric '{self.fabric_name}'; mplsLoopback requires it for {', '.join(becoming)}. "
            "Enable mpls_handoff with the fabric's nd_manage_fabric_* module and retry. No changes were made."
        )

    def create(self, model_instance: LoopbackInterfaceModel, **kwargs) -> MutationResponseType:
        """
        # Summary

        Create a loopback interface. Resolves `switch_ip` from the model instance, injects `switchId`, and wraps the payload
        in an `interfaces` array. Queues a deploy for later bulk execution via `deploy_pending`. An `mplsLoopback` is created in two
        requests instead (`_create_mpls_loopbacks`).

        ## Raises

        ### RuntimeError

        - If the create API request fails, including a 207 Multi-Status response with a failed `DATA.results[]` item
          (detected centrally by `NdV1Strategy.is_success`, which `_request` consults).
        - If an `mplsLoopback` conversion fails (see `_create_mpls_loopbacks_on_switch`).
        """
        outcomes = None
        try:
            # TODO(4.3.1) mpls-loopback-create-requires-mpls-handoff
            # mplsLoopback cannot be created with the bulk POST on ND 4.3.1; see _create_mpls_loopbacks_on_switch.
            if model_instance.policy_type == LoopbackPolicyTypeEnum.MPLS_LOOPBACK.value:
                outcomes = {} if self.record_interface_mutation is not None else None
                results = self._create_mpls_loopbacks([model_instance], outcomes)
                return results if outcomes is None else self._create_result([model_instance], outcomes)
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            api_endpoint = self._configure_endpoint(self.create_endpoint(), switch_sn=switch_id)
            payload = model_instance.to_payload()
            payload["switchId"] = switch_id
            request_body = {"interfaces": [payload]}
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=request_body)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            message = f"Create failed for {model_instance.get_identifier_value()}: {e}"
            if outcomes is not None:
                raise MutationResultError(message, self._create_result([model_instance], outcomes)) from e
            raise RuntimeError(message) from e

    def update(self, model_instance: LoopbackInterfaceModel, **kwargs) -> ResponseType:
        """
        # Summary

        Update a loopback interface. Resolves `switch_ip` from the model instance, injects `switchId` into the payload.
        Queues a deploy for later bulk execution via `deploy_pending`.

        ## Raises

        ### RuntimeError

        - If the update API request fails.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(model_instance.interface_name)
            payload = model_instance.to_payload()
            payload["switchId"] = switch_id
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            raise RuntimeError(f"Update failed for {model_instance.get_identifier_value()}: {e}") from e

    def delete(self, model_instance: LoopbackInterfaceModel, **kwargs) -> None:
        """
        # Summary

        Queue a loopback interface for deferred bulk removal via `remove_pending` and bulk deploy via `deploy_pending`.
        The remove deletes the interface from ND's config; the deploy pushes that removal to the switch.

        No API calls are made until `remove_pending` and `deploy_pending` are called after all mutations are complete.

        ## Raises

        None
        """
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        name = self._delete_side_name(model_instance.interface_name, switch_id)
        self._queue_remove(name, switch_id)
        self._queue_deploy(name, switch_id)

    def create_bulk(self, model_instances: list[LoopbackInterfaceModel], **kwargs) -> MutationResponseType:
        """
        # Summary

        Create multiple loopback interfaces in bulk. Interfaces other than `mplsLoopback` are grouped by `(switch_id, policy_type)` and
        sent first, one POST per group with the group's interfaces in the `interfaces` array. `mplsLoopback` interfaces follow, created
        in two requests each (`_create_mpls_loopbacks`). Queues deploys for all successfully created interfaces for later bulk execution
        via `deploy_pending`. With outcome tracking enabled, an HTTP 207 must exactly acknowledge each create before its deploy is queued.

        ## Raises

        ### RuntimeError

        - If any create API request fails, including a 207 Multi-Status response with a failed `DATA.results[]` item
          (detected centrally by `NdV1Strategy.is_success`, which `_request` consults). The items that response reports as accepted
          are still queued for deploy (`_post_bulk_create_group`); the rejected ones are not.
        - If an `mplsLoopback` conversion fails (see `_create_mpls_loopbacks_on_switch`).
        """
        mpls_value = LoopbackPolicyTypeEnum.MPLS_LOOPBACK.value
        outcomes: dict[IdentifierKey, MutationResourceOutcome] | None = {} if self.record_interface_mutation is not None else None
        protocol_errors: list[str] = []
        try:
            # TODO(4.3.1) mpls-loopback-create-requires-mpls-handoff
            # mplsLoopback cannot be created with the bulk POST on ND 4.3.1; see _create_mpls_loopbacks_on_switch.
            direct = [model_instance for model_instance in model_instances if model_instance.policy_type != mpls_value]
            mpls = [model_instance for model_instance in model_instances if model_instance.policy_type == mpls_value]
            results: list[Any] = []
            for group_key, items in self.bulk_create_groups(direct).items():
                if outcomes is None:
                    results.append(self._post_bulk_create_group(group_key, items))
                else:
                    self._post_tracked_create_group(group_key, items, outcomes, protocol_errors)
            results.extend(self._create_mpls_loopbacks(mpls, outcomes))
            return results if outcomes is None else self._create_result(model_instances, outcomes)
        except Exception as e:
            message = f"Bulk create failed: {e}"
            if outcomes is not None:
                raise MutationResultError(message, self._create_result(model_instances, outcomes, protocol_errors)) from e
            raise RuntimeError(message) from e

    def _post_tracked_create_group(
        self,
        group_key: BulkCreateGroupKey,
        items: list[BulkCreateItem],
        outcomes: dict[IdentifierKey, MutationResourceOutcome],
        protocol_errors: list[str],
    ) -> None:
        """Record the accepted creates and change evidence for this group."""
        names = [item.interface_name for item in items]
        identifiers = self._interface_action_identifiers([(name, group_key.switch_id) for name in names])
        recorded = self.rest_send.response_count
        dispatches = self.rest_send.mutation_dispatch_count
        attempt_offset = self.rest_send.captured_mutation_attempt_count
        receipt = self._send_bulk_create_group(group_key, items)
        attempts = [attempt for attempt in self.rest_send.mutation_attempts_since(attempt_offset) if attempt.handed_off is not False]
        no_op = receipt.error is None and bool(attempts) and attempts[-1].modified is False
        unresolved_retry = any(attempt.modified is not False for attempt in attempts[:-1])
        error = receipt.error

        if receipt.verb == "accepted" and self.rest_send.response_count > recorded and self.rest_send.return_code == 207:
            statuses, invalid_rows = self._loopback_multistatus(recorded, group_key.switch_id, names, "name")
            fallback = MutationOutcome.UNKNOWN
            if invalid_rows:
                protocol_errors.append("Bulk create returned a malformed or unexpected Loopback acknowledgement")
            if error is None and (invalid_rows or any(statuses.get(name) is not MutationOutcome.SUCCEEDED for name in names)):
                error = RuntimeError("Bulk create did not return an exact success acknowledgement for every Loopback")
        else:
            # Preserve the existing inventory recovery for flat controller errors.
            statuses = dict.fromkeys(receipt.accepted, MutationOutcome.SUCCEEDED)
            fallback = MutationOutcome.UNKNOWN if self.rest_send.mutation_dispatch_count > dispatches else MutationOutcome.NOT_ATTEMPTED

        accepted = []
        for name, identifier in zip(names, identifiers):
            status = statuses.get(name, fallback)
            outcomes[identifier] = MutationResourceOutcome(
                identifier,
                status,
                after_known=status is not MutationOutcome.UNKNOWN and not (no_op and unresolved_retry),
                retry_reconciled=not unresolved_retry,
                changed=False if no_op else None,
            )
            if status is MutationOutcome.SUCCEEDED:
                accepted.append(name)
                self._queue_deploy(name, group_key.switch_id)
        if error is not None:
            if accepted:
                raise RuntimeError(f"{error}. The controller {receipt.verb} {accepted} from the same request; their deploy stays queued.") from error
            raise error

    @staticmethod
    def _create_result(
        model_instances: Sequence[LoopbackInterfaceModel],
        outcomes: dict[IdentifierKey, MutationResourceOutcome],
        protocol_errors: Sequence[str] = (),
    ) -> MutationResult:
        identifiers = [model.get_identifier_value() for model in model_instances]
        return MutationResult(
            tuple(outcomes[key] if key in outcomes else MutationResourceOutcome(key, MutationOutcome.NOT_ATTEMPTED) for key in identifiers),
            tuple(protocol_errors),
        )

    def _mpls_placeholder_item(self, model_instance: LoopbackInterfaceModel, switch_id: str) -> BulkCreateItem:
        """
        # Summary

        Build the placeholder create item for an `mplsLoopback` interface: a plain `loopback` policy with `adminState: false` in the
        `management` VRF and no other field. It is deliberately inert. ND refuses an address-less loopback in the default VRF, and a
        plain loopback that carries an address gets underlay routing configuration generated for it, so the placeholder sits in the
        `management` VRF with no address and nothing from the requested `mplsLoopback` policy is copied. ND generates only
        `vrf member management` and `shutdown` for it; the following PUT supplies the real policy and leaves neither line behind
        (lab-verified 2026-10-02 on ND 4.2.1.10 and 4.3.1.175).

        ## Raises

        None
        """
        placeholder = LoopbackInterfaceModel(
            switch_ip=model_instance.switch_ip,
            interface_name=model_instance.interface_name,
            config_data=LoopbackConfigDataModel(
                network_os=NexusLoopbackNetworkOSModel(
                    network_os_type="nx-os",
                    policy=NexusLoopbackPolicyModel(policy_type=LoopbackPolicyTypeEnum.LOOPBACK.value, admin_state=False, vrf=MPLS_PLACEHOLDER_VRF),
                ),
            ),
        )
        payload = placeholder.to_payload()
        payload["switchId"] = switch_id
        return BulkCreateItem(interface_name=model_instance.interface_name, payload=payload)

    @staticmethod
    def _is_mpls_placeholder(record: dict) -> bool:
        """
        # Summary

        Return True when an interface record read from the controller carries the placeholder signature `_mpls_placeholder_item` writes:
        a plain `loopback` policy, `adminState` false, the placeholder VRF, and no address. Used to make sure the rollback only removes
        interfaces this module created as placeholders, never an interface another actor created under the same name.

        ## Raises

        None
        """
        policy = ((record.get("configData") or {}).get("networkOS") or {}).get("policy") or {}
        return (
            policy.get("policyType") == LoopbackPolicyTypeEnum.LOOPBACK.value
            and policy.get("adminState") is False
            and policy.get("vrfInterface") == MPLS_PLACEHOLDER_VRF
            and not policy.get("ip")
        )

    def _create_mpls_loopbacks(
        self, model_instances: list[LoopbackInterfaceModel], outcomes: dict[IdentifierKey, MutationResourceOutcome] | None = None
    ) -> list[Any]:
        """
        # Summary

        Create `mplsLoopback` interfaces switch by switch (`_create_mpls_loopbacks_on_switch`), in first-seen switch order. One switch
        is finished before the next starts, so at any failure only the current switch holds unconverted placeholders.

        ## Raises

        ### RuntimeError

        - Via `_resolve_switch_id` if no switch matches a model's `switch_ip` in the fabric.
        - Propagated from `_create_mpls_loopbacks_on_switch`.
        """
        by_switch: dict[str, list[LoopbackInterfaceModel]] = {}
        for model_instance in model_instances:
            by_switch.setdefault(self._resolve_switch_id(model_instance.switch_ip), []).append(model_instance)
        results: list[Any] = []
        for switch_id, switch_models in by_switch.items():
            dispatches = self.rest_send.mutation_dispatch_count if outcomes is not None else None
            try:
                results.extend(self._create_mpls_loopbacks_on_switch(switch_id, switch_models, outcomes))
            except Exception:
                if outcomes is not None and dispatches is not None and self.rest_send.mutation_dispatch_count > dispatches:
                    for model in switch_models:
                        identifier = model.get_identifier_value()
                        outcomes.setdefault(identifier, MutationResourceOutcome(identifier, MutationOutcome.UNKNOWN, after_known=False))
                raise
        return results

    def _create_mpls_loopbacks_on_switch(
        self, switch_id: str, model_instances: list[LoopbackInterfaceModel], outcomes: dict[IdentifierKey, MutationResourceOutcome] | None = None
    ) -> list[Any]:
        """
        # Summary

        Create the given `mplsLoopback` interfaces on one switch in two steps: one bulk POST of inert placeholders
        (`_mpls_placeholder_item`), then one PUT per interface with the requested policy (`update`, which queues the deploy when it
        succeeds). A placeholder is never queued for deploy.

        If the placeholder POST fails or any PUT fails, every placeholder on this switch that exists and was not converted is removed
        (`_roll_back_mpls_placeholders`) and the failure is raised. Interfaces already converted keep their queued deploy. After a non-207
        POST failure, a name recovered from the inventory re-read is removed only if its record carries the placeholder signature
        (`_is_mpls_placeholder`).

        ## Raises

        ### RuntimeError

        - If the placeholder POST fails. The message names any placeholder the controller created and what the rollback did with it.
        - If a PUT fails. The message names the removed placeholders, any left behind, and the interfaces already converted.
        """
        # TODO(4.3.1) mpls-loopback-create-requires-mpls-handoff
        # ND 4.3.1 rejects `policyType: mplsLoopback` on the create POST (HTTP 400: the create discriminator maps only `loopback`,
        # `ipfmLoopback` and `userDefined`), while a PUT of an existing plain loopback to `mplsLoopback` is accepted on 4.2.1 and 4.3.1.
        # Create an inert plain loopback, then PUT the requested policy onto it. One code path serves both releases.
        items = [self._mpls_placeholder_item(model_instance, switch_id) for model_instance in model_instances]
        group_key = BulkCreateGroupKey(switch_id=switch_id, policy_type=LoopbackPolicyTypeEnum.LOOPBACK.value)
        names = [item.interface_name for item in items]
        identifiers = {model.interface_name: model.get_identifier_value() for model in model_instances}
        converted: list[str] = []
        confirmed_placeholders: set[str] = set()

        def record(
            name: str,
            phase: str,
            status: MutationOutcome,
            final: MutationOutcome,
            *,
            after_known: bool = True,
            cleanup_confirmed: bool = False,
        ) -> None:
            if outcomes is None:
                return
            identifier = identifiers[name]
            existing = outcomes.get(identifier)
            evidence = (*existing.evidence, {"phase": phase, "outcome": status.value}) if existing else ({"phase": phase, "outcome": status.value},)
            outcomes[identifier] = MutationResourceOutcome(
                identifier, final, after_known=after_known and final is not MutationOutcome.UNKNOWN, evidence=evidence, retry_reconciled=cleanup_confirmed
            )

        def roll_back(error: Exception, unconverted: list[str]) -> RuntimeError:
            cleanup = {} if outcomes is not None else None
            message = self._roll_back_mpls_placeholders(error, switch_id, converted, unconverted, cleanup_statuses=cleanup)
            if cleanup is not None:
                for name in unconverted:
                    status = cleanup.get(name, MutationOutcome.UNKNOWN)
                    removed = status is MutationOutcome.SUCCEEDED
                    final = MutationOutcome.SUCCEEDED if name in confirmed_placeholders else MutationOutcome.UNKNOWN
                    if removed:
                        final = MutationOutcome.FAILED
                    record(name, "cleanup", status, final, after_known=removed, cleanup_confirmed=removed)
            return RuntimeError(message)

        recorded = self.rest_send.response_count
        outcome = self._send_bulk_create_group(group_key, items)
        error = outcome.error
        tracked_multistatus = (
            outcomes is not None and outcome.verb == "accepted" and self.rest_send.response_count > recorded and self.rest_send.return_code == 207
        )
        if tracked_multistatus:
            statuses, _complete = self._loopback_multistatus(recorded, switch_id, names, "name")
            created = [name for name in names if statuses.get(name) is MutationOutcome.SUCCEEDED]
            if len(created) != len(names) and error is None:
                error = RuntimeError(f"Placeholder create did not report an exact success for each loopback ({len(created)} of {len(names)} confirmed)")
        else:
            created = outcome.accepted
            statuses = {}
        if created and outcome.verb == "created":
            # These names come from the switch inventory re-read (`_created_despite_failure`), not from a per-item status. Keep only
            # records that carry the placeholder signature, so an interface another actor created under the same name is never removed.
            inventory = self._switch_interfaces(switch_id)
            created = [name for name in created if self._is_mpls_placeholder(inventory.get(name.strip().lower()) or {})]
        if outcomes is not None:
            confirmed_placeholders.update(created)
            for name in names:
                status = MutationOutcome.SUCCEEDED if name in confirmed_placeholders else statuses.get(name, MutationOutcome.UNKNOWN)
                record(name, "placeholder", status, status, after_known=status is MutationOutcome.FAILED)
        if error is not None:
            raise roll_back(error, created) from error
        results: list[Any] = [outcome.result]
        for model_instance in model_instances:
            try:
                results.append(self.update(model_instance))
            except Exception as e:
                converted_names = set(converted)
                unconverted = [name for name in names if name not in converted_names]
                for name in unconverted:
                    status = MutationOutcome.UNKNOWN if name == model_instance.interface_name else MutationOutcome.NOT_ATTEMPTED
                    record(name, "conversion", status, MutationOutcome.SUCCEEDED, after_known=False)
                raise roll_back(e, unconverted) from e
            name = model_instance.interface_name
            converted.append(name)
            record(name, "conversion", MutationOutcome.SUCCEEDED, MutationOutcome.SUCCEEDED)
        return results

    def _loopback_multistatus(self, recorded: int, switch_id: str, names: list[str], name_field: str) -> tuple[dict[str, MutationOutcome], bool]:
        """Correlate a fresh 207 and flag malformed or foreign acknowledgement rows."""
        if self.rest_send.response_count <= recorded or self.rest_send.return_code != 207:
            return {}, False
        data = self.rest_send.response_current.get("DATA")
        rows = data.get("results") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            return {}, True
        requested = {name.casefold(): name for name in names}
        statuses: dict[str, MutationOutcome] = {}
        invalid_rows = False
        recognized = {"success": MutationOutcome.SUCCEEDED, "failed": MutationOutcome.FAILED}
        for row in rows:
            if not isinstance(row, dict):
                invalid_rows = True
                continue
            name = row.get(name_field)
            # Create POST is switch-scoped and may omit switchId. Removal is fabric-scoped.
            serial = row.get("switchId", switch_id if name_field == "name" else None)
            if not isinstance(name, str) or not isinstance(serial, str) or serial.casefold() != switch_id.casefold():
                invalid_rows = True
                continue
            identifier = requested.get(name.strip().casefold())
            if identifier is None:
                invalid_rows = True
                continue
            status = row.get("status")
            statuses[identifier] = (
                recognized.get(status.strip().casefold(), MutationOutcome.UNKNOWN)
                if identifier not in statuses and isinstance(status, str)
                else MutationOutcome.UNKNOWN
            )
        return statuses, invalid_rows

    def _remove_placeholders(self, switch_id: str, names: list[str]) -> tuple[list[str], Exception | None]:
        """
        # Summary

        Remove the named placeholder interfaces on `switch_id` with one `interfaceActions/remove` request. The helper
        sends one request and does not loop on it; `RestSend`'s own retry of a non-terminal failure still applies.
        Returns the names that were NOT confirmed removed and the error that prevented it (`([], None)` when all were removed or `names`
        is empty, in which case no request is sent).

        The endpoint answers HTTP 207 with a status per interface, keyed by `interfaceName` + `switchId`. On a failed request only the
        pairs the response reports as an exact `success` (`_accepted_multistatus_pairs`) count as removed. The response is consulted
        only when the request recorded a new one: a sender exception leaves the previous response in place (issue #554), which must
        not be mistaken for this request's result.

        This request bypasses `_pending_removes` on purpose: a placeholder was never deployed and never queued, so there is no deploy
        to pair it with and nothing for the failure-path finalizer to consider.

        ## Raises

        None
        """
        if not names:
            return [], None
        api_endpoint = EpManageInterfacesRemove()
        api_endpoint.fabric_name = self.fabric_name
        payload = {"interfaces": [{"interfaceName": name, "switchId": switch_id} for name in names]}
        recorded = self.rest_send.response_count
        try:
            self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
        except Exception as e:  # pylint: disable=broad-exception-caught
            removed: set[tuple[str, str]] = set()
            if self.rest_send.response_count > recorded:
                removed = self._accepted_multistatus_pairs()
            return [name for name in names if (name.strip().lower(), switch_id) not in removed], e
        finally:
            # Whatever the outcome, the cached inventory predates the remove; drop it so no later reader is served a pre-rollback list.
            self._switch_interfaces_cache.pop(switch_id, None)
            self._switch_interfaces_cache_revisions.pop(switch_id, None)
            if self.interface_state_snapshot is not None:
                self.interface_state_snapshot.invalidate(switch_id)
        return [], None

    def _roll_back_mpls_placeholders(
        self,
        error: Exception,
        switch_id: str,
        converted: list[str],
        unconverted: list[str],
        *,
        cleanup_statuses: dict[str, MutationOutcome] | None = None,
    ) -> str:
        """
        # Summary

        Remove the unconverted placeholders after a failed `mplsLoopback` create on `switch_id` and return the failure message for the
        caller to raise. The message names the original error, the placeholders removed, any that could not be removed (with the
        rollback error and how to remove them), and the interfaces already converted, whose deploy stays queued.

        ## Raises

        None
        """
        recorded = self.rest_send.response_count
        left_behind, rollback_error = self._remove_placeholders(switch_id, unconverted)
        if cleanup_statuses is None:
            removed = [name for name in unconverted if name not in left_behind]
        else:
            statuses, _complete = self._loopback_multistatus(recorded, switch_id, unconverted, "interfaceName")
            cleanup_statuses.update(statuses)
            removed = [name for name in unconverted if cleanup_statuses.get(name) is MutationOutcome.SUCCEEDED]
            left_behind = [name for name in unconverted if cleanup_statuses.get(name) is not MutationOutcome.SUCCEEDED]
        msg = f"mplsLoopback create failed on switchId {switch_id}: {error}."
        if removed:
            msg += f" Removed the placeholder loopback(s) {removed} created for this request."
        if left_behind:
            if cleanup_statuses is None:
                msg += f" Could not remove the placeholder loopback(s) {left_behind} ({rollback_error}); they remain staged"
                msg += " (as plain loopbacks, or as mplsLoopback where the failed PUT was applied). Remove them with state: deleted."
            else:
                msg += f" Could not confirm removal of the placeholder loopback(s) {left_behind}."
                if rollback_error is not None:
                    msg += f" Cleanup failed: {rollback_error}."
        if converted:
            msg += f" {converted} were created as mplsLoopback before the failure; their deploy stays queued."
        return msg

    def delete_bulk(self, model_instances: list[LoopbackInterfaceModel], **kwargs) -> None:
        """
        # Summary

        Queue multiple loopback interfaces for deferred bulk removal and deployment. Each interface is queued for removal
        via `remove_pending` and deployment via `deploy_pending`. No API calls are made until those methods are called
        after `manage_state` completes.

        ## Raises

        None
        """
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            name = self._delete_side_name(model_instance.interface_name, switch_id)
            self._queue_remove(name, switch_id)
            self._queue_deploy(name, switch_id)

    def query_one(self, model_instance: LoopbackInterfaceModel, **kwargs) -> ResponseType:
        """
        # Summary

        Query a single loopback interface by name on a specific switch.

        ## Raises

        ### RuntimeError

        - If the query API request fails.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            api_endpoint = self._configure_endpoint(self.query_one_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(model_instance.interface_name)
            return self._request(path=api_endpoint.path, verb=api_endpoint.verb)
        except Exception as e:
            raise RuntimeError(f"Query failed for {model_instance.get_identifier_value()}: {e}") from e

    @staticmethod
    def _is_managed_loopback(interface: object) -> bool:
        """
        Return whether a controller response represents a loopback policy
        managed by this module.
        """
        if not isinstance(interface, dict):
            return False

        if interface.get("interfaceType") != "loopback":
            return False

        config_data = interface.get("configData")
        if not isinstance(config_data, dict):
            return False

        network_os = config_data.get("networkOS")
        if not isinstance(network_os, dict):
            return False

        policy = network_os.get("policy")
        if not isinstance(policy, dict):
            return False

        return policy.get("policyType") in LoopbackInterfaceOrchestrator._MANAGED_POLICY_TYPES

    def _configure_lucene_endpoint(self, api_endpoint) -> None:
        """
        Include the complete config in Lucene results for local filtering.
        """
        api_endpoint.endpoint_params.config_only = False

    def query_all(
        self,
        model_instance: NDBaseModel | None = None,
        gathered_filters: list[dict] | None = None,
        **kwargs,
    ) -> ResponseType:
        """
        # Summary

        Validate the fabric context and query interfaces, filtering for the loopback policy types managed by this
        module - the union of NX-OS (`loopback`, `ipfmLoopback`, `mplsLoopback` - see `LoopbackPolicyTypeEnum`) and
        IOS-XE (`iosXeLoopback`, `iosXeLoopbackShutNoshut`, `iosXeUnderlayLoopback`, `iosXeInternalLoopback`,
        `csrLoopback`, `csr1kvLoopback` - see `XeLoopbackPolicyTypeEnum`) policy types. The `csrLoopback` branch's
        wire name is lab-verified (2026-07-18): the ND 4.2.1 OpenAPI READ schema lists it as `csrIntLoopback`, but
        the wire echoes `csrLoopback` on reads too (drift recorded in the bug-tracker vault).

        IOS-XE's `iosXeUnderlayLoopback` is user-creatable (unlike NX-OS's `underlayLoopback`, which is
        system-provisioned) and is therefore included in the managed set above. System-provisioned loopbacks (e.g.
        NX-OS Loopback0 routing, Loopback1 VTEP with `policyType: "underlayLoopback"`) and the `userDefined` policy
        type are excluded - those are out of scope for this module.

        For gathered state, switch and interface-name criteria reduce the endpoint query scope; all other criteria
        are applied by the generic local gathered filter.

        Runs `validate_prerequisites` before querying. Gathered operations require a
        readable fabric and remain permitted during deployment freeze; management
        states require a modifiable fabric and remain blocked by deployment freeze.

        Each returned interface dict is enriched with a `switch_ip` field so that `LoopbackInterfaceModel` can be constructed
        with the composite identifier `(switch_ip, interface_name)`.

        ## Raises

        ### RuntimeError

        - If the fabric does not exist on the target ND node.
        - If the fabric is in deployment-freeze mode for a management state.
        - If the query API request fails.
        """
        try:
            self.validate_prerequisites()
            if gathered_filters is None:
                return self._query_all_for_management_states()
            return self._query_all_for_gathered(gathered_filters)

        except Exception as e:
            raise RuntimeError(f"Query all failed: {e}") from e

    def _query_all_for_management_states(self) -> list[dict]:
        """
        Return managed loopbacks for merged, replaced, overridden, and deleted
        states, reusing the shared per-switch interface inventory cache.
        """
        candidates_by_switch: list[tuple[str, list[dict]]] = []

        for switch_ip, switch_id in self._switches_to_query().items():
            candidates = list(self._switch_interfaces(switch_id).values())
            candidates_by_switch.append((switch_ip, candidates))

        return self._collect_managed_loopbacks(candidates_by_switch)

    def _query_all_for_gathered(self, gathered_filters: list[dict]) -> list[dict]:
        """Run server-filtered gathered requests."""
        candidates_by_switch: list[tuple[str, list[dict]]] = []

        query_plan = self._build_gathered_query_plan(gathered_filters)

        for switch_ip, (switch_id, expressions) in query_plan.items():
            switch_candidates = []

            for expression in sorted(expressions):
                switch_candidates.extend(
                    self._query_interfaces_with_lucene(
                        switch_id=switch_id,
                        expression=expression,
                    )
                )

            candidates_by_switch.append((switch_ip, switch_candidates))

        return self._collect_managed_loopbacks(candidates_by_switch)

    def _collect_managed_loopbacks(
        self,
        candidates_by_switch: list[tuple[str, list[dict]]],
    ) -> list[dict]:
        """Validate, enrich, and deduplicate responses."""
        all_loopbacks = []
        seen_identifiers: set[tuple[str, str]] = set()

        for switch_ip, candidates in candidates_by_switch:
            for interface in candidates:
                if not self._is_managed_loopback(interface):
                    continue

                interface_name = interface.get("interfaceName")
                if not interface_name:
                    continue

                identifier = (switch_ip, interface_name)

                if identifier in seen_identifiers:
                    continue

                enriched = dict(interface)
                enriched["switchIp"] = switch_ip

                seen_identifiers.add(identifier)
                all_loopbacks.append(enriched)

        return all_loopbacks
