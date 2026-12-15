# Copyright: (c) 2026, Allen Robel (@allenrobel) <arobel@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Fabric update group orchestrator for Nexus Dashboard.

Drives fabric update group lifecycle via the ND Manage Fabric Software Management API. The write
path uses the switch-centric "action" API, which is ghost-safe by construction: `attachGroup`
requires at least one switch, and `detachGroup` auto-deletes a group server-side once its last
switch is removed.

- `create` / `create_bulk` create groups and assign switches via `attachGroup`, then apply group
  settings via `PUT /updateGroups/{name}` (the action API carries membership only).
- `update` reconciles membership - `attachGroup` for added switches, `detachGroup` for removed
  switches - then applies settings via PUT.
- `delete` detaches every switch via `detachGroup`; ND deletes the emptied group. If the group is
  a zero-switch ghost that the single GET cannot read, `delete` falls back to the group-centric
  `DELETE /updateGroups/{name}` to free the reserved name.
- `query_one` / `query_all` read via the group-centric GET endpoints.

Fabric name is supplied by the module's top-level `fabric_name` option and propagated to every
endpoint instance prior to path generation; per-config identifier is `update_group_name`.

`update_group_switches` and `installation_order_devices` accept switch fabric management IP addresses
only. IPs are resolved to switchIds via `FabricContext` before being sent on the wire; switchIds in GET
responses are converted back to IPs so playbook authors see consistent IP-based output even though the
wire stores switchIds.

`attachGroup` and `detachGroup` return HTTP 207 with per-item `status`. Any status other than
`success` fails the task. ND returns `attachGroup` `status: warning` when it declines to apply a
change pending confirmation (and leaves nothing attached); setting the `force_created` option makes
ND apply the change and return `success` instead.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any, ClassVar, Type

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import NDEndpointBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.fabric_update_group import (
    EpFabricUpdateGroupDelete,
    EpFabricUpdateGroupGet,
    EpFabricUpdateGroupListGet,
    EpFabricUpdateGroupPut,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.software_update_plan_actions import (
    EpFabricSoftwareUpdatePlanAttachGroup,
    EpFabricSoftwareUpdatePlanDetachGroup,
    EpFabricSoftwareUpdatePlanPropose,
)
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.fabric_update_group.fabric_update_group import FabricUpdateGroupModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_reconciliation import (
    MutationOutcome,
    MutationResourceOutcome,
    MutationResult,
    MutationResultError,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base import NDBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import MutationResponseType, ResponseType

# Wire payload keys whose list-valued contents are switch identifiers (IP or switchId)
_SWITCH_LIST_PAYLOAD_KEYS = ("updateGroupSwitches", "installationOrderDevices")

# Wire payload keys that identify a group / its membership rather than its settings
_NON_SETTINGS_PAYLOAD_KEYS = ("updateGroupName", "updateGroupSwitches")

# Wire payload keys that PUT /updateGroups/{name} requires. For state replaced/overridden these are
# seeded from the current group when the user omits them (a required field has no "reset" meaning),
# while every OTHER (optional) field the user omits is left out of the PUT body so ND - whose PUT is a
# full replace - resets it to its default.
_REQUIRED_PUT_WIRE_KEYS = (
    "updateGroupName",
    "execution",
    "contingency",
    "analysis",
    "isMaintenance",
    "isDisruptiveUpdate",
    "updateGroupSwitches",
)


class FabricUpdateGroupOrchestrator(NDBaseOrchestrator[FabricUpdateGroupModel]):
    """
    # Summary

    Orchestrator for fabric update group lifecycle on Nexus Dashboard.

    Reads `fabric_name` from module params and applies it to every endpoint instance before path
    generation. Resolves switch IPs to switchIds (and back) via `FabricContext`. The write path
    uses the switch-centric `attachGroup` / `detachGroup` action endpoints for membership and
    `PUT /updateGroups/{name}` for group settings.

    ## Raises

    ### RuntimeError

    - Via `create` / `create_bulk` if a request fails or any per-item `attachGroup` status is not `success`.
    - Via `update` if a request fails or `update_group_switches` resolves to an empty set.
    - Via `delete` if a request fails or any per-item `detachGroup` status is not `success`.
    - Via `query_one` / `query_all` if the query API request fails.
    - Via `propose` if the auto-assign request fails.
    - Via `_resolve_switch_id` if the user-provided switch IP cannot be matched in the fabric.
    """

    model_class: ClassVar[Type[NDBaseModel]] = FabricUpdateGroupModel
    supports_bulk_create: ClassVar[bool] = True
    track_mutation_outcomes: ClassVar[bool] = True
    supports_gathered_server_filtering: ClassVar[bool] = False

    create_endpoint: Type[NDEndpointBaseModel] = EpFabricSoftwareUpdatePlanAttachGroup
    update_endpoint: Type[NDEndpointBaseModel] = EpFabricUpdateGroupPut
    delete_endpoint: Type[NDEndpointBaseModel] = EpFabricUpdateGroupDelete
    query_one_endpoint: Type[NDEndpointBaseModel] = EpFabricUpdateGroupGet
    query_all_endpoint: Type[NDEndpointBaseModel] = EpFabricUpdateGroupListGet
    create_bulk_endpoint: Type[NDEndpointBaseModel] | None = EpFabricSoftwareUpdatePlanAttachGroup
    detach_group_endpoint: Type[NDEndpointBaseModel] = EpFabricSoftwareUpdatePlanDetachGroup
    propose_endpoint: Type[NDEndpointBaseModel] = EpFabricSoftwareUpdatePlanPropose

    _fabric_context: FabricContext | None = None
    _existing_update_groups: NDConfigCollection | None = None

    @property
    def fabric_name(self) -> str:
        """
        # Summary

        Return `fabric_name` from module params.

        ## Raises

        None
        """
        return self.rest_send.params.get("fabric_name")

    @property
    def _state(self) -> str:
        """
        # Summary

        Return the module `state` (`merged`, `replaced`, `overridden`, `deleted`) from module params,
        defaulting to `merged` when unset.

        ## Raises

        None
        """
        return self.rest_send.params.get("state") or "merged"

    @property
    def fabric_context(self) -> FabricContext:
        """
        # Summary

        Return a lazily-initialized `FabricContext` for this orchestrator's fabric. Used to resolve
        switch IPs to switchIds (and back).

        ## Raises

        None
        """
        if self._fabric_context is None:
            self._fabric_context = FabricContext(rest_send=self.rest_send, fabric_name=self.fabric_name)
        return self._fabric_context

    def _configure_endpoint(self, api_endpoint):
        """
        # Summary

        Set `fabric_name` on an endpoint instance before path generation.

        ## Raises

        None
        """
        api_endpoint.fabric_name = self.fabric_name
        return api_endpoint

    @staticmethod
    def _is_ip_address(value: str) -> bool:
        """
        # Summary

        Return True if `value` is a valid IPv4 or IPv6 address. Switches are supplied as fabric
        management IP addresses only; switchIds (serial numbers, e.g. `FDO12345ABC`) are not valid IP
        addresses, so a value that fails this check is rejected by `_resolve_switch_id`. Parsing with
        `ipaddress.ip_address` (rather than a dot heuristic) accepts IPv6 management addresses, which
        contain no dot, and rejects prefixed (CIDR) values, which a switch identity never carries.

        ## Raises

        None
        """
        if not isinstance(value, str):
            return False
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    def _resolve_switch_id(self, value: str) -> str:
        """
        # Summary

        Resolve a user-supplied switch fabric management IP address to its switchId via `FabricContext`.
        Switches are accepted as IP addresses only; a non-IP value (e.g. a switch serial number) is
        rejected rather than passed through, so an unsupported input fails fast with a clear message
        instead of being silently sent on the wire.

        ## Raises

        ### RuntimeError

        - If `value` is not an IP address (switches must be specified as fabric management IP addresses).
        - If no switch with that `fabricManagementIp` exists in the fabric (propagated from `FabricContext`).
        """
        if not self._is_ip_address(value):
            raise RuntimeError(
                f"Switch identifier '{value}' is not a fabric management IP address; "
                "update_group_switches and installation_order_devices accept IP addresses only."
            )
        return self.fabric_context.get_switch_id(value)

    def _resolve_switches_in_payload(self, payload: dict) -> dict:
        """
        # Summary

        Replace IP entries in `updateGroupSwitches` and `installationOrderDevices` with the matching
        switchIds before sending. Mutates the payload dict in place and returns it.

        A value that is already a known switchId is passed through unchanged. This is what makes a
        settings-only update (membership omitted) work: the membership seeded from the current-group GET
        is already switchIds, so it must not be run through `_resolve_switch_id` (which accepts IPs only).

        ## Raises

        ### RuntimeError

        - If any value in either list is neither a known switchId nor a resolvable IP (propagated from `_resolve_switch_id`).
        """
        known_ids = self.fabric_context.switch_map_by_id
        for key in _SWITCH_LIST_PAYLOAD_KEYS:
            values = payload.get(key)
            if isinstance(values, list):
                payload[key] = [v if v in known_ids else self._resolve_switch_id(v) for v in values]
        return payload

    def _switch_ids_to_ips(self, values: list) -> list:
        """
        # Summary

        Map wire `switchId`s to their `fabricManagementIp`s via `FabricContext`. switchIds absent from
        the fabric (e.g. stale serials) are passed through unchanged. Used to denormalize GET responses
        so the user sees IP-based output that matches the IP-based input they supplied.

        A failure to load the switch inventory is NOT swallowed: it propagates so the caller fails
        loudly. Returning unconverted switchIds here would leave `before` carrying switchIds while the
        user's `proposed` carries IPs, so the `issubset` idempotency diff would never match and the
        module would report `changed` and re-PUT on every run with no error surfaced. A genuine fault
        (auth, network) must not masquerade as a perpetual no-op diff.

        ## Raises

        ### RuntimeError

        - If the switch inventory cannot be loaded (propagated from `FabricContext.switch_map_by_id`).
        """
        switch_map_by_id = self.fabric_context.switch_map_by_id
        return [switch_map_by_id.get(v, v) for v in values]

    def _denormalize_switches_in_response(self, item: Any) -> Any:
        """
        # Summary

        For a single GET response dict, replace switchIds in `updateGroupSwitches` and
        `installationOrderDevices` with their matching IPs so the user sees consistent IP-based output.

        Per-switchId lookups that miss the map (stale serials) are passed through unchanged. A failure
        to load the switch inventory is NOT swallowed - it propagates (see `_switch_ids_to_ips`) so an
        inventory fault surfaces as an error rather than as a silent perpetual `changed`.

        ## Raises

        ### RuntimeError

        - If the switch inventory cannot be loaded (propagated from `_switch_ids_to_ips`).
        """
        if not isinstance(item, dict):
            return item
        if not any(isinstance(item.get(key), list) for key in _SWITCH_LIST_PAYLOAD_KEYS):
            return item
        for key in _SWITCH_LIST_PAYLOAD_KEYS:
            values = item.get(key)
            if isinstance(values, list):
                item[key] = self._switch_ids_to_ips(values)
        return item

    @staticmethod
    def _raise_on_207_action_errors(result: Any, response_key: str, message_key: str) -> None:
        """
        # Summary

        Inspect a 207 action response of shape `{response_key: [{updateGroupName, status, ...}]}` and
        raise `RuntimeError` if any item reports a non-`success` status. A `status: warning` means ND
        declined to apply the change (it left nothing attached) - so, like `failed`, it fails the
        task. The user opts past warnings by setting `force_created`, which makes ND apply the change
        and return `success`; `force_created` therefore governs the request, never response handling.

        A missing `status` key is treated as a failure: ND reports success explicitly, so the absence
        of `status` means the per-item outcome is unknown and must not be assumed successful.

        ## Raises

        ### RuntimeError

        - If any item in the response reports a status other than `success` (including a missing status).
        """
        if not isinstance(result, dict):
            return
        items = result.get(response_key)
        if not isinstance(items, list):
            return
        failures = [item for item in items if isinstance(item, dict) and item.get("status") != "success"]
        if failures:
            details = ", ".join(f"{item.get('updateGroupName')}: {item.get('status')} - {item.get(message_key)}" for item in failures)
            raise RuntimeError(f"Per-item failures in {response_key} response: {details}")

    @staticmethod
    def _model_has_settings(model_instance: FabricUpdateGroupModel) -> bool:
        """
        # Summary

        Return True if the model carries any group setting (i.e. any payload key beyond the group
        name and its switch membership). When False, no settings PUT is needed.

        ## Raises

        None
        """
        return any(key not in _NON_SETTINGS_PAYLOAD_KEYS for key in model_instance.to_payload())

    def _attach_item(self, model_instance: FabricUpdateGroupModel, switch_ids: list[str] | None = None) -> dict:
        """
        # Summary

        Build a single `attachUpdateGroups` item. When `switch_ids` is None the model's
        `update_group_switches` are resolved (IP -> switchId) and must be non-empty (this is the create
        path - a new group needs at least one switch); otherwise the provided already-resolved list is
        used verbatim (the update path, which has already validated membership).

        ## Raises

        ### RuntimeError

        - If a switch IP cannot be resolved (propagated from `_resolve_switch_id`).
        - If `switch_ids` is None and the model carries no switches: a new update group must list at least
          one switch (ND does not permit a zero-switch group). Reached only on the create path; the update
          path passes an explicit `switch_ids` and guards the empty case itself.
        """
        if switch_ids is None:
            switch_ids = [self._resolve_switch_id(s) for s in (model_instance.update_group_switches or [])]
            if not switch_ids:
                raise RuntimeError(
                    f"update_group_name '{model_instance.update_group_name}': update_group_switches must be non-empty when "
                    "creating an update group; ND does not permit a zero-switch group."
                )
        return {
            "updateGroupName": model_instance.update_group_name,
            "switchIds": switch_ids,
            "forceCreated": model_instance.force_created,
        }

    def _attach(self, attach_items: list[dict]) -> ResponseType:
        """Send an attach request for the caller to correlate with its group operations."""
        api_endpoint = self._configure_endpoint(self.create_endpoint())
        return self._request(path=api_endpoint.path, verb=api_endpoint.verb, data={"attachUpdateGroups": attach_items})

    def prepare_mutations(self, existing: NDConfigCollection, proposed: NDConfigCollection, check_mode: bool = False) -> None:
        """Keep the tracked groups, including updates accepted before the bulk attach."""
        self._existing_update_groups = existing

    def _membership_overlaps(self, requested_switches: dict[str, set[str]]) -> dict[str, set[str]]:
        """Find other groups whose membership an attachment could change."""
        owners_by_switch: dict[str, set[str]] = defaultdict(set)
        unknown_membership = set()
        for group in self._existing_update_groups or ():
            if group.update_group_switches is None:
                unknown_membership.add(group.update_group_name)
                continue
            for switch in group.update_group_switches:
                owners_by_switch[switch].add(group.update_group_name)
        for group_name, switches in requested_switches.items():
            for switch in switches:
                owners_by_switch[switch].add(group_name)

        overlaps = {}
        for group_name, switches in requested_switches.items():
            other_groups = set(unknown_membership)
            for switch in switches:
                other_groups.update(owners_by_switch[switch])
            other_groups.discard(group_name)
            if other_groups:
                overlaps[group_name] = other_groups
        return overlaps

    @staticmethod
    def _group_action_result(
        response: ResponseType,
        response_key: str,
        group_names: list[str],
        complete_groups: set[str],
        *,
        creates_groups: bool = False,
        changed_groups: set[str] | None = None,
    ) -> MutationResult:
        """Correlate one attach or detach acknowledgement to each requested group."""
        attach = response_key == "attachUpdateGroups"
        message_key = "warningMessage" if attach else "message"
        rows_by_name: dict[str, list[dict]] = {name: [] for name in group_names}
        rows = response.get(response_key) if isinstance(response, dict) else None
        protocol_errors: list[str] = []
        if isinstance(rows, list):
            unexpected_row = False
            for row in rows:
                name = row.get("updateGroupName") if isinstance(row, dict) else None
                if isinstance(name, str) and name in rows_by_name:
                    rows_by_name[name].append(row)
                else:
                    unexpected_row = True
            if unexpected_row:
                protocol_errors.append(f"Unexpected group identifier in {response_key} response")

        outcomes = []
        for name, matched_rows in rows_by_name.items():
            statuses = tuple(row.get("status") for row in matched_rows)
            if statuses == ("success",):
                outcome = MutationOutcome.SUCCEEDED
            elif statuses == ("failed",) or (attach and statuses == ("warning",)):
                outcome = MutationOutcome.FAILED
            else:
                outcome = MutationOutcome.UNKNOWN
            outcomes.append(
                MutationResourceOutcome(
                    name,
                    outcome,
                    changed=name in changed_groups if changed_groups is not None and outcome is MutationOutcome.SUCCEEDED else None,
                    statuses=statuses,
                    messages=tuple(row[message_key] for row in matched_rows if isinstance(row.get(message_key), str)),
                    # A create warning may reserve a group name without attaching any switches.
                    after_known=(
                        outcome is MutationOutcome.FAILED
                        and not (creates_groups and statuses == ("warning",))
                        or (outcome is MutationOutcome.SUCCEEDED and name in complete_groups)
                    ),
                )
            )
        return MutationResult(tuple(outcomes), tuple(protocol_errors))

    def _require_group_acknowledgements(self, response: ResponseType, response_key: str, result: MutationResult) -> None:
        """Stop later writes unless the action acknowledged each requested group."""
        message_key = "warningMessage" if response_key == "attachUpdateGroups" else "message"
        try:
            self._raise_on_207_action_errors(response, response_key, message_key)
        except RuntimeError as error:
            raise MutationResultError(str(error), result) from error

        unconfirmed = [str(entry.identifier) for entry in result.outcomes if entry.outcome is not MutationOutcome.SUCCEEDED]
        details = list(result.protocol_errors)
        if unconfirmed:
            details.append(f"Unconfirmed groups: {', '.join(unconfirmed)}")
        if details:
            raise MutationResultError(f"Incomplete {response_key} response: {', '.join(details)}", result)

    def _detach(self, detach_items: list[dict]) -> ResponseType:
        """
        # Summary

        POST `detachGroup` with the supplied `detachUpdateGroups` items and inspect the 207 response.

        ## Raises

        ### RuntimeError

        - If the request fails or any per-item status is not `success`.
        """
        api_endpoint = self._configure_endpoint(self.detach_group_endpoint())
        result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data={"detachUpdateGroups": detach_items})
        receipt = self._group_action_result(result, "detachUpdateGroups", [item["updateGroupName"] for item in detach_items], set())
        self._require_group_acknowledgements(result, "detachUpdateGroups", receipt)
        return result

    def _get_group_raw(self, update_group_name: str) -> dict:
        """
        # Summary

        GET a single update group and return its raw wire dict.

        ## Raises

        ### Exception

        - If the GET request fails (propagated from `_request`).
        """
        api_endpoint = self._configure_endpoint(self.query_one_endpoint())
        api_endpoint.set_identifiers(update_group_name)
        result = self._request(path=api_endpoint.path, verb=api_endpoint.verb)
        return result if isinstance(result, dict) else {}

    def _get_group_raw_or_none(self, update_group_name: str) -> dict | None:
        """
        # Summary

        GET a single update group, returning None if the group cannot be read (e.g. a zero-switch
        ghost group, which ND returns HTTP 400 for) or does not exist (HTTP 404). Any other failure
        (auth, server, transient) is propagated so a real error is not silently treated as a ghost.

        ## Raises

        ### Exception

        - If the GET fails with a status code other than 400 (ghost) or 404 (not found).
        """
        try:
            return self._get_group_raw(update_group_name)
        except Exception:  # pylint: disable=broad-except
            # TODO(4.2.1) ND returns HTTP 400 (not 404/empty) for a zero-switch ghost group that cannot be read.
            # Only treat the documented ghost/not-found codes as "unreadable"; re-raise anything else so a
            # transient/auth/server failure is not silently turned into a destructive DELETE.
            if self.rest_send.return_code in (400, 404):
                return None
            raise

    def _delete_group(self, update_group_name: str) -> None:
        """
        # Summary

        Issue the group-centric `DELETE /updateGroups/{name}`. Used as a fallback to free the name of
        a zero-switch ghost group that `detachGroup` cannot act on.

        ## Raises

        ### Exception

        - If the DELETE request fails (propagated from `_request`).
        """
        api_endpoint = self._configure_endpoint(self.delete_endpoint())
        api_endpoint.set_identifiers(update_group_name)
        self._request(path=api_endpoint.path, verb=api_endpoint.verb)

    def _acknowledged_request_changed(self, attempt_start: int) -> bool | None:
        """Describe one accepted request without borrowing evidence from earlier writes."""
        attempts = [attempt for attempt in self.rest_send.mutation_attempts_since(attempt_start) if attempt.handed_off is not False]
        if not attempts or attempts[-1].modified is not False:
            return True
        if any(attempt.modified is not False for attempt in attempts[:-1]):
            return None
        return False

    def _group_snapshot(self, current_raw: dict, switch_ids: list[str] | None = None) -> FabricUpdateGroupModel:
        """Preserve observed settings while projecting acknowledged membership."""
        snapshot = dict(current_raw)
        if switch_ids is not None:
            snapshot["updateGroupSwitches"] = switch_ids
        return FabricUpdateGroupModel.from_response(self._denormalize_switches_in_response(snapshot))

    def _apply_settings(self, model_instance: FabricUpdateGroupModel, current_raw: dict | None = None) -> tuple[bool | None, dict | None]:
        """
        # Summary

        Apply group settings via `PUT /updateGroups/{name}`. The action API carries membership only,
        so settings are PUT separately. PUT is a full replace requiring all of `updateGroupName`,
        `execution`, `contingency`, `analysis`, `isMaintenance`, `isDisruptiveUpdate`, and
        `updateGroupSwitches`, and `updateGroupSwitches` echoes the group's actual membership (PUT
        moves no switches).

        The PUT body is built differently per state:

        - `merged`: overlay the user's explicitly-set fields onto a GET of the current group, so every
          required field is present and fields the user omitted keep their current values. Skipped
          entirely when the model carries no settings.
        - `replaced` / `overridden`: seed only the PUT-required fields from the current group, then
          overlay the user's explicitly-set fields. Optional fields the user omitted are absent from
          the body, so ND (full replace) resets them to their defaults. Issued whenever this method is
          reached (the state machine has already determined the group changed), because the PUT is the
          mechanism that performs the reset.

        Returns the request's change evidence and the group read before the PUT.
        A change value of `None` means an earlier attempt remains unresolved.

        ## Raises

        ### RuntimeError

        - If a switch IP cannot be resolved, or the GET / PUT request fails.
        """
        is_replace = self._state in ("replaced", "overridden")
        if not is_replace and not self._model_has_settings(model_instance):
            return False, None
        if current_raw is None:
            current_raw = self._get_group_raw(model_instance.update_group_name)
        if is_replace:
            base_raw = {key: current_raw[key] for key in _REQUIRED_PUT_WIRE_KEYS if key in current_raw}
        else:
            base_raw = current_raw
        merged = FabricUpdateGroupModel.from_response(base_raw)
        merged.merge(model_instance)
        api_endpoint = self._configure_endpoint(self.update_endpoint())
        api_endpoint.set_identifiers(model_instance.update_group_name)
        payload = self._resolve_switches_in_payload(merged.to_payload())
        attempt_start = self.rest_send.captured_mutation_attempt_count
        self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
        return self._acknowledged_request_changed(attempt_start), current_raw

    def create(self, model_instance: FabricUpdateGroupModel, **kwargs) -> MutationResponseType:
        """
        # Summary

        Create a fabric update group: `attachGroup` creates the group and assigns its switches, then
        any group settings are applied via PUT.

        ## Raises

        ### RuntimeError

        - If a switch IP cannot be resolved, a request fails, or `attachGroup` reports a non-success status.
        """
        try:
            return self.create_bulk([model_instance], **kwargs)
        except MutationResultError as error:
            raise MutationResultError(f"Create failed for {model_instance.get_identifier_value()}: {error}", error.result) from error
        except Exception as e:
            raise RuntimeError(f"Create failed for {model_instance.get_identifier_value()}: {e}") from e

    def create_bulk(self, model_instances: list[FabricUpdateGroupModel], **kwargs) -> MutationResponseType:
        """
        # Summary

        Create multiple fabric update groups: a single `attachGroup` POST assigns switches for all
        groups, then group settings are applied per group via PUT.

        ## Raises

        ### RuntimeError

        - If a switch IP cannot be resolved, a request fails, or `attachGroup` reports a non-success status.
        """
        try:
            attach_items = [self._attach_item(m) for m in model_instances]
            group_names = [item["updateGroupName"] for item in attach_items]
            requested_switches = {
                model.update_group_name: set(attach_item["switchIds"]) | set(model.update_group_switches or [])
                for model, attach_item in zip(model_instances, attach_items)
            }
            overlaps = self._membership_overlaps(requested_switches)
            complete_groups = set()
            if self._state not in ("replaced", "overridden"):
                complete_groups.update(model.update_group_name for model in model_instances if not self._model_has_settings(model))
            attempt_start = self.rest_send.captured_mutation_attempt_count
            attach_result = self._attach(attach_items)
            attach_changed = self._acknowledged_request_changed(attempt_start)
        except Exception as error:
            raise RuntimeError(f"Bulk create failed: {error}") from error

        changed_groups = set(group_names) if attach_changed else set()
        confirmed_models = []

        def create_result() -> MutationResult:
            known_groups = complete_groups.difference(overlaps) if attach_changed is not None else set()
            result = self._group_action_result(
                attach_result, "attachUpdateGroups", group_names, known_groups, creates_groups=True, changed_groups=changed_groups
            )
            return MutationResult(result.outcomes, result.protocol_errors, confirmed_models=tuple(confirmed_models))

        try:
            self._require_group_acknowledgements(attach_result, "attachUpdateGroups", create_result())
            for model_instance in model_instances:
                group_name = model_instance.update_group_name
                settings_changed, current_raw = self._apply_settings(model_instance)
                if settings_changed is None:
                    continue
                if settings_changed:
                    changed_groups.add(group_name)
                if current_raw is not None:
                    if not settings_changed:
                        confirmed_models.append(self._group_snapshot(current_raw))
                    elif attach_changed is False:
                        actual_members = self._switch_ids_to_ips(current_raw.get("updateGroupSwitches") or [])
                        confirmed_models.append(model_instance.model_copy(update={"update_group_switches": actual_members}))
                complete_groups.add(group_name)
        except Exception as error:
            raise MutationResultError(f"Bulk create failed: {error}", create_result()) from error
        return create_result()

    @staticmethod
    def _membership_change_result(
        group_name: str,
        actions: list[str],
        source_groups: set[str],
        *,
        changed: bool,
        after: FabricUpdateGroupModel | None = None,
    ) -> MutationResult:
        """Report acknowledged steps and publish the confirmed group snapshot when known."""
        evidence = []
        for action in actions:
            record: dict[str, Any] = {"source": action, "match": "exact_update_group_name"}
            if action == "attachGroup" and source_groups:
                record["possible_source_groups"] = sorted(source_groups)
            evidence.append(record)
        return MutationResult(
            (
                MutationResourceOutcome(
                    group_name,
                    MutationOutcome.SUCCEEDED,
                    changed=changed,
                    statuses=("success",) * len(actions),
                    evidence=evidence,
                    after_known=after is not None,
                ),
            ),
            confirmed_models=(after,) if after is not None else (),
        )

    def update(self, model_instance: FabricUpdateGroupModel, **kwargs) -> MutationResponseType:
        """
        # Summary

        Update a fabric update group: reconcile membership against the current wire state
        (`attachGroup` for added switches, `detachGroup` for removed switches), then apply settings
        via PUT.

        ## Raises

        ### RuntimeError

        - If `update_group_switches` is given as an explicit empty list (an empty update group is not
          permitted - use `state: deleted`), a switch IP cannot be resolved, a request fails, or an
          action endpoint reports a non-success status.

        ## Notes

        - An omitted `update_group_switches` (`None`) means membership is not being managed: the current
          membership is kept and only group settings are applied. This is what makes a settings-only
          update (e.g. changing `execution` or `reports`) possible without re-listing every switch.
        """
        acknowledged_actions = []
        membership_changed = False
        membership_known = True
        source_groups: set[str] = set()
        update_group_name = model_instance.update_group_name
        try:
            current_raw = self._get_group_raw(update_group_name)
            desired = model_instance.update_group_switches
            if desired is None:
                # Membership not being managed; keep current members, apply settings only.
                self._apply_settings(model_instance, current_raw=current_raw)
                return {}
            current_ids = list(current_raw.get("updateGroupSwitches") or [])
            desired_ids = [self._resolve_switch_id(s) for s in desired]
            if not desired_ids:
                raise RuntimeError("update_group_switches must be non-empty; an empty update group is not permitted (use state: deleted)")
            to_add = [s for s in desired_ids if s not in current_ids]
            to_remove = [s for s in current_ids if s not in desired_ids]
            if to_add:
                # Inventory can contain either management IPs or the original switch IDs.
                added_switches = set(to_add)
                added_addresses = {address for address, switch_id in zip(desired, desired_ids) if switch_id in added_switches}
                source_groups = self._membership_overlaps({update_group_name: added_switches | added_addresses}).get(update_group_name, set())
                attempt_start = self.rest_send.captured_mutation_attempt_count
                response = self._attach([self._attach_item(model_instance, switch_ids=to_add)])
                receipt = self._group_action_result(response, "attachUpdateGroups", [update_group_name], set())
                self._require_group_acknowledgements(response, "attachUpdateGroups", receipt)
                acknowledged_actions.append("attachGroup")
                attached = self._acknowledged_request_changed(attempt_start)
                membership_known = attached is not None
                if attached:
                    membership_changed = True
                    current_ids.extend(to_add)
                elif attached is False:
                    source_groups = set()
            if to_remove:
                attempt_start = self.rest_send.captured_mutation_attempt_count
                self._detach([{"updateGroupName": update_group_name, "switchIds": to_remove}])
                acknowledged_actions.append("detachGroup")
                detached = self._acknowledged_request_changed(attempt_start)
                membership_known = membership_known and detached is not None
                if detached:
                    membership_changed = True
                    current_ids = [switch_id for switch_id in current_ids if switch_id not in to_remove]
            settings_changed, _current_settings = self._apply_settings(model_instance, current_raw=current_raw)
            if not acknowledged_actions:
                return {}
            after = None
            if membership_known and not source_groups and settings_changed is not None:
                if settings_changed:
                    after = model_instance.model_copy(update={"update_group_switches": self._switch_ids_to_ips(current_ids)})
                else:
                    after = self._group_snapshot(current_raw, current_ids)
            return self._membership_change_result(
                update_group_name, acknowledged_actions, source_groups, changed=membership_changed or settings_changed is True, after=after
            )
        except Exception as error:
            message = f"Update failed for {model_instance.get_identifier_value()}: {error}"
            if acknowledged_actions:
                result = self._membership_change_result(update_group_name, acknowledged_actions, source_groups, changed=membership_changed)
                raise MutationResultError(message, result) from error
            if isinstance(error, MutationResultError):
                raise MutationResultError(message, error.result) from error
            raise RuntimeError(message) from error

    def delete(self, model_instance: FabricUpdateGroupModel, **kwargs) -> ResponseType:
        """
        # Summary

        Delete a fabric update group by detaching every switch via `detachGroup` (ND deletes the
        emptied group). If the group cannot be read by the single GET (a zero-switch ghost group),
        fall back to the group-centric `DELETE /updateGroups/{name}` to free the reserved name.

        ## Raises

        ### RuntimeError

        - If a request fails or `detachGroup` reports a non-success status.
        """
        try:
            update_group_name = model_instance.update_group_name
            current_raw = self._get_group_raw_or_none(update_group_name)
            switch_ids = list(current_raw.get("updateGroupSwitches") or []) if current_raw else []
            if switch_ids:
                self._detach([{"updateGroupName": update_group_name, "switchIds": switch_ids}])
            else:
                self._delete_group(update_group_name)
            return {}
        except MutationResultError as error:
            raise MutationResultError(f"Delete failed for {model_instance.get_identifier_value()}: {error}", error.result) from error
        except Exception as e:
            raise RuntimeError(f"Delete failed for {model_instance.get_identifier_value()}: {e}") from e

    def query_one(self, model_instance: FabricUpdateGroupModel, **kwargs) -> ResponseType:
        """
        # Summary

        Query a single fabric update group by name. Returns the flat group dict (not wrapped) with
        switchIds converted back to their fabric management IPs for user-friendly output.

        ## Raises

        ### RuntimeError

        - If the GET request fails.
        """
        try:
            api_endpoint = self._configure_endpoint(self.query_one_endpoint())
            api_endpoint.set_identifiers(model_instance.update_group_name)
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb)
            return self._denormalize_switches_in_response(result)
        except Exception as e:
            raise RuntimeError(f"Query failed for {model_instance.get_identifier_value()}: {e}") from e

    def query_all(self, model_instance: FabricUpdateGroupModel | None = None, **kwargs) -> ResponseType:
        """
        # Summary

        Query all user-managed fabric update groups in the configured fabric. Extracts the list from the
        `updateGroups` key in the response, drops the ND-managed default group, and converts switchIds
        back to IPs in each remaining item.

        ## Raises

        ### RuntimeError

        - If the GET request fails.
        """
        try:
            api_endpoint = self._configure_endpoint(self.query_all_endpoint())
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, not_found_ok=True)
            items: list = []
            if isinstance(result, dict):
                items = result.get("updateGroups", []) or []
            # ND returns a system-managed default update group named "None" (the literal string) that
            # holds switches not assigned to any user-defined group. It is intentional ND behavior, not
            # an API discrepancy. Users cannot create or delete it, so it must never appear in module
            # output: `state: overridden` would try to delete a group ND manages, and a future
            # `state: gathered` would emit an unusable playbook task for it. The `updateGroup` schema
            # carries no system/default flag, so the only discriminator is the name. Drop it here.
            items = [g for g in items if isinstance(g, dict) and g.get("updateGroupName") not in (None, "", "None")]
            return [self._denormalize_switches_in_response(item) for item in items]
        except Exception as e:
            raise RuntimeError(f"Query all failed: {e}") from e

    def propose(self, algorithm: str) -> ResponseType:
        """
        # Summary

        Auto-assign update groups fabric-wide via the `propose` action endpoint. ND generates the
        update groups itself from `algorithm` (`roleBased` or `evenOdd`) and applies the result
        immediately; the action returns HTTP 200 with the resulting plan.

        ## Raises

        ### RuntimeError

        - If the request fails.
        """
        try:
            api_endpoint = self._configure_endpoint(self.propose_endpoint())
            return self._request(path=api_endpoint.path, verb=api_endpoint.verb, data={"algorithm": algorithm})
        except Exception as e:
            raise RuntimeError(f"Auto-assign (propose) failed for fabric '{self.fabric_name}': {e}") from e
