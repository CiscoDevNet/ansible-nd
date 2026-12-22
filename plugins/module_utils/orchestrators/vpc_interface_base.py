# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

# pyright: reportAttributeAccessIssue=false
# ModelType is NDBaseModel which lacks interface-specific fields (switch_ip,
# interface_name, config_data). Concrete subclasses always bind ModelType to a
# model that provides these fields, so the accesses are safe at runtime.

"""
Base orchestrator for vPC interface modules on Nexus Dashboard.

This module provides `VpcInterfaceBaseOrchestrator`, which implements shared CRUD operations for all vPC interface
types (`accessVpcHost`, `trunkVpcHost`, etc.) via the ND Manage Interfaces API. Type-specific orchestrators
inherit from this base and provide their own `model_class` and `_managed_policy_types()`.

Inherits shared interface lifecycle operations (deploy queuing, fabric validation, switch resolution) from
`NDBaseInterfaceOrchestrator` and adds vPC-specific functionality:

- Peer-serial auto-resolution: create/update injects the peer serial as `peerSwitchId` in the payload. Standalone
  orchestrators resolve a cache miss through the per-switch `vpcPair` endpoint. The aggregate interface workflow
  shares a cache seeded from its authoritative fabric-wide `vpcPairs` read, so its mutations need no per-primary
  pair lookups.
- Standard remove-based deletion (vPC interfaces are virtual and deletable).
- Fabric-wide `query_all()` filtered by `interfaceType: "vpc"` and per-type policy filtering.

A vPC interface spans two switches in a vPC pair; the user supplies one peer's management IP as `switch_ip`.
If the supplied switch is not in a vPC pair the orchestrator raises a clear `RuntimeError` instructing the
user to create the pair first via `nd_manage_vpc_pair`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlsplit

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import NDEndpointBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_switches_vpc_pair import EpVpcPairGet
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_vpc_pairs import (
    EpVpcPairsListGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import (
    EpManageInterfacesDelete,
    EpManageInterfacesGet,
    EpManageInterfacesListGet,
    EpManageInterfacesPost,
    EpManageInterfacesPut,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_member_retirement import (
    is_ai_retirement_command,
    is_staged_retirement,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_reset import ai_ebgp_reset_target
from ansible_collections.cisco.nd.plugins.module_utils.interface_membership import (
    EthernetMembershipIndex,
    MembershipValidationError,
    is_dot1q_default_mtu_removal,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_state_snapshot import InterfaceStateSnapshot
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base import (
    requires_bulk_support,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import (
    BulkCreateGroupKey,
    BulkCreateItem,
    NDBaseInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import (
    ResponseType,
)

ModelType = NDBaseModel


@dataclass(frozen=True)
class VpcDeletionPreviewPeer:
    """Identity-only child scope from one fully validated deletion preview."""

    switch_id: str
    interface_name: str
    running_member_ports: tuple[str, ...]
    reset_member_ports: tuple[str, ...]


# Page size for the fabric-wide discovered `vpcPairs` read in the pair-readiness gate (issue #648).
_DISCOVERED_PAIR_PAGE_SIZE = 500


class VpcInterfaceBaseOrchestrator(NDBaseInterfaceOrchestrator[ModelType]):
    """
    # Summary

    Base orchestrator for vPC interface CRUD operations on Nexus Dashboard.

    Provides shared logic for all vPC interface types. Subclasses must set `model_class` and implement
    `_managed_policy_types()` to define which policy types they manage.

    Each create/update obtains the peer serial from the active cache and injects it as `peerSwitchId` in the
    payload. Standalone instances populate cache misses from `vpcPair`; aggregate workflows can share a cache
    pre-seeded from an authoritative `vpcPairs` inventory.

    Mutation methods (`create`, `update`) queue deploys for bulk execution. `delete` issues an immediate
    per-interface `DELETE /interfaces/{name}` (the bulk `interfaceActions/remove` endpoint rejects vPC interfaces;
    see the `TODO(4.2.1)` below) and queues a deploy. Call `deploy_pending` after all mutations are complete.

    ## Raises

    ### RuntimeError

    - Via `validate_prerequisites` if the fabric does not exist, or is in deployment-freeze mode for a state
      that mutates configuration.
    - Via `_resolve_switch_id` if no switch matches the given IP in the fabric.
    - Via `_resolve_peer_switch_id` if the switch is not in a vPC pair.
    - Via `create` if the create API request fails.
    - Via `update` if the update API request fails.
    - Via `remove_pending` if the bulk remove API request fails.
    - Via `deploy_pending` if the bulk deploy API request fails.
    - Via `query_one` if the query API request fails.
    - Via `query_all` if the query API request fails.
    """

    # TODO(4.2.1) vpc-interface-bulk-delete-silent-fail
    # The bulk `/api/v1/manage/fabrics/{fabric}/interfaceActions/remove` endpoint returns
    # `{"status":"Failed","message":"Invalid Interface"}` inside a 207 for vPC interfaces (lab-verified). The
    # per-interface `DELETE /interfaces/{name}` endpoint works (returns 204). We therefore disable bulk delete and
    # use the per-interface DELETE via `delete_endpoint`.
    supports_bulk_create: ClassVar[bool] = True
    supports_bulk_full_modify: ClassVar[bool] = True
    supports_bulk_modify_create: ClassVar[bool] = True
    supports_bulk_delete: ClassVar[bool] = False

    create_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPost
    update_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPut
    delete_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesDelete
    query_one_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesGet
    query_all_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesListGet
    create_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesPost
    delete_bulk_endpoint: type[NDEndpointBaseModel] | None = None

    def model_post_init(self, __context) -> None:
        """
        # Summary

        Initialize mutable private state. Extends `NDBaseInterfaceOrchestrator.model_post_init` with a
        per-instance peer-serial cache so bulk operations make at most one `vpcPair` GET per primary switch.

        ## Raises

        None
        """
        super().model_post_init(__context)
        self._peer_serial_cache: dict[str, str] = {}
        self._peer_echo_cache: dict[str, str] = {}
        self._discovered_pair_keys: set[frozenset[str]] | None = None
        # None follows `self.deploy`; an aggregate workflow, whose planning orchestrators never carry `deploy`, sets it explicitly.
        self._pair_discovery_required: bool | None = None
        self._preview_scoped_child_switches: dict[tuple[str, str], set[str]] = {}

    def _register_pending_preview_derived_identities(
        self,
        result: ResponseType,
        pairs: list[tuple[str, str]],
    ) -> set[tuple[str, str]]:
        """Retain exact pair scope when ND omits one peer's child preview.

        ND 4.3.1 can return an exact two-row vPC preview where the primary row
        contains the pending generated port-channel/member CLI while the peer
        row says the interface is not discovered and has zero pending lines.
        The subsequent 207 deploy nevertheless reports generated children for
        both peers. Keep ordinary row-scoped child registration unchanged, but
        remember the exact reciprocal switch set proven by that structurally
        valid parent preview. An unregistered canonical child on that pair can
        then be treated as insufficient evidence and must pass the ordinary
        exact post-deploy preview; it is never accepted from the 207 alone.
        """

        # TODO(4.3.1) vpc-preview-omits-peer-pending-child-cli
        processed = super()._register_pending_preview_derived_identities(result, pairs)
        originals = {
            normalized: (name, switch_id) for name, switch_id in pairs if (normalized := self._normalized_interface_pair(name, switch_id)) is not None
        }
        for parent in processed:
            original = originals.get(parent)
            if original is None:
                continue
            verification_pairs = self._preview_verification_pairs([original])
            switch_ids = {
                normalized[1] for name, switch_id in verification_pairs if (normalized := self._normalized_interface_pair(name, switch_id)) is not None
            }
            if len(switch_ids) == 2:
                self._preview_scoped_child_switches[parent] = switch_ids
        return processed

    def _preview_scoped_deploy_child_switches(self) -> dict[tuple[str, str], set[str]]:
        """Expose exact parent/peer preview scopes to a consolidated deploy."""

        scopes = {parent: set(switch_ids) for parent, switch_ids in super()._preview_scoped_deploy_child_switches().items()}
        for parent, switch_ids in self._preview_scoped_child_switches.items():
            scopes.setdefault(parent, set()).update(switch_ids)
        return scopes

    def _preview_scoped_unregistered_child_requires_verification(
        self,
        pair: tuple[str, str],
        submitted_pairs: list[tuple[str, str]],
    ) -> bool:
        """Force post-deploy preview for canonical children on an exact vPC pair."""

        return super()._preview_scoped_unregistered_child_requires_verification(pair, submitted_pairs)

    def preflight_safety(self, model_instances: Sequence[ModelType]) -> None:
        """
        # Summary

        Validate both peers, pair readiness on the switches, and member ownership before any mutation.

        Every proposed item must resolve a reciprocal vPC pair from the intent records. When the run deploys, that pair must also appear
        in the fabric-wide discovered `vpcPairs` view (issue #648). A pair that exists only as ND intent has no `feature vpc` /
        `vpc domain` on the switches yet, so the interface-scoped deploy of `vpc <id>` is rejected by NX-OS as an invalid command after the
        create has already been accepted. Failing here keeps that run at `changed: false` with an actionable message.

        A run that only stages intent (`config_actions.deploy` false) sends nothing to a switch, so it skips the discovered-pair check
        and its read. That keeps vPC interfaces preparable on a pair whose switches cannot report it yet, such as pre-provisioned ones.
        Check mode follows the same rule as a normal run.

        ## Raises

        ### RuntimeError

        - Propagated from `_resolve_switch_id` / `_resolve_reciprocal_peer_switch_id` (unresolvable switch, missing or non-reciprocal pair).
        - Via `_require_discovered_pair` if the run deploys and the pair is not discovered on the switches.
        - Via `_validate_unique_pair_names` (see its docstring).
        """
        super().preflight_safety(model_instances)
        resolved_pairs = self._resolved_pairs(model_instances)
        # Local, request-free guards run first so an input conflict is reported without the discovered-pair read.
        self._validate_unique_pair_names(model_instances)
        self._require_discovered_pairs(resolved_pairs)

    def preflight_pair_discovery(self, model_instances: Sequence[ModelType]) -> None:
        """
        # Summary

        Run only the pair-readiness gate for `model_instances`. An aggregate workflow uses this for requested items it will deploy
        without mutating (intent staged by an earlier run), which never reach `preflight_safety`. A no-op unless the run deploys.

        ## Raises

        ### RuntimeError

        - Propagated from `_resolve_switch_id` / `_resolve_reciprocal_peer_switch_id` (unresolvable switch, missing or non-reciprocal pair).
        - Via `_require_discovered_pair` if the run deploys and a pair is not discovered on the switches.
        """
        if not self._pair_discovery_enforced():
            return
        self._require_discovered_pairs(self._resolved_pairs(model_instances))

    def enforce_pair_discovery(self, required: bool) -> None:
        """
        # Summary

        Set whether the pair-readiness gate applies, overriding the `self.deploy` default. An aggregate workflow plans with orchestrators
        that never receive `config_actions`, so it passes its own deploy decision here.

        ## Raises

        None
        """
        self._pair_discovery_required = required

    def _pair_discovery_enforced(self) -> bool:
        """
        # Summary

        Return whether this run must find each vPC pair in the discovered view: the explicit `enforce_pair_discovery` value when one was
        set, otherwise `self.deploy`.

        ## Raises

        None
        """
        if self._pair_discovery_required is not None:
            return self._pair_discovery_required
        return self.deploy

    def _resolved_pairs(self, model_instances: Sequence[ModelType]) -> list[tuple[str, str, str]]:
        """
        # Summary

        Return `(switch_ip, switch_id, peer_switch_id)` for each proposed item, resolved from the reciprocal intent pair records.

        ## Raises

        ### RuntimeError

        - Propagated from `_resolve_switch_id` / `_resolve_reciprocal_peer_switch_id` (unresolvable switch, missing or non-reciprocal pair).
        """
        resolved_pairs: list[tuple[str, str, str]] = []
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            peer_switch_id = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
            resolved_pairs.append((model_instance.switch_ip, switch_id, peer_switch_id))
        return resolved_pairs

    def _require_discovered_pairs(self, resolved_pairs: Sequence[tuple[str, str, str]]) -> None:
        """
        # Summary

        Apply `_require_discovered_pair` to every resolved pair when the run deploys; a staging-only run issues no read and never raises.

        ## Raises

        ### RuntimeError

        - Via `_require_discovered_pair` if the run deploys and a pair is not discovered on the switches.
        """
        if not self._pair_discovery_enforced():
            return
        for switch_ip, switch_id, peer_switch_id in resolved_pairs:
            self._require_discovered_pair(switch_ip, switch_id, peer_switch_id)

    def _require_discovered_pair(self, switch_ip: str, switch_id: str, peer_switch_id: str) -> None:
        """
        # Summary

        Reject a vPC pair that ND holds as intent only. The discovered `vpcPairs` view (the endpoint's default view) lists the pairs the
        switches actually report, so a pair absent from it has not been deployed via `nd_manage_vpc_pair` yet.

        ## Raises

        ### RuntimeError

        - If `{switch_id, peer_switch_id}` is not among the discovered pairs of the fabric.
        """
        if frozenset({switch_id, peer_switch_id}) in self._discovered_pairs():
            return
        raise RuntimeError(
            f"vPC pair for switch {switch_ip} (serial {switch_id}, peer serial {peer_switch_id}) exists in Nexus Dashboard intent but is "
            f"not discovered on the switches (no record in GET /api/v1/manage/fabrics/{self.fabric_name}/vpcPairs); deploy the pair via "
            "nd_manage_vpc_pair with config_actions.deploy=true before configuring vPC interfaces."
        )

    @staticmethod
    def _coerce_nonnegative_int(value: Any) -> int | None:
        """
        # Summary

        Return a pagination count as a non-negative integer, or None when the value is absent or unusable.

        ## Raises

        None
        """
        if isinstance(value, bool):
            return None
        try:
            converted = int(value)
        except (TypeError, ValueError):
            return None
        return converted if converted >= 0 else None

    def _next_discovered_pair_offset(self, data: Mapping[str, Any], offset: int, page_length: int) -> int | None:
        """
        # Summary

        Decide from one discovered `vpcPairs` page whether another page follows, and return its offset (None when the read is complete).
        The pagination metadata is optional in the `vpcPairs` response schema on ND 4.2.1 and 4.3.1, so its absence proves nothing: the
        order of trust is `meta.counts.total`, then `meta.counts.remaining`, then `meta.links.next`, then a full page. These are the
        semantics the workflow coordinator applies to the same endpoint (`InterfaceWorkflowCoordinator._vpc_pair_records`).

        ## Raises

        ### RuntimeError

        - If `meta.links.next` is not a URL string, carries no single `offset`, or does not advance past `offset`.
        - If `meta.links.next` is present while the counts say this page is the last one.
        - If the page is empty while the metadata reports more records.
        """
        metadata = data.get("meta")
        counts = metadata.get("counts") if isinstance(metadata, Mapping) else None
        counts = counts if isinstance(counts, Mapping) else {}
        links = metadata.get("links") if isinstance(metadata, Mapping) else None
        next_link = links.get("next") if isinstance(links, Mapping) else None
        next_offset: int | None = None
        if next_link:
            if not isinstance(next_link, str):
                raise RuntimeError(f"Discovered vPC pair next link for fabric {self.fabric_name!r} must be a URL string.")
            raw_offsets = parse_qs(urlsplit(next_link).query).get("offset", [])
            if len(raw_offsets) != 1:
                raise RuntimeError(f"Discovered vPC pair next link for fabric {self.fabric_name!r} lacks one offset.")
            next_offset = self._coerce_nonnegative_int(raw_offsets[0])
            if next_offset is None or next_offset <= offset:
                raise RuntimeError(f"Discovered vPC pair next link for fabric {self.fabric_name!r} does not advance past offset {offset}.")
        total = self._coerce_nonnegative_int(counts.get("total"))
        remaining = self._coerce_nonnegative_int(counts.get("remaining"))
        if next_offset is not None and (total is not None and offset + page_length >= total or remaining == 0):
            raise RuntimeError(f"Discovered vPC pair next link for fabric {self.fabric_name!r} contradicts terminal counts metadata.")
        if total is not None:
            has_next = offset + page_length < total or next_offset is not None
        elif remaining is not None:
            has_next = remaining > 0 or next_offset is not None
        else:
            has_next = next_offset is not None or page_length >= _DISCOVERED_PAIR_PAGE_SIZE
        if not has_next:
            return None
        if not page_length:
            raise RuntimeError(f"Discovered vPC pair response for fabric {self.fabric_name!r} reports more records after empty offset {offset}.")
        return next_offset if next_offset is not None else offset + page_length

    def _discovered_pairs(self) -> set[frozenset[str]]:
        """
        # Summary

        Return the unordered serial pairs the fabric-wide discovered `vpcPairs` view reports, fetched once per orchestrator. Every page is
        read before the result is cached (`_next_discovered_pair_offset` decides whether one follows), so a pair on a later page is never
        mistaken for an undiscovered one and a failed read leaves no partial set behind.

        ## Raises

        ### RuntimeError

        - If a page does not carry a `vpcPairs` list.
        - If a page repeats an earlier one.
        - Propagated from `_next_discovered_pair_offset` if the pagination metadata cannot be followed or contradicts itself.
        - Propagated from `_request` if the GET fails.
        """
        if self._discovered_pair_keys is not None:
            return self._discovered_pair_keys
        keys: set[frozenset[str]] = set()
        seen_pages: set[tuple[tuple[Any, Any], ...]] = set()
        offset: int | None = 0
        while offset is not None:
            api_endpoint = EpVpcPairsListGet()
            api_endpoint.fabric_name = self.fabric_name
            api_endpoint.lucene_params.max = _DISCOVERED_PAIR_PAGE_SIZE
            api_endpoint.lucene_params.offset = offset
            # A stable order keeps offset pagination from skipping or repeating a pair between pages.
            api_endpoint.lucene_params.sort = "switchId:asc"
            response = self._request(path=api_endpoint.path, verb=api_endpoint.verb, not_found_ok=True)
            data: Mapping[str, Any] = response if isinstance(response, Mapping) else {}
            page = data.get("vpcPairs", [])
            if not isinstance(page, list):
                raise RuntimeError(f"Discovered vPC pair response for fabric {self.fabric_name!r} must contain a list in 'vpcPairs'; received: {data!r}")
            signature = tuple((record.get("switchId"), record.get("peerSwitchId")) if isinstance(record, Mapping) else (None, None) for record in page)
            if page and signature in seen_pages:
                raise RuntimeError(f"Discovered vPC pair pagination for fabric {self.fabric_name!r} repeated a page at offset {offset}.")
            seen_pages.add(signature)
            for record in page:
                if not isinstance(record, Mapping):
                    continue
                switch_id = record.get("switchId")
                peer_switch_id = record.get("peerSwitchId")
                if isinstance(switch_id, str) and isinstance(peer_switch_id, str) and switch_id and peer_switch_id:
                    keys.add(frozenset({switch_id.strip(), peer_switch_id.strip()}))
            offset = self._next_discovered_pair_offset(data, offset, len(page))
        self._discovered_pair_keys = keys
        return keys

    def preflight(self, model_instances: Sequence[ModelType]) -> None:
        """
        # Summary

        Run the shared interface preflight, then reject two unsafe ownership shapes before any mutation:

        - A config that lists the same `interface_name` under both peers of one vPC pair. With the composite
          `(switch_ip, interface_name)` identity (issue #356), those two proposed items target one ND resource.
        - A proposed physical member that current ND intent assigns to another port-channel/vPC, or that another vPC in the same task
          also claims. ND otherwise rejects the create only after the POST reaches the controller (issue #533 IFACE-006).

        Every proposed item resolves both sides of its vPC pair before any mutation. This reconciles the authoritative ``vpcPair``
        records with any peer identity echoed by interface inventory. Member-bearing items additionally read each pair member's
        already paginated/cached interface inventory once.

        ## Raises

        ### RuntimeError

        - If two (or more) proposed items share an `interface_name` and resolve to the same vPC pair.
        - If a proposed member is already owned by another parent, has inconsistent current member evidence, or is claimed by two
          proposed vPCs in the same task.
        - Propagated from `super().preflight` / `_resolve_switch_id` / `_resolve_peer_switch_id` (unresolvable switch, missing pair).
        """
        self.preflight_safety(model_instances)
        self.validate_switches_capable(model_instances)

    def _validate_unique_pair_names(self, model_instances: Sequence[ModelType]) -> None:
        """Reject one vPC name listed under both peers of the same pair."""
        items_by_name: dict[str, list[ModelType]] = {}
        for model_instance in model_instances:
            items_by_name.setdefault(model_instance.interface_name, []).append(model_instance)
        offenders: list[str] = []
        for name, items in items_by_name.items():
            if len(items) < 2:
                continue
            switch_ips_by_pair: dict[frozenset[str], list[str]] = {}
            for item in items:
                switch_id = self._resolve_switch_id(item.switch_ip)
                peer_serial = self._resolve_reciprocal_peer_switch_id(item.switch_ip, switch_id)
                switch_ips_by_pair.setdefault(frozenset({switch_id, peer_serial}), []).append(item.switch_ip)
            for switch_ips in switch_ips_by_pair.values():
                if len(switch_ips) > 1:
                    offenders.append(
                        f"{name} is listed for multiple peers ({', '.join(sorted(switch_ips))}) of the same vPC pair; list it once, under either peer"
                    )
        if offenders:
            raise RuntimeError(f"Invalid vPC config in fabric '{self.fabric_name}': " + "; ".join(sorted(offenders)))
        self._validate_members_available(model_instances)

    @staticmethod
    def _proposed_peer_members(
        model_instance: ModelType,
    ) -> tuple[tuple[int, tuple[str, ...]], ...]:
        """Return the non-empty, per-peer physical-member lists from one proposal."""

        config_data = getattr(model_instance, "config_data", None)
        network_os = getattr(config_data, "network_os", None) if config_data is not None else None
        policy = getattr(network_os, "policy", None) if network_os is not None else None
        if policy is None:
            return ()
        proposed: list[tuple[int, tuple[str, ...]]] = []
        for peer_number in (1, 2):
            members = getattr(policy, f"peer{peer_number}_member_ports", None) or []
            normalized = tuple(member for member in members if isinstance(member, str) and member)
            if normalized:
                proposed.append((peer_number, normalized))
        return tuple(proposed)

    @staticmethod
    def _claim_matches_target_vpc(claim, *, parent_name: str, peer_switch_id: str) -> bool:
        """Return whether an existing claim is the same pair-scoped vPC parent."""

        if claim.interface_type != "vpc" or claim.interface_name.lower() != parent_name.lower():
            return False
        config_data = claim.record.get("configData") or {}
        network_os = config_data.get("networkOS") or {}
        policy = network_os.get("policy") or {}
        declared_peer = policy.get("peerSwitchId")
        return declared_peer in (None, "", peer_switch_id)

    def _validate_members_available(self, model_instances: Sequence[ModelType]) -> None:
        """Reject physical members already owned by another parent.

        Proposed ``peer1`` members are scoped to the configured ``switch_ip``;
        proposed ``peer2`` members are scoped to its authoritative vPC peer.
        Existing ownership comes from ``EthernetMembershipIndex``, so reciprocal
        parent orientation and switch-local interface-name reuse follow the same
        fail-closed rules as standalone member updates.
        """

        proposals: list[tuple[ModelType, str, str, tuple[tuple[int, tuple[str, ...]], ...]]] = []
        pair_indexes: dict[frozenset[str], EthernetMembershipIndex] = {}
        for model_instance in model_instances:
            peer_members = self._proposed_peer_members(model_instance)
            if not peer_members:
                continue
            primary_switch_id = self._resolve_switch_id(model_instance.switch_ip)
            peer_switch_id = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, primary_switch_id)
            proposals.append((model_instance, primary_switch_id, peer_switch_id, peer_members))

            pair_key = frozenset({primary_switch_id, peer_switch_id})
            if pair_key in pair_indexes:
                continue
            try:
                pair_indexes[pair_key] = EthernetMembershipIndex(
                    {
                        primary_switch_id: self._switch_interfaces(primary_switch_id),
                        peer_switch_id: self._switch_interfaces(peer_switch_id),
                    },
                    peer_switch_ids={
                        primary_switch_id: peer_switch_id,
                        peer_switch_id: primary_switch_id,
                    },
                )
            except MembershipValidationError as exc:
                raise RuntimeError(f"Cannot validate vPC member ownership for pair {sorted(pair_key)!r} " f"in fabric '{self.fabric_name}': {exc}") from exc

        conflicts: list[str] = []
        task_claims: dict[tuple[str, str], tuple[frozenset[str], str]] = {}
        for (
            model_instance,
            primary_switch_id,
            peer_switch_id,
            peer_members,
        ) in proposals:
            pair_key = frozenset({primary_switch_id, peer_switch_id})
            membership_index = pair_indexes[pair_key]
            parent_name = model_instance.interface_name
            switches_by_peer = {1: primary_switch_id, 2: peer_switch_id}
            peer_by_switch = {
                primary_switch_id: peer_switch_id,
                peer_switch_id: primary_switch_id,
            }
            target_identity = (pair_key, parent_name.lower())

            for peer_number, members in peer_members:
                switch_id = switches_by_peer[peer_number]
                for member_name in members:
                    member_key = (switch_id, member_name.lower())
                    prior_target = task_claims.get(member_key)
                    if prior_target is not None and prior_target != target_identity:
                        conflicts.append(
                            f"(switch_id={switch_id}, vPC={parent_name}, member={member_name}, " f"also claimed by proposed vPC={prior_target[1]})"
                        )
                    else:
                        task_claims[member_key] = target_identity

                    claims = membership_index.claiming_parents(switch_id, member_name)
                    foreign_claims = [
                        claim
                        for claim in claims
                        if not self._claim_matches_target_vpc(
                            claim,
                            parent_name=parent_name,
                            peer_switch_id=peer_by_switch[switch_id],
                        )
                    ]
                    if foreign_claims:
                        owners = sorted({f"{claim.interface_name} ({claim.policy_type or claim.interface_type})" for claim in foreign_claims})
                        conflicts.append(f"(switch_id={switch_id}, vPC={parent_name}, member={member_name}, " f"current owner={', '.join(owners)})")
                        continue

                    current_member = membership_index.get_member(switch_id, member_name)
                    if current_member is None:
                        continue
                    try:
                        ownership = membership_index.validate(switch_id, member_name)
                    except MembershipValidationError as exc:
                        conflicts.append(
                            f"(switch_id={switch_id}, vPC={parent_name}, member={member_name}, " f"current member ownership is inconsistent: {exc})"
                        )
                        continue
                    if (
                        ownership.owner.interface_name.lower() != parent_name.lower()
                        or ownership.peer_owner is None
                        or ownership.peer_owner.switch_id != peer_by_switch[switch_id]
                        or ownership.peer_owner.interface_name.lower() != parent_name.lower()
                    ):
                        conflicts.append(
                            f"(switch_id={switch_id}, vPC={parent_name}, member={member_name}, " f"current owner={ownership.owner.interface_name})"
                        )

        if conflicts:
            raise RuntimeError(
                f"Cannot configure vPC member(s) already in use or inconsistently owned in fabric "
                f"'{self.fabric_name}': {'; '.join(conflicts)}. Remove each member from its current parent first."
            )

    def share_peer_serial_cache(self, cache: dict[str, str]) -> None:
        """Use a caller-owned peer-serial cache shared by aggregate workflow orchestrators."""
        self._peer_serial_cache = cache

    def share_discovered_pairs(self, keys: set[frozenset[str]]) -> None:
        """
        # Summary

        Seed the pair-readiness gate from an authoritative fabric-wide discovered `vpcPairs` read made by an aggregate workflow, so no
        per-orchestrator read is issued. The set is shared by reference across every vPC orchestrator of the run.

        ## Raises

        None
        """
        self._discovered_pair_keys = keys

    def _managed_policy_types(self) -> set[str]:
        """
        # Summary

        Return the set of API-side policy type values managed by this orchestrator. Subclasses must override this method
        to return their specific policy types (e.g., `{"accessVpcHost"}` for the access orchestrator).

        ## Raises

        ### NotImplementedError

        - Always, if not overridden by a subclass.
        """
        raise NotImplementedError("Subclasses must implement _managed_policy_types()")

    def _resolve_peer_switch_id(self, switch_ip: str, primary_serial: str) -> str:
        """
        # Summary

        Resolve one switch's declared peer serial from its authoritative
        ``vpcPair`` endpoint. Cache only that directed observation; a one-sided
        record is not evidence for the reverse relation. Aggregate-workflow
        orchestrators may share the directed-observation cache.

        ## Raises

        ### RuntimeError

        - If the switch is not in a vPC pair (the `vpcPair` GET returns 404 / empty body).
        - If the `vpcPair` GET returns success but omits `peerSwitchId`.
        """
        cached = self._peer_serial_cache.get(primary_serial)
        if cached:
            return cached

        peer_serial = self._fetch_peer_switch_id(switch_ip, primary_serial)
        self._peer_serial_cache[primary_serial] = peer_serial
        return peer_serial

    def _resolve_reciprocal_peer_switch_id(self, switch_ip: str, primary_serial: str) -> str:
        """Require authoritative, reciprocal endpoint evidence for a vPC pair."""

        peer_serial = self._resolve_peer_switch_id(switch_ip, primary_serial)
        reciprocal_serial = self._resolve_peer_switch_id(peer_serial, peer_serial)
        if reciprocal_serial != primary_serial:
            raise RuntimeError(
                f"vPC pair identity is not reciprocal for switch {switch_ip} (serial {primary_serial}): "
                f"primary reports {peer_serial!r}, but that peer reports {reciprocal_serial!r}"
            )
        return peer_serial

    def _validate_peer_evidence(self, switch_id: str, peer_switch_id: str, *, record_echo: bool = False) -> None:
        """Reject directed peer evidence that cannot form one reciprocal pair.

        Interface rows are only evidence for the switch that returned them. Do
        not manufacture the reverse relation from a one-sided echo; retain each
        directed observation independently and reconcile it when the peer row
        or authoritative pair endpoints are available.
        """

        outgoing = self._peer_echo_cache.get(switch_id)
        reverse_outgoing = self._peer_echo_cache.get(peer_switch_id)
        incoming_to_switch = {source for source, target in self._peer_echo_cache.items() if target == switch_id}
        incoming_to_peer = {source for source, target in self._peer_echo_cache.items() if target == peer_switch_id}
        if (
            outgoing not in (None, peer_switch_id)
            or reverse_outgoing not in (None, switch_id)
            or not incoming_to_switch.issubset({peer_switch_id})
            or not incoming_to_peer.issubset({switch_id})
        ):
            raise RuntimeError(
                f"vPC peer identity for switch {switch_id!r} and peer {peer_switch_id!r} conflicts with "
                f"interface inventory: outgoing={outgoing!r}, peer outgoing={reverse_outgoing!r}, "
                f"incoming={sorted(incoming_to_switch)!r}, peer incoming={sorted(incoming_to_peer)!r}"
            )
        if record_echo:
            self._peer_echo_cache[switch_id] = peer_switch_id

    def _fetch_peer_switch_id(self, switch_label: str, switch_id: str) -> str:
        """Fetch and validate one side of an authoritative vPC-pair relation."""

        api_endpoint = EpVpcPairGet()
        api_endpoint.fabric_name = self.fabric_name
        api_endpoint.switch_id = switch_id
        result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, not_found_ok=True)
        if not result:
            raise RuntimeError(
                f"Switch {switch_label} (serial {switch_id}) is not in a vPC pair; "
                f"create the pair via nd_manage_vpc_pair before configuring vPC interfaces."
            )
        returned_switch_id = result.get("switchId")
        if returned_switch_id not in (None, ""):
            if not isinstance(returned_switch_id, str) or returned_switch_id.strip() != switch_id:
                raise RuntimeError(f"vPC pair record requested for switch {switch_label} (serial {switch_id}) " f"declares switchId {returned_switch_id!r}")
        peer_serial = result.get("peerSwitchId")
        if not isinstance(peer_serial, str) or not peer_serial.strip():
            raise RuntimeError(f"vPC pair record for switch {switch_label} (serial {switch_id}) is missing 'peerSwitchId'; " f"received: {result!r}")
        peer_serial = peer_serial.strip()
        if peer_serial == switch_id:
            raise RuntimeError(f"vPC pair record for switch {switch_label} (serial {switch_id}) identifies the switch as its own peer")
        try:
            self._validate_peer_evidence(switch_id, peer_serial)
        except RuntimeError as exc:
            raise RuntimeError(
                f"Authoritative vPC pair identity for switch {switch_label} (serial {switch_id}) "
                f"conflicts with interface inventory: endpoint reports {peer_serial!r}: {exc}"
            ) from exc
        return peer_serial

    def _preview_verification_pairs(self, pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """Expand each submitted vPC identity to its exact two-switch preview pair.

        ND deploy accepts one switch-scoped vPC parent identity but its preview
        reports convergence for both parent copies. Use cached peer evidence from
        create/update when available; after delete, resolve the still-existing
        switch pair directly because the interface record itself is gone.
        """

        expanded: list[tuple[str, str]] = []
        for interface_name, switch_id in pairs:
            peer_switch_id = self._peer_serial_cache.get(switch_id)
            if peer_switch_id is None:
                peer_switch_id = self._resolve_reciprocal_peer_switch_id(switch_id, switch_id)
            for pair in ((interface_name, switch_id), (interface_name, peer_switch_id)):
                if pair not in expanded:
                    expanded.append(pair)
        return expanded

    def _pending_deploy_pairs(self, pairs: list[tuple[str, str]], pending_pairs: set[tuple[str, str]]) -> list[tuple[str, str]]:
        """A pending preview on either vPC peer requires the submitted parent deploy."""

        return [pair for pair in pairs if any(self._normalized_interface_pair(*peer) in pending_pairs for peer in self._preview_verification_pairs([pair]))]

    def _prepare_deploy_context(self, model_instance: ModelType, switch_id: str) -> None:
        """Require exact preview-derived child identities for a vPC deploy."""

        if not self.deploy:
            return
        self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
        # Controller echoes can use pair-wide or switch-local peer-slot order.
        # A parent-scoped preview is the only unambiguous source for the exact
        # switch identity of generated port-channel/member result rows.
        self._queue_preview_derived_discovery(model_instance.interface_name, switch_id)

    def _prepare_no_diff_deploy_context(self, model_instance: ModelType, switch_id: str) -> None:
        """Discover pending switch-side children when unchanged vPC intent has none."""

        if self.deploy:
            self._queue_preview_derived_discovery(model_instance.interface_name, switch_id)

    def _can_replay_absent_delete(self, existing_data: dict | None, switch_id: str | None = None) -> bool:  # pylint: disable=unused-argument
        """Allow only ND's structurally vPC discovery echo whose policy carries no intent (absent, or only `peerSwitchId` on ND 4.2.1)."""

        if existing_data is None:
            return True
        if existing_data.get("interfaceType") != "vpc":
            return False
        config_data = existing_data.get("configData") or {}
        network_os = config_data.get("networkOS") or {}
        return config_data.get("mode") == "unknown" and InterfaceStateSnapshot.is_intent_free_vpc_policy(network_os.get("policy"))

    def _validate_absent_vpc_delete_preview(
        self,
        preview: ResponseType,
        interface_name: str,
        switch_id: str,
        peer_switch_id: str,
        *,
        verify_ai_ebgp_members: bool = False,
    ) -> tuple[VpcDeletionPreviewPeer, ...]:
        """Prove that replay can deploy only the requested pair's staged delete.

        ND may rediscover a deployed vPC after its policy is deleted. A raw
        policy-less record alone does not prove the pending command is a
        deletion, so require an exact successful row for each authoritative
        peer, matching running vPC ID, and an exact parent removal command.
        For AI VXLAN EVPN replay, require the old channel-group removal and
        the staged role default on each former member.
        Return only immutable interface identities after every command passes;
        callers can bind this scope to their own prior ownership receipts.
        """

        match = re.fullmatch(r"vpc([0-9]+)", interface_name, re.IGNORECASE)
        if match is None:
            raise RuntimeError(f"Cannot classify absent vPC delete identity {interface_name!r}.")
        vpc_id = match.group(1)
        expected_pairs = [(interface_name, switch_id), (interface_name, peer_switch_id)]
        pending_pairs, error = self._pending_preview_pairs(preview, expected_pairs)
        if error is not None:
            raise RuntimeError(f"Cannot safely replay absent vPC delete for {expected_pairs!r}: {error}")
        if not pending_pairs:
            return ()
        if pending_pairs != {self._normalized_interface_pair(*pair) for pair in expected_pairs}:
            raise RuntimeError(f"Absent vPC delete preview is pending on only part of pair {expected_pairs!r}.")

        footprints = []
        managed_external = None
        ai_memberships = None
        for row in preview["configurationDiffs"]:
            row_switch_id = self._normalized_interface_pair(row["interfaceName"], row["switchId"])[1]
            ai_reset = ai_ebgp_reset_target(self.fabric_context, row_switch_id) if verify_ai_ebgp_members else None
            configs = row["combinedConfigs"]
            running = [item.get("config") for item in configs if item["configType"].strip().lower() == "running"]
            pending = [item.get("config") for item in configs if item["configType"].strip().lower() == "pending"]
            if len(running) != 1 or len(pending) != 1 or not isinstance(running[0], str) or not isinstance(pending[0], str):
                raise RuntimeError(f"Absent vPC delete preview lacks unique running/pending CLI for {expected_pairs!r}.")
            running_lines = [line.strip().casefold() for line in running[0].splitlines()]
            pending_lines = [line.strip().casefold() for line in pending[0].splitlines() if line.strip()]
            port_channel_ids = [po_match.group(1) for line in running_lines if (po_match := re.fullmatch(r"interface port-channel([0-9]+)", line)) is not None]
            if len(port_channel_ids) != 1 or f"vpc {vpc_id}" not in running_lines:
                raise RuntimeError(f"Absent vPC delete preview lacks one port-channel with vPC {vpc_id} on each peer.")
            po_id = port_channel_ids[0]
            if not pending_lines or pending_lines[0] != f"no interface port-channel{po_id}":
                raise RuntimeError(f"Absent vPC delete preview does not prove removal of port-channel{po_id} on both peers.")
            # A preview can include member resets as well as the parent delete.
            # Prove each member belongs to this exact port-channel in the
            # running config before accepting *any* commands beneath it.
            running_member = None
            owned_members = set()
            member_running_commands: dict[str, set[str]] = {}
            for line in running_lines:
                if (member_match := re.fullmatch(r"interface (ethernet[0-9/]+)", line)) is not None:
                    running_member = member_match.group(1)
                    member_running_commands.setdefault(running_member, set())
                elif line.startswith("interface "):
                    running_member = None
                elif running_member:
                    member_running_commands[running_member].add(line)
                    if re.fullmatch(rf"channel-group {po_id} mode (?:active|passive|on)", line):
                        owned_members.add(running_member)

            allowed_member_commands = (
                rf"no channel-group {po_id} force mode (?:active|passive|on)",
                r"no storm-control action (?:trap|shutdown)",
                r"no storm-control (?:broadcast|multicast|unicast) level .+",
                r"no switchport access vlan [0-9]+",
                r"no switchport trunk native vlan [0-9]+",
                r"no lacp rate fast",
                r"no description .+",
                r"switchport",
                r"switchport mode trunk",
                r"switchport trunk allowed vlan none",
                r"mtu [0-9]+",
                r"spanning-tree port type edge trunk",
                r"no shutdown",
            )
            pending_member = None
            reset_members = set()
            detached_members = set()
            for line in pending_lines[1:]:
                if line == "configure terminal":
                    # ND can delimit generated member-reset stanzas with a
                    # fresh configuration context. Require a new proven member
                    # header before accepting any following member commands.
                    pending_member = None
                    continue
                if (member_match := re.fullmatch(r"interface (ethernet[0-9/]+)", line)) is not None:
                    pending_member = member_match.group(1)
                    if pending_member not in owned_members:
                        raise RuntimeError(f"Absent vPC delete preview touches a non-member interface: {line!r}.")
                    reset_members.add(pending_member)
                    continue
                # TODO(4.3.1) dot1q-member-default-mtu-reset
                # Dot1q cleanup removes the member's tunnel mode and BPDU
                # filter only when its own running stanza has those settings.
                # The inherited jumbo MTU is a separate bounded reset: ND
                # omits it from scoped running CLI but emits no mtu 9216.
                dot1q_removal = (
                    "dot1qTunnelVpc" in self._managed_policy_types()
                    and pending_member in owned_members
                    and (
                        re.fullmatch(r"no (?:mtu [0-9]+|spanning-tree bpdufilter enable|switchport mode dot1q-tunnel)", line) is not None
                        and line.removeprefix("no ") in member_running_commands.get(pending_member, set())
                        or is_dot1q_default_mtu_removal(line, member_running_commands.get(pending_member, set()))
                    )
                )
                previous = member_running_commands.get(pending_member, set())
                if (
                    re.fullmatch(rf"no channel-group {po_id} force mode (?:active|passive|on)", line)
                    and line.removeprefix("no ").replace(" force ", " ") in previous
                ):
                    detached_members.add(pending_member)

                ai_default = ai_reset is not None and pending_member in detached_members and is_ai_retirement_command(line, ai_reset[0], previous)
                if ai_reset is not None and line in {"switchport mode trunk", "switchport trunk allowed vlan none"}:
                    raise RuntimeError(f"AI VXLAN EVPN vPC delete preview still stages trunk mode on {row_switch_id}/{pending_member}.")

                external_removal = False
                if (
                    ai_reset is None
                    and pending_member in detached_members
                    and (
                        line == "no switchport"
                        or (
                            (line == "no switchport mode trunk" or re.fullmatch(r"no switchport trunk allowed vlan [0-9,-]+", line))
                            and line.removeprefix("no ") in previous
                        )
                    )
                ):
                    # ND can restore a routed port when removing a managed
                    # External vPC member. Admit only the observed commands
                    # on a member whose saved channel-group was removed.
                    if managed_external is None:
                        details = self.fabric_context.fabric_details
                        management = details.get("management")
                        managed_external = (
                            details.get("name") == self.fabric_name
                            and details.get("category") == "fabric"
                            and isinstance(management, Mapping)
                            and management.get("type") == "externalConnectivity"
                            and management.get("monitoredMode") is False
                        )
                    external_removal = managed_external
                if pending_member is None or not (
                    dot1q_removal or external_removal or ai_default or any(re.fullmatch(pattern, line) for pattern in allowed_member_commands)
                ):
                    raise RuntimeError(f"Absent vPC delete preview includes an unproven command: {line!r}.")

            if ai_reset is not None and owned_members:
                if ai_memberships is None:
                    inventories = self.state_snapshot.load_switches((switch_id, peer_switch_id))
                    ai_memberships = EthernetMembershipIndex(inventories, peer_switch_ids={switch_id: peer_switch_id, peer_switch_id: switch_id})
                current = self.state_snapshot.load_switch(row_switch_id)
                if owned_members != detached_members or not all(
                    is_staged_retirement(ai_memberships, current.get(name), ai_reset, row_switch_id, name, int(po_id)) for name in owned_members
                ):
                    raise RuntimeError(f"AI VXLAN EVPN vPC deletion replay could not verify member defaults for {row_switch_id}/{interface_name}.")

            def canonical_member(name):
                return "Ethernet" + "/".join(str(int(value)) for value in name.removeprefix("ethernet").split("/"))

            footprints.append(
                VpcDeletionPreviewPeer(
                    switch_id=row_switch_id,
                    interface_name=f"port-channel{int(po_id)}",
                    running_member_ports=tuple(sorted({canonical_member(name) for name in owned_members})),
                    reset_member_ports=tuple(sorted({canonical_member(name) for name in reset_members})),
                )
            )
        return tuple(sorted(footprints, key=lambda item: item.switch_id))

    def reconcile_absent_deletes(self, model_instances: Sequence[ModelType]) -> bool:
        """Preview exact pair-scoped staged deletes before the shared replay."""

        if not self.deploy or not model_instances:
            return False
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = self._switch_interfaces(switch_id).get(model_instance.interface_name.strip().lower())
            if not self._can_replay_absent_delete(existing_data):
                continue
            peer_switch_id = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
            payload = {"interfaces": [{"interfaceName": model_instance.interface_name, "switchId": switch_id}]}
            preview = self._preview_interfaces(payload)
            if isinstance(preview, Mapping) and preview.get("configurationDiffs") == []:
                continue
            self._validate_absent_vpc_delete_preview(preview, model_instance.interface_name, switch_id, peer_switch_id)
        return super().reconcile_absent_deletes(model_instances)

    def _inject_peer_switch_id(self, payload: dict, peer_serial: str) -> dict:
        """
        # Summary

        Inject `peerSwitchId` into the nested `configData.networkOS.policy` block of an interface payload. Every vPC
        interface requires a peer serial, so a payload without a `policy` block is structurally invalid and is rejected
        here rather than silently sent to ND as a one-sided vPC.

        ## Raises

        ### RuntimeError

        - If the payload has no `configData.networkOS.policy` block to inject `peerSwitchId` into.
        """
        policy = (payload.get("configData") or {}).get("networkOS", {}).get("policy")
        if policy is None:
            raise RuntimeError(
                f"vPC interface payload is missing the 'configData.networkOS.policy' block required to inject 'peerSwitchId'; received: {payload!r}"
            )
        policy["peerSwitchId"] = peer_serial
        return payload

    def create(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Create a vPC interface configuration. Resolves `switch_ip` to a primary serial, resolves the peer serial via
        the vPC pair record, injects both into the payload, and POSTs the wrapped `interfaces` array. Queues a deploy
        for later bulk execution via `deploy_pending`.

        ## Raises

        ### RuntimeError

        - If the create API request fails.
        - If the primary switch is not in a vPC pair.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            peer_serial = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
            api_endpoint = self._configure_endpoint(self.create_endpoint(), switch_sn=switch_id)
            payload = model_instance.to_payload()
            payload["switchId"] = switch_id
            self._inject_peer_switch_id(payload, peer_serial)
            request_body = {"interfaces": [payload]}
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=request_body)
            self._prepare_deploy_context(model_instance, switch_id)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            raise RuntimeError(f"Create failed for {model_instance.get_identifier_value()}: {e}") from e

    def update(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Update a vPC interface configuration. Resolves `switch_ip` to a primary serial, resolves the peer serial via
        the vPC pair record, injects both into the payload, and PUTs the updated configuration. Queues a deploy for
        later bulk execution via `deploy_pending`.

        ## Raises

        ### RuntimeError

        - If the update API request fails.
        - If the primary switch is not in a vPC pair.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            peer_serial = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
            previous_model = kwargs.get("previous_model")
            if previous_model is not None:
                self._prepare_deploy_context(previous_model, switch_id)
                if not self._proposed_peer_members(previous_model) and not self._proposed_peer_members(model_instance):
                    self._queue_preview_derived_discovery(model_instance.interface_name, switch_id)
            api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(model_instance.interface_name)
            payload = model_instance.to_payload()
            payload["switchId"] = switch_id
            self._inject_peer_switch_id(payload, peer_serial)
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
            self._prepare_deploy_context(model_instance, switch_id)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            raise RuntimeError(f"Update failed for {model_instance.get_identifier_value()}: {e}") from e

    def _bulk_modify_payload(self, model_instance: ModelType, switch_id: str) -> dict[str, Any]:
        """Build the singular vPC body, including its authoritative peer ID."""
        peer_serial = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
        payload = super()._bulk_modify_payload(model_instance, switch_id)
        self._inject_peer_switch_id(payload, peer_serial)
        return payload

    def _bulk_full_modify_guard(self, model_instance: ModelType, current: dict[str, Any]) -> bool:
        """Keep peer-member changes and mismatched pair ownership on PUT."""
        current_policy = ((current.get("configData") or {}).get("networkOS") or {}).get("policy") or {}
        desired_policy = self._bulk_modify_payload(model_instance, current["switchId"])["configData"]["networkOS"]["policy"]
        if current_policy.get("peerSwitchId") != desired_policy.get("peerSwitchId"):
            return False
        for peer in (1, 2):
            field = f"peer{peer}MemberPorts"
            before = current_policy.get(field) or []
            after = desired_policy.get(field) or []
            if not isinstance(before, list) or not isinstance(after, list) or before or after:
                return False
        return True

    def prepare_bulk_modify_context(self, model_instance: ModelType, previous_model: ModelType | None = None) -> None:
        """Retain pair/child deploy evidence as the singular vPC update does."""
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        if previous_model is not None:
            self._prepare_deploy_context(previous_model, switch_id)
            if not self._proposed_peer_members(previous_model) and not self._proposed_peer_members(model_instance):
                self._queue_preview_derived_discovery(model_instance.interface_name, switch_id)
        self._prepare_deploy_context(model_instance, switch_id)

    def delete(self, model_instance: ModelType, **kwargs) -> None:
        """
        # Summary

        Delete a vPC interface immediately via the per-interface `DELETE /interfaces/{name}` endpoint, then queue
        a deploy for later bulk execution via `deploy_pending`. The DELETE returns 204 on success; a subsequent GET
        returns 404. The deploy pushes the removal to both peers and reverts member interfaces to their fabric
        default configuration.

        ## Raises

        ### RuntimeError

        - If the DELETE API request fails.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            # Delete is not routed through the ordinary create/update preflight.
            # Require reciprocal authoritative pair evidence here before the
            # controller receives the mutation.
            self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
            api_endpoint = self._configure_endpoint(self.delete_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(model_instance.interface_name)
            self._prepare_deploy_context(model_instance, switch_id)
            if not self._proposed_peer_members(model_instance):
                self._queue_preview_derived_discovery(model_instance.interface_name, switch_id)
            self._request(path=api_endpoint.path, verb=api_endpoint.verb, not_found_ok=True)
            self._queue_deploy(model_instance.interface_name, switch_id)
        except Exception as e:
            raise RuntimeError(f"Delete failed for {model_instance.get_identifier_value()}: {e}") from e

    @requires_bulk_support("supports_bulk_create")
    def create_bulk(self, model_instances: list[ModelType], **kwargs) -> ResponseType:
        """
        # Summary

        Create multiple vPC interfaces in bulk. Groups by primary switch and policy type, resolves the peer serial once per group,
        and sends one POST per group with all vPC interfaces in the `interfaces` array. Uses the shared interface partial-create
        recovery so every vPC explicitly accepted from a mixed response is queued for failure-path deployment.

        ## Raises

        ### RuntimeError

        - If any create API request fails.
        - If any primary switch is not in a vPC pair.
        """
        try:
            groups: dict[BulkCreateGroupKey, list[BulkCreateItem]] = {}
            for model_instance in model_instances:
                switch_id = self._resolve_switch_id(model_instance.switch_ip)
                peer_serial = self._resolve_reciprocal_peer_switch_id(model_instance.switch_ip, switch_id)
                payload = model_instance.to_payload()
                payload["switchId"] = switch_id
                self._inject_peer_switch_id(payload, peer_serial)
                self._prepare_deploy_context(model_instance, switch_id)
                group_key = BulkCreateGroupKey(
                    switch_id=switch_id,
                    policy_type=self._desired_policy_type(model_instance),
                )
                groups.setdefault(group_key, []).append(
                    BulkCreateItem(
                        interface_name=model_instance.interface_name,
                        payload=payload,
                    )
                )

            results = []
            for group_key, items in groups.items():
                results.append(self._post_bulk_create_group(group_key, items))
            return results
        except Exception as e:
            raise RuntimeError(f"Bulk create failed: {e}") from e

    def query_one(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Query a single vPC interface by name on a specific switch.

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

    def _configured_switch_ips_by_interface_name(self) -> dict[str, set[str]]:
        """
        # Summary

        Map each config `interface_name` to the set of user-supplied `switch_ip` values. A vPC interface spans two peers and ND returns
        it on both; `query_all` uses this to keep the peer copy whose IP the user actually configured, so the existing state's composite
        identifier `(switch_ip, interface_name)` matches the proposed identifier and the run stays idempotent regardless of which peer
        the user names. A set (not a single IP) because the same name may legally appear on multiple pairs (issue #356). Keys are
        canonical (lowercase) names — see `_canonical_interface_name`.

        ## Raises

        None
        """
        mapping: dict[str, set[str]] = {}
        for item in self.rest_send.params.get("config") or []:
            name = item.get("interface_name")
            switch_ip = item.get("switch_ip")
            if name and switch_ip:
                mapping.setdefault(self._canonical_interface_name(name), set()).add(switch_ip)
        return mapping

    @staticmethod
    def _canonical_interface_name(name: str) -> str:
        """
        # Summary

        Return the canonical (lowercase) form of a vPC interface name. The vPC models lowercase `interface_name` on validation
        (`VPC501` -> `vpc501`, matching what ND echoes), but `query_all` reads the user config raw from `rest_send.params`, so both
        the configured names and the response names must pass through this one canonicalizer before they are compared; otherwise a
        mixed-case config never matches its own echo and the dedup falls back to the wrong peer (PR #411 review).

        ## Raises

        None
        """
        return name.lower()

    @staticmethod
    def _policy_type(iface: dict) -> str | None:
        """
        # Summary

        Return `configData.networkOS.policy.policyType` for an interface dict, tolerating a missing or null value at
        any level of the nested chain (ND occasionally returns `configData: null`).

        ## Raises

        None
        """
        config_data = iface.get("configData") or {}
        network_os = config_data.get("networkOS") or {}
        policy = network_os.get("policy") or {}
        return policy.get("policyType")

    def _pair_key(self, iface: dict, switch_ip: str, switch_id: str) -> frozenset[str]:
        """
        # Summary

        Return the unordered vPC pair discriminator for an interface record: `frozenset({switchId, peerSwitchId})`. The two peer copies
        of one vPC interface carry the same set (only the orientation swaps), while same-name interfaces on different pairs carry
        disjoint sets (issue #356).

        When the echo omits `peerSwitchId` (the OpenAPI schema does not mark it required, so this is a schema-valid shape) the peer is
        resolved from the authoritative `vpcPair` endpoint via `_resolve_peer_switch_id` (cached per switch, so the degraded path costs
        at most one extra GET per switch). A per-switch singleton key is NOT an acceptable fallback: if even one of the two peer echoes
        lacked the field, the copies would key on `{A}` vs `{A, B}`, both would survive dedup, and `state: overridden` would delete the
        pair-wide interface through the "unconfigured" peer (PR #411 review). If the pair cannot be resolved, this raises and
        `query_all` fails closed before any override deletion can be computed.

        ## Raises

        ### RuntimeError

        - Propagated from `_resolve_peer_switch_id` when `peerSwitchId` is absent and the switch is not in a vPC pair (or the
          `vpcPair` record itself omits `peerSwitchId`).
        """
        config_data = iface.get("configData") or {}
        network_os = config_data.get("networkOS") or {}
        policy = network_os.get("policy") or {}
        raw_peer_switch_id = policy.get("peerSwitchId")
        if raw_peer_switch_id in (None, ""):
            peer_switch_id = self._resolve_peer_switch_id(switch_ip, switch_id)
        else:
            if not isinstance(raw_peer_switch_id, str) or not raw_peer_switch_id.strip():
                raise RuntimeError(f"vPC interface {iface.get('interfaceName')!r} on switch {switch_id!r} has an invalid peerSwitchId")
            peer_switch_id = raw_peer_switch_id.strip()
            if peer_switch_id == switch_id:
                raise RuntimeError(f"vPC interface {iface.get('interfaceName')!r} on switch {switch_id!r} identifies itself as its peer")
            authoritative_peer = self._peer_serial_cache.get(switch_id)
            if authoritative_peer is not None and peer_switch_id != authoritative_peer:
                raise RuntimeError(
                    f"vPC interface {iface.get('interfaceName')!r} peerSwitchId {peer_switch_id!r} conflicts with "
                    f"the authoritative vpcPair peer {authoritative_peer!r} for switch {switch_id!r}"
                )
            try:
                self._validate_peer_evidence(switch_id, peer_switch_id, record_echo=True)
            except RuntimeError as exc:
                raise RuntimeError(f"vPC interface {iface.get('interfaceName')!r} has non-reciprocal peer identity: {exc}") from exc
        return frozenset({switch_id, peer_switch_id})

    def _managed_vpc_interfaces(self, switch_ip: str, switch_id: str, managed_types: set[str]) -> list[dict]:
        """
        # Summary

        Read one switch's complete shared interface inventory and return the vPC interfaces whose policy type this orchestrator manages,
        each enriched with the `switchIp` of the switch it was read from. The shared reader paginates, validates identities, and publishes
        its cache only after the full collection succeeds.

        ## Raises

        ### Exception

        - If the paginated interface-list request or completeness validation fails (propagated to `query_all`'s wrapper).
        """
        interfaces = self._switch_interfaces(switch_id).values()
        managed = [dict(iface) for iface in interfaces if iface.get("interfaceType") == "vpc" and self._policy_type(iface) in managed_types]
        for iface in managed:
            iface["switchIp"] = switch_ip
        return managed

    def query_all(
        self,
        model_instance: ModelType | None = None,
        gathered_filters: list[dict] | None = None,
        **kwargs,
    ) -> ResponseType:
        """
        # Summary

        Validate the fabric context and query interfaces, filtering for vPC interfaces with policy types managed by
        this orchestrator (as defined by `_managed_policy_types()`).

        For management states, the set of switches queried is determined by `_switches_to_query`: fabric-wide for
        `state: overridden`, and limited to switches named in the user config for all other states. For gathered
        state, the query plan is built from gathered filters and server-side Lucene expressions.

        Runs `validate_prerequisites` on first call to ensure the fabric exists and is modifiable before returning any data.

        Each returned interface dict is enriched with a `switchIp` field so that the model can be constructed with the
        composite identifier `(switch_ip, interface_name)`.

        Dedup is keyed on `(interfaceName, frozenset({switchId, peerSwitchId}))`, not `interfaceName` alone, so that two vPC pairs in
        the same fabric may legally reuse the same vPC interface name (issue #356). An echo that omits `peerSwitchId` has its pair
        resolved from the `vpcPair` endpoint; if that fails the whole query fails closed (see `_pair_key`).

        ## Raises

        ### RuntimeError

        - If the fabric does not exist on the target ND node.
        - If the fabric is in deployment-freeze mode and the state mutates configuration.
        - If the query API request fails.
        - If an interface echo omits `peerSwitchId` and its switch's vPC pair cannot be resolved.
        """
        managed_types = self._managed_policy_types()
        try:
            self.validate_prerequisites()
            if gathered_filters is not None and self.gathered_lucene_spec is not None:
                return self._query_all_for_gathered(gathered_filters, managed_types)

            configured_ips_by_name = self._configured_switch_ips_by_interface_name()
            # TODO(4.2.1) vpc-interface-dual-peer-duplicate
            # ND returns each vPC interface TWICE — once per peer switch — with identical configData. Dedupe on
            # (interfaceName, frozenset({switchId, peerSwitchId})): one pair's two copies share the unordered set and
            # collapse, while same-name interfaces on DIFFERENT pairs have disjoint sets and stay distinct (two pairs
            # may legally reuse a vPC id — the vpcId pool is devicePair-scoped; issue #356). When the interface is in
            # the user config, keep the peer whose switchIp the user supplied so idempotency holds regardless of which
            # peer they name; otherwise keep the alphabetically-lower switchId for a stable representative. Names are
            # canonicalized (lowercase) on both sides so a mixed-case config still matches its echo. Without this
            # dedupe, `_manage_override_deletions` would see the peer-side copy as "not in proposed" and queue a
            # spurious delete.
            interfaces_by_key: dict[tuple[str, frozenset[str]], tuple[str, dict]] = {}
            for switch_ip, switch_id in self._switches_to_query().items():
                for iface in self._managed_vpc_interfaces(switch_ip, switch_id, managed_types):
                    raw_name = iface.get("interfaceName")
                    if raw_name is None:
                        continue
                    name = self._canonical_interface_name(raw_name)
                    key = (name, self._pair_key(iface, switch_ip, switch_id))
                    existing = interfaces_by_key.get(key)
                    if self._prefers_candidate(name, switch_id, switch_ip, existing, configured_ips_by_name):
                        interfaces_by_key[key] = (switch_id, iface)
            return [entry[1] for entry in interfaces_by_key.values()]
        except Exception as e:
            raise RuntimeError(f"Query all failed: {e}") from e

    def _query_all_for_gathered(self, gathered_filters: list[dict], managed_types: set[str]) -> list[dict]:
        """Query gathered candidates through Lucene, apply exact local matching, then deduplicate vPC peer copies."""
        interfaces_by_name: dict[tuple[str, frozenset[str]], tuple[str, dict]] = {}
        for switch_ip, (switch_id, expressions) in self._build_gathered_query_plan(gathered_filters).items():
            for expression in expressions:
                for interface in self._query_interfaces_with_lucene(switch_id, expression):
                    if interface.get("interfaceType") != "vpc" or self._policy_type(interface) not in managed_types:
                        continue

                    name = interface.get("interfaceName")
                    if name is None:
                        continue

                    interface["switchIp"] = switch_ip
                    candidate = self.model_class.from_response(interface).to_config()
                    if gathered_filters and not any(self.model_class.matches_gathered_filter(criteria, candidate) for criteria in gathered_filters):
                        continue

                    name = self._canonical_interface_name(name)
                    interface_key = (name, self._pair_key(interface, switch_ip, switch_id))
                    existing = interfaces_by_name.get(interface_key)
                    if self._prefers_candidate(name, switch_id, switch_ip, existing, {}):
                        interfaces_by_name[interface_key] = (switch_id, interface)

        return [entry[1] for entry in interfaces_by_name.values()]

    @staticmethod
    def _prefers_candidate(
        name: str,
        switch_id: str,
        switch_ip: str,
        existing: tuple[str, dict] | None,
        configured_ips_by_name: dict[str, set[str]],
    ) -> bool:
        """
        # Summary

        Decide whether a newly-seen per-peer copy of a vPC interface should replace the one already kept for its dedup key. Prefer the
        peer whose `switch_ip` the user configured (idempotency); when neither peer is the configured one (or the interface is not in
        config, e.g. an `overridden` deletion candidate), prefer the alphabetically-lower `switch_id` for a stable representative. The
        two candidates for one key are always the two peers of one pair (issue #356 keys dedup on the unordered pair set).

        ## Raises

        None
        """
        if existing is None:
            return True
        configured_ips = configured_ips_by_name.get(name, set())
        if configured_ips:
            if switch_ip in configured_ips:
                return True
            if existing[1].get("switchIp") in configured_ips:
                return False
        return switch_id < existing[0]
