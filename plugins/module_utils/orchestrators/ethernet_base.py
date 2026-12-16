# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

# pyright: reportAttributeAccessIssue=false
# ModelType is NDBaseModel which lacks interface-specific fields (switch_ip,
# interface_name, config_data). Concrete subclasses always bind ModelType to a
# model that provides these fields, so the accesses are safe at runtime.

"""
Base orchestrator for ethernet interface modules on Nexus Dashboard.

This module provides `EthernetBaseOrchestrator`, which implements shared CRUD operations
for all ethernet interface types (accessHost, trunkHost, routed, etc.) via the ND Manage
Interfaces API. Type-specific orchestrators inherit from this base and provide their own
`model_class` and `_managed_policy_types()`.

Inherits shared interface lifecycle operations (deploy queuing, fabric validation, switch
resolution) from `NDBaseInterfaceOrchestrator` and adds ethernet-specific functionality:
- Normalize-based deletion (physical interfaces cannot be deleted via remove/DELETE)
- Port-channel membership enforcement with a whitelisted field set
- Fabric-wide `query_all()` with per-type policy filtering
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import quote

logger = logging.getLogger(__name__)

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import (
    NDEndpointBaseModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics import EpManageFabricsGet
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_switches_vpc_pair import (
    EpVpcPairGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import (
    EpManageInterfacesGet,
    EpManageInterfacesListGet,
    EpManageInterfacesNormalize,
    EpManageInterfacesPost,
    EpManageInterfacesPut,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_links import (
    EpManageLinksListGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_reset import (
    ai_ebgp_reset_payload,
    ai_ebgp_reset_target,
    matches_ai_ebgp_reset,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_membership import (
    EthernetMembershipIndex,
    MissingPeerIdentityError,
    MissingPeerInventoryError,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import (
    ResetMode,
    is_default_routed_host_policy,
    reset_mode_for_role,
    reset_policy_type,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_common import (
    normalize_ethernet_interface_name,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_member_interface import (
    MemberPolicyDisposition,
    build_member_update_payload,
    classify_member_policy,
    get_member_policy_descriptor,
    normalize_safe_member_updates,
    parse_member_interface_response,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import XeEthernetRoutedPolicyModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_trunk_host_interface import (
    XeEthernetTrunkHostPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.interface_default_config import (
    ROUTED_SIBLING_RESET_FIELDS,
    InterfaceDefaultConfig,
    InterfaceDefaultPolicyModel,
    has_retained_reset_auto_negotiation,
    has_typed_routed_sibling_residue,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import (
    DeferredDeleteRequestGroup,
    NDBaseInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import (
    ResponseType,
)

ModelType = NDBaseModel


@dataclass(frozen=True)
class MemberUpdateIntent:
    """Original caller intent retained while the state machine merges a planning projection."""

    requested_state: str
    effective_state: str
    requested_fields: frozenset[str]
    requested_values: dict[str, Any]


class EthernetBaseOrchestrator(NDBaseInterfaceOrchestrator[ModelType]):
    """
    # Summary

    Base orchestrator for ethernet interface CRUD operations on Nexus Dashboard.

    Provides shared logic for all ethernet interface types. Subclasses must set `model_class` and implement
    `_managed_policy_types()` to define which policy types they manage.

    Supports configuring interfaces across multiple switches in a single task. Each config item
    includes a `switch_ip` that is resolved to a `switchId` via `FabricContext`.

    Mutation methods (`create`, `update`) enforce port-channel membership restrictions and queue deploys
    for bulk execution. Call `deploy_pending` after all mutations are complete.

    ## IOS-XE contract (shared by every ethernet module; issues #447, #534, #535)

    - `create_bulk` groups by `(switch_id, policy_type)`, never by switch alone (issue #409).
    - Under `state: overridden`, IOS-XE interfaces are merge-only: `query_all` drops every `ios-xe` interface the task does not
      name, so the state machine never computes delete intent for them, and `delete_bulk` skips any that still arrive.
    - An IOS-XE interface the user names under `state: deleted` is reset by a per-interface PUT carrying the defaults-only policy
      for its switch role (`_xe_reset_payload`: `iosXeTrunkHost` on leaf-like roles, `iosXeRoutedHost` on spine and border roles),
      flushed by `remove_pending` ahead of the NX-OS normalize/reset queues and tracked in `_pending_xe_resets`.
      `interfaceActions/normalize` cannot be used: its body is the NX-shaped `int_trunk_host` template. `_check_xe_fabric_link`
      refuses an XE fabric-link endpoint before it is queued.
    - IOS-XE fabric ownership is not visible on the interface record: a fabric-link endpoint can read as a plain defaults-only
      `iosXeRoutedHost` (lab-verified 2026-09-03: WAN1 `GigabitEthernet3`, endpoint of the ISN->SITE2 `ebgpVrfLite` link), which
      is in `CONVERTIBLE_POLICY_TYPES`. So `_check_fabric_ownership` (create/update/preflight) and the XE delete path additionally
      consult the fabric's links (`_fabric_link_endpoints`, `GET /api/v1/manage/links?fabricName=`, fetched once per run and only
      when an IOS-XE interface is written) and refuse an endpoint of a link carrying an ND link policy. This applies to EVERY
      host-facing module, not only routed: an access or trunk task naming a Catalyst uplink would otherwise replace the link's
      intent with `iosXeAccess` / `iosXeTrunkHost` and deploy it (PR #558 review).

    ## Raises

    ### RuntimeError

    - Via `validate_prerequisites` if the fabric does not exist, or is in deployment-freeze mode for a state
      that mutates configuration.
    - Via `_resolve_switch_id` if no switch matches the given IP in the fabric.
    - Via `_check_port_channel_restrictions` if a non-whitelisted field is modified on a port-channel member.
    - Via `create` if the create API request fails.
    - Via `update` if the update API request fails.
    - Via `remove_pending` if the bulk normalize API request fails.
    - Via `deploy_pending` if the bulk deploy API request fails.
    - Via `query_one` if the query API request fails.
    - Via `query_all` if the query API request fails.
    """

    supports_bulk_create: ClassVar[bool] = True
    # ND 4.3.1 accepts the singular PUT body through bulk modify. Member and
    # fabric-owned policies remain excluded by the existing preflight guards.
    supports_bulk_full_modify: ClassVar[bool] = True
    supports_bulk_delete: ClassVar[bool] = True
    deferred_delete_queue_names: ClassVar[frozenset[str]] = frozenset({"normalize", "reset", "platform_reset"})

    create_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPost
    update_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesPut
    delete_endpoint: type[NDEndpointBaseModel] = NDEndpointBaseModel  # unused; delete() uses bulk normalize
    query_one_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesGet
    query_all_endpoint: type[NDEndpointBaseModel] = EpManageInterfacesListGet
    create_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesPost
    # TODO(4.2.1) physical-interface-delete-unsupported
    # Physical ethernet interfaces cannot be deleted: interfaceActions/remove silently no-ops and the per-interface
    # DELETE returns HTTP 500, so delete is implemented as interfaceActions/normalize with the full int_trunk_host
    # template body (InterfaceDefaultConfig), which resets the interface and drops it from type-specific query filters.
    delete_bulk_endpoint: type[NDEndpointBaseModel] | None = EpManageInterfacesNormalize

    PORT_CHANNEL_MODIFIABLE_FIELDS: ClassVar[set[str]] = {
        "description",
        "admin_state",
        "extra_config",
    }
    MEMBER_FAMILY: ClassVar[str] = ""
    # Conservative client request bound; the endpoint schema declares no maximum.
    RESET_NEGOTIATION_PREVIEW_ITEMS: ClassVar[int] = 100
    MEMBER_PLANNING_SHAPES: ClassVar[dict[tuple[str, str], tuple[str, str]]] = {
        ("access", "nx-os"): ("access", "accessHost"),
        ("access", "ios-xe"): ("access", "iosXeAccess"),
        ("trunk", "nx-os"): ("trunk", "trunkHost"),
        ("trunk", "ios-xe"): ("trunk", "iosXeTrunkHost"),
        ("routed", "nx-os"): ("routed", "routedHost"),
        ("routed", "ios-xe"): ("routed", "iosXeRoutedHost"),
    }
    MEMBER_SAFE_FIELD_ALIASES: ClassVar[dict[str, str]] = {
        "admin_state": "adminState",
        "description": "description",
        "extra_config": "extraConfig",
    }

    # Policy types a create/update may OVERWRITE on an existing interface: the host-facing ethernet policy types a user can create
    # through the ND 4.2.1 create-side OpenAPI discriminators (`createInterfaceEthernet{Trunk,Access,Routed,Pvlan,Dot1qTunnel,
    # Unmanaged}{Nexus,Xe}Type`, `policyType` mappings), minus `userDefined` and minus the fabric-provisioned types those mappings also
    # list for IOS-XE (`iosXeNumbered`, `csrMultisiteIfcMember`, `iosXeInternalL3PoMember`, the stackwise link types). Everything
    # else on the wire (`numbered`, `unnumbered`, `vrfLiteLinkMember`, `multiSiteLinkMember`, `vpcPeerKeepAlive`, `mplsUplink`, ...)
    # is fabric-owned link intent that ND stamps on the interface itself (lab-verified 2026-09-03, ND 4.2.1: SITE1 leaf->spine links
    # carry `numbered`, the BGW VRF-Lite member `vrfLiteLinkMember`, the multisite underlay member `multiSiteLinkMember`), and a
    # mistyped `interface_name` must not be able to replace it. See `_check_fabric_ownership` (PR #550 review).
    CONVERTIBLE_POLICY_TYPES: ClassVar[frozenset[str]] = frozenset(
        {
            # NX-OS trunk / access / pvlan / dot1q-tunnel / monitor
            "trunkHost",
            "classicHost",
            "ipfmTrunkHost",
            "dataBrokerHost",
            "dataBrokerPoMember",
            "accessHost",
            "ipfmAccessHost",
            "pvlanHost",
            "dot1qTunnelHost",
            "monitor",
            # NX-OS routed
            "routedHost",
            "endPointLocator",
            "ipfmL3Port",
            "dataBrokerL3Host",
            # IOS-XE host-facing
            "iosXeTrunkHost",
            "iosXeAccess",
            "iosXeMonitor",
            "iosXeRoutedHost",
        }
    )

    # The defaults-only policy an IOS-XE interface is reset to under `state: deleted` (`_xe_reset_payload`) is chosen by reset mode,
    # and the mode comes from the switch role, not from the module (issue #723): `trunk` -> `iosXeTrunkHost`, `routed` ->
    # `iosXeRoutedHost`. Both bodies are accepted on either role's switch (lab-verified 2026-12-01 on the CAMPUS1 Catalyst 9000v leaf
    # and spine, ND 4.2.1 and 4.3.1).
    # TODO(4.3.1) ethernet-create-required-fields-431
    # ND 4.3.1 rejects the XE reset PUT unless it carries the policy's template-required fields (`allowedVlans`, `mtu` for
    # iosXeTrunkHost; `mtu` for iosXeRoutedHost), where 4.2.1 accepted the defaults-only body and injected them on the echo.
    # Lab-verified 2026-09-14 on the CAMPUS1 Catalyst 9000v (400 without, 204 with). Sourced from the XE policy models'
    # `payload_defaults` so the reset body and the create body share one table; the values are the template defaults, so the
    # reset lands on the same unconfigured-default signature on both releases.
    XE_RESET_POLICY_DEFAULTS_BY_MODE: ClassVar[dict[ResetMode, dict[str, Any]]] = {
        "trunk": XeEthernetTrunkHostPolicyModel.payload_defaults,
        "routed": XeEthernetRoutedPolicyModel.payload_defaults,
    }

    def model_post_init(self, __context) -> None:
        """
        # Summary

        Initialize ethernet-specific mutable private state after Pydantic model construction. Extends
        `NDBaseInterfaceOrchestrator.model_post_init` to add the normalize, reset, and IOS-XE reset queues (initialized
        the same way as the sibling `_pending_deploys` / `_pending_removes` queues) and the lazily populated fabric-link
        endpoint cache (`_fabric_link_endpoints_cache`, `None` until `_fabric_link_endpoints` first fetches the links).

        ## Raises

        None
        """
        super().model_post_init(__context)
        self._pending_normalizes: list[tuple[str, str]] = []
        self._pending_resets: list[tuple[str, str]] = []
        self._pending_xe_resets: list[tuple[str, str]] = []
        self._fabric_link_endpoints_cache: dict[tuple[str, str], dict] | None = None
        self._discovered_fabric_link_endpoints_cache: dict[tuple[str, str], dict] | None = None
        self._fabric_link_evidence_generation: int | None = None
        self._fabric_link_cache_provider: EthernetBaseOrchestrator | None = None
        # Flipped for the rest of the run once the controller rejects the template's empty `description` (ND 4.3.1); see
        # `_post_normalize`.
        self._normalize_omits_description: bool = False
        self._member_records: dict[tuple[str, str], dict] = {}
        self._member_intents: dict[tuple[str, str], MemberUpdateIntent] = {}
        self._new_member_patch_owners: dict[tuple[str, str], tuple[str, str, str]] = {}
        self._validated_member_ownership: dict[tuple[str, str], Any] = {}
        self._membership_index_cache = None
        self._membership_index_inventory_switches: frozenset[str] = frozenset()
        self._member_peer_serial_cache: dict[str, str] = {}
        self._staged_detachment_pair_checked: set[str] = set()
        self._staged_detachment_generation: int = 0
        self._reset_auto_negotiation_retained: set[tuple[str, str]] = set()
        self._reset_auto_negotiation_repairs: set[tuple[str, str]] = set()
        self._reset_auto_negotiation_checked: set[tuple[str, str]] = set()
        self._reset_auto_negotiation_deploy_blocks: set[tuple[str, str]] = set()
        self._reset_negotiation_preview_cache_provider: EthernetBaseOrchestrator | None = None
        self._reset_negotiation_fabric_preview: dict[str, dict] | None = None
        self._reset_negotiation_fabric_validated: set[str] = set()
        self._bounded_workflow_reset_evidence = False
        self._reset_negotiation_fabric_blocks: dict[tuple[str, str], dict[str, list[str]]] = {}
        self._reset_negotiation_interface_preview: dict[tuple[str, str], dict[str, list[str]]] = {}
        self._reset_negotiation_preview_markers: dict[tuple[str, str], tuple[int, int]] = {}
        self._reset_negotiation_preview_scope: dict[tuple[str, str], tuple[str, str, tuple[int, int]]] = {}
        self._reset_negotiation_preview_epoch: set[tuple[str, str]] | None = None

    def _managed_policy_types(self) -> set[str]:
        """
        # Summary

        Return the set of API-side policy type values managed by this orchestrator. Subclasses must override this method
        to return their specific policy types (e.g., `{"accessHost"}` for the access orchestrator).

        ## Raises

        ### NotImplementedError

        - Always, if not overridden by a subclass.
        """
        raise NotImplementedError("Subclasses must implement _managed_policy_types()")

    def _queue_normalize(self, interface_name: str, switch_id: str) -> None:
        """
        # Summary

        Queue an `(interface_name, switch_id)` pair for deferred normalization. Call `remove_pending` after all mutations
        are complete to normalize in bulk via `interfaceActions/normalize`.

        ## Raises

        None
        """
        pair = (interface_name, switch_id)
        if pair not in self._pending_normalizes:
            self._pending_normalizes.append(pair)

    @property
    def pending_normalizes(self) -> tuple[tuple[str, str], ...]:
        """Return an immutable view of physical interfaces queued for normalization."""
        return tuple(self._pending_normalizes)

    def queue_normalize_targets(self, targets: Sequence[tuple[str, str]]) -> None:
        """Add pre-resolved physical-interface targets to the normalize queue."""
        for interface_name, switch_id in targets:
            self._queue_normalize(interface_name, switch_id)

    def _queue_reset(self, interface_name: str, switch_id: str) -> None:
        """
        # Summary

        Queue an `(interface_name, switch_id)` pair for deferred per-interface PUT-as-replace reset. Used when the existing
        wire state carries one of `InterfaceDefaultConfig.UNRESETTABLE_FIELDS` (`bandwidth`, `debounceLinkupTimer`,
        `inheritBandwidth`) — the normalize endpoint cannot clear those, so the orchestrator falls back to a per-interface
        PUT with a minimal body that lets ND apply schema defaults. Call `remove_pending` after all mutations are complete
        to flush the queue.

        ## Raises

        None
        """
        pair = (interface_name, switch_id)
        if pair not in self._pending_resets:
            self._pending_resets.append(pair)

    @property
    def pending_resets(self) -> tuple[tuple[str, str], ...]:
        """Return an immutable view of physical interfaces queued for PUT-as-replace reset."""
        return tuple(self._pending_resets)

    def queue_reset_targets(self, targets: Sequence[tuple[str, str]]) -> None:
        """Add pre-resolved physical-interface targets to the reset queue."""
        for interface_name, switch_id in targets:
            self._queue_reset(interface_name, switch_id)

    def _queue_xe_reset(self, interface_name: str, switch_id: str) -> None:
        """
        # Summary

        Queue an IOS-XE interface for deferred per-interface reset via `remove_pending`. Deduplicates on the
        `(interface_name, switch_id)` pair like the sibling queues.

        ## Raises

        None
        """
        pair = (interface_name, switch_id)
        if pair not in self._pending_xe_resets:
            self._pending_xe_resets.append(pair)

    @classmethod
    def _xe_reset_payload(cls, interface_name: str, switch_id: str, mode: ResetMode) -> dict:
        """
        # Summary

        Build the per-interface PUT body that resets an IOS-XE interface to the default for reset `mode`: a defaults-only
        `iosXeTrunkHost` (`trunk`) or `iosXeRoutedHost` (`routed`) policy carrying only `adminState` plus the template-required fields
        in `XE_RESET_POLICY_DEFAULTS_BY_MODE`. ND injects the remaining schema defaults (`speed: "auto"`, ...) on the echo, landing the
        interface on the unconfigured-default signature so it leaves the module's managed scope.

        ## Raises

        ### KeyError

        - If `mode` is not a supported reset mode.
        """
        # TODO(4.2.1) c8000v-rejects-per-port-mtu
        # interfaceActions/normalize is structurally unusable for IOS-XE: its body requires mtu (schema validation
        # rejects an mtu-less body) and C8000V rejects the per-port mtu it carries. The lab-verified reset recipe is
        # this per-interface PUT (HTTP 204; probe 2026-07-27 with mtu omitted). ND 4.3.1 now requires the template-required
        # fields on this PUT too (`XE_RESET_POLICY_DEFAULTS_BY_MODE`, issue #564); the C8000V rejection was observed on the normalize
        # template only, and create/update PUTs carrying mtu succeeded on it in the same 2026-07-27 session.
        return {
            "interfaceName": interface_name,
            "interfaceType": "ethernet",
            "switchId": switch_id,
            "configData": {
                "mode": mode,
                "networkOS": {
                    "networkOSType": "ios-xe",
                    "policy": {
                        "policyType": reset_policy_type(mode, "ios-xe"),
                        "adminState": True,
                        **cls.XE_RESET_POLICY_DEFAULTS_BY_MODE[mode],
                    },
                },
            },
        }

    def share_fabric_link_cache(self, provider: EthernetBaseOrchestrator) -> None:
        """Share lazy Ethernet fabric-link and reset-preview discovery across the workflow."""
        self._fabric_link_cache_provider = None if provider is self else provider
        self._reset_negotiation_preview_cache_provider = None if provider is self else provider

    def _fabric_link_endpoints(self, *, include_discovered: bool = False) -> dict[tuple[str, str], dict]:
        """
        # Summary

        Return the `(switch_id, lower-cased interface_name)` endpoints of every link in the fabric that carries an ND link policy
        (`configData.policyType`, e.g. `numbered`, `ebgpVrfLite`, `multisiteUnderlay`), each mapped to its link record. Links without a
        policy are discovered-only neighbor adjacencies (lab-verified 2026-09-03: leaf->ToR uplinks, vPC peer links) with no ND intent
        on the interface, so they do not make an interface fabric-owned. Both ends of a link are indexed, so a link another fabric
        owns that terminates on this fabric's switch is found under this fabric's listing. With `include_discovered=True`, also
        protect every observed endpoint without a controller policy and require complete pagination evidence.

        Fetched once per topology-evidence generation via `GET /api/v1/manage/links?fabricName=`, following `meta.counts.remaining` pagination
        with `offset`. The default lookup treats HTTP 404 or an empty `links[]` response as a fabric with no links.

        ## Raises

        ### RuntimeError

        - Via `_request` if the links query fails with a non-404 status.
        """
        if self._fabric_link_cache_provider is not None:
            if include_discovered:
                return self._fabric_link_cache_provider._fabric_link_endpoints(include_discovered=True)
            return self._fabric_link_cache_provider._fabric_link_endpoints()
        generation = self.state_snapshot.topology_generation
        if self._fabric_link_evidence_generation != generation:
            self._fabric_link_endpoints_cache = None
            self._discovered_fabric_link_endpoints_cache = None
            self._fabric_link_evidence_generation = generation
        cached = self._discovered_fabric_link_endpoints_cache if include_discovered else self._fabric_link_endpoints_cache
        if cached is not None:
            return cached
        endpoints: dict[tuple[str, str], dict] = {}
        offset = 0
        expected_total: int | None = None
        seen_links: set[str] = set()
        for _page in range(10000):
            api_endpoint = EpManageLinksListGet()
            api_endpoint.endpoint_params.fabric_name = self.fabric_name
            if offset:
                api_endpoint.endpoint_params.offset = offset
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, not_found_ok=True)
            links = result.get("links") if isinstance(result, dict) else None
            meta = (result.get("meta") or result.get("metadata") or {}) if isinstance(result, dict) else {}
            counts = meta.get("counts") or {}
            remaining = counts.get("remaining")
            if include_discovered:
                total = counts.get("total")
                # Reject booleans in pagination counts.
                if (
                    not isinstance(links, list)
                    or type(total) is not int  # pylint: disable=unidiomatic-typecheck
                    or type(remaining) is not int  # pylint: disable=unidiomatic-typecheck
                    or remaining < 0
                    or total != offset + len(links) + remaining
                    or (expected_total is not None and total != expected_total)
                    or (remaining and not links)
                ):
                    raise ValueError("AI VXLAN EVPN interface removal requires complete fabric link pagination")
                expected_total = total
            links = links if isinstance(links, list) else []
            for link in links:
                if include_discovered:
                    link_id = link.get("linkId") if isinstance(link, dict) else None
                    if not isinstance(link_id, str) or not link_id.strip() or link_id in seen_links:
                        raise ValueError("AI VXLAN EVPN interface removal requires unique fabric link identities")
                    seen_links.add(link_id)
                elif not isinstance(link, dict) or not (link.get("configData") or {}).get("policyType"):
                    continue
                for side in ("src", "dst"):
                    switch_id = link.get(f"{side}SwitchId")
                    interface_name = link.get(f"{side}InterfaceName")
                    if isinstance(switch_id, str) and switch_id.strip() and isinstance(interface_name, str) and interface_name.strip():
                        if include_discovered:
                            interface_name = normalize_ethernet_interface_name(interface_name)
                        endpoints[(switch_id, interface_name.lower())] = link
                    elif include_discovered:
                        raise ValueError("AI VXLAN EVPN interface removal requires exact fabric link endpoints")
            if not links or not isinstance(remaining, int) or remaining <= 0:
                break
            offset += len(links)
        else:
            raise ValueError("Fabric link pagination exceeded its limit")
        if include_discovered:
            self._discovered_fabric_link_endpoints_cache = endpoints
        else:
            self._fabric_link_endpoints_cache = endpoints
        return endpoints

    def _check_xe_fabric_link(self, model_instance: ModelType, existing_data: dict | None = None) -> None:
        """
        # Summary

        Refuse to write an IOS-XE interface that is an endpoint of a fabric link carrying an ND link policy. Such an interface is
        fabric-owned even when its own record reads as a plain `iosXeRoutedHost` (see the class docstring), so policy type alone cannot
        express its ownership and the fabric links are consulted (`_fabric_link_endpoints`, fetched once per run). Shared by the
        create/update guard (`_check_fabric_ownership`) and the delete path (`preflight_delete`, `delete`, `delete_bulk`): the XE reset
        PUT would rewrite the endpoint's interface record underneath the link just like a host-policy overwrite would (PR #550 and
        PR #558 reviews). No-op for non-IOS-XE models, so NX-OS-only runs never fetch the links.

        ## Raises

        ### RuntimeError

        - If the IOS-XE interface is an endpoint of a fabric link that carries an ND link policy.
        - Via `_fabric_link_endpoints` if the links query fails.
        """
        if not self._model_is_ios_xe(model_instance) and not (existing_data is not None and self._is_ios_xe(existing_data)):
            return
        switch_ip = str(getattr(model_instance, "switch_ip", "") or "")
        interface_name = str(getattr(model_instance, "interface_name", "") or "")
        switch_id = self._resolve_switch_id(switch_ip)
        link = self._fabric_link_endpoints().get((switch_id, interface_name.lower()))
        if link is None:
            return
        # Pylint 3.3.1 can misread string keys inside Python 3.11 f-strings.
        # pylint: disable=implicit-str-concat
        raise RuntimeError(
            f"Interface {interface_name} on switch {switch_ip} is an endpoint of fabric link "
            f"{link.get('linkId')} ({(link.get('configData') or {}).get('policyType')}: {link.get('srcSwitchName')} "
            f"{link.get('srcInterfaceName')} -> {link.get('dstSwitchName')} {link.get('dstInterfaceName')}). Refusing to overwrite "
            f"fabric-owned intent with policy '{self._desired_policy_type(model_instance)}'; fabric links must be changed through "
            f"the fabric link workflow, not an interface module."
        )
        # pylint: enable=implicit-str-concat

    @staticmethod
    def _is_ios_xe(iface: dict) -> bool:
        """
        # Summary

        Return `True` when the interface API response carries `configData.networkOS.networkOSType == "ios-xe"`.

        ## Raises

        None
        """
        return ((iface.get("configData") or {}).get("networkOS") or {}).get("networkOSType") == "ios-xe"

    @staticmethod
    def _model_is_ios_xe(model_instance: ModelType) -> bool:
        """
        # Summary

        Return `True` when the model's `config_data.network_os.network_os_type` is `ios-xe`.

        ## Raises

        None
        """
        network_os = getattr(getattr(model_instance, "config_data", None), "network_os", None)
        return getattr(network_os, "network_os_type", None) == "ios-xe"

    def _named_interfaces(self) -> set[tuple[str, str]]:
        """
        # Summary

        Return the `(switch_ip, interface_name)` pairs named in the task config, with interface names canonicalized by the
        same normalizer the models use so abbreviated or re-cased names match the wire form. The modules that take an
        `interface_names` list expand it to per-interface `interface_name` items before the orchestrator runs.

        ## Raises

        None
        """
        config = self.rest_send.params.get("config") if self.rest_send and self.rest_send.params else None
        named: set[tuple[str, str]] = set()
        for item in config or []:
            if not isinstance(item, dict):
                continue
            switch_ip = item.get("switch_ip")
            interface_name = item.get("interface_name")
            if isinstance(switch_ip, str) and isinstance(interface_name, str):
                named.add((switch_ip, normalize_ethernet_interface_name(interface_name)))
        return named

    @property
    def pending_platform_resets(self) -> tuple[tuple[str, str], ...]:
        """Return IOS-XE defaults-only PUT resets through the shared transfer contract."""
        return tuple(self._pending_xe_resets)

    @property
    def deferred_delete_queues(self) -> dict[str, tuple[tuple[str, str], ...]]:
        """Return physical normalize, generic reset, and platform-specific reset queues."""
        return {
            "platform_reset": self.pending_platform_resets,
            "normalize": self.pending_normalizes,
            "reset": self.pending_resets,
        }

    def queue_deferred_delete_targets(self, queue_name: str, targets: Sequence[tuple[str, str]]) -> None:
        """Import pre-resolved targets into a supported physical-interface reset queue."""
        if queue_name == "normalize":
            self.queue_normalize_targets(targets)
            return
        if queue_name == "reset":
            self.queue_reset_targets(targets)
            return
        if queue_name == "platform_reset":
            for interface_name, switch_id in targets:
                self._queue_xe_reset(interface_name, switch_id)
            return
        raise ValueError(f"{type(self).__name__} does not support deferred delete queue {queue_name!r}.")

    def dequeue_deferred_delete_targets(self, queue_name: str, targets: Sequence[tuple[str, str]]) -> None:
        """Remove transferred physical reset targets from one local deferred queue."""
        removed = set(targets)
        if queue_name == "normalize":
            self._pending_normalizes = [target for target in self._pending_normalizes if target not in removed]
            return
        if queue_name == "reset":
            self._pending_resets = [target for target in self._pending_resets if target not in removed]
            return
        if queue_name == "platform_reset":
            self._pending_xe_resets = [target for target in self._pending_xe_resets if target not in removed]
            return
        raise ValueError(f"{type(self).__name__} does not support deferred delete queue {queue_name!r}.")

    def deferred_delete_request_groups(self) -> tuple[DeferredDeleteRequestGroup, ...]:
        """Describe platform PUTs, normalize groups, and generic PUTs in execution order."""
        groups = [DeferredDeleteRequestGroup(queue_name="platform_reset", targets=(target,)) for target in self.pending_platform_resets]
        groups.extend(DeferredDeleteRequestGroup(queue_name="normalize", targets=tuple(group)) for group in self._normalize_groups() if group)
        groups.extend(DeferredDeleteRequestGroup(queue_name="reset", targets=(target,)) for target in self.pending_resets)
        return tuple(groups)

    @staticmethod
    def _has_unresettable_fields(existing_data: dict | None) -> bool:
        """
        # Summary

        Return `True` if the interface's existing wire policy carries any field in `InterfaceDefaultConfig.UNRESETTABLE_FIELDS`
        with a non-null value. These fields persist across `interfaceActions/normalize` because ND's validator rejects 0/null
        on them; the orchestrator routes such interfaces to the PUT-as-replace path on `state: deleted` so they actually clear.

        A narrowly typed routed-policy residue on a current NX trunk uses the
        same replacement path. It never counts as an already-reset default;
        the existing fresh readback must prove the replacement took effect.
        Any non-null storm threshold also requires replacement: normalize's
        zero sentinel can generate real rate-limit CLI while stormControl is
        false, and omitting an existing threshold from normalize can retain it.

        ## Raises

        None
        """
        if existing_data is None:
            return False
        policy = existing_data.get("configData", {}).get("networkOS", {}).get("policy") or {}
        return (
            any(policy.get(field) is not None for field in InterfaceDefaultConfig.UNRESETTABLE_FIELDS | InterfaceDefaultConfig.STORM_THRESHOLD_FIELDS)
            or existing_data.get("interfaceType") == "ethernet"
            and has_typed_routed_sibling_residue(existing_data.get("configData"))
        )

    def _existing_interface(self, interface_name: str, switch_id: str) -> dict | None:
        """
        # Summary

        Return the current wire-state dict for `interface_name` on `switch_id`, or `None` when the
        interface is absent from the switch inventory. Backed by the `_switch_interfaces` cache, so
        repeated lookups across `create` / `update` / `create_bulk` add no further requests.

        ## Raises

        ### RuntimeError

        - Via `_switch_interfaces` if the interface-list API request fails.
        """
        return self._switch_interfaces(switch_id).get(interface_name.lower())

    def _canonical_task_interface_name(self, switch_ip: str, interface_name: str) -> str:
        """Normalize a task interface name through the concrete host model.

        Discovery runs before the state machine creates its proposed collection, but member
        projections must still match abbreviations such as e1/24 and gi3 to the controller's
        canonical names. Identifier-only construction invokes the same field validator used
        later by planning.
        """
        try:
            identity = self.model_class.from_config(
                {"switch_ip": switch_ip, "interface_name": interface_name},
                context={"state": "deleted"},
            )
            return identity.interface_name
        except Exception:  # Invalid input is reported by normal proposed-model validation.
            return interface_name

    def _named_member_targets(self) -> set[tuple[str, str]]:
        """Return canonical (switch_ip, lower_name) targets explicitly named by the task."""
        targets: set[tuple[str, str]] = set()
        params = self.rest_send.params if self.rest_send and self.rest_send.params else {}
        for item in params.get("config") or []:
            if not isinstance(item, dict):
                continue
            switch_ip = item.get("switch_ip")
            interface_name = item.get("interface_name")
            if not isinstance(switch_ip, str) or not isinstance(interface_name, str):
                continue
            canonical = self._canonical_task_interface_name(switch_ip, interface_name)
            targets.add((switch_ip, canonical.lower()))
        return targets

    def _member_planning_projection(self, member_record: dict, switch_ip: str) -> dict:
        """Return a host-shaped, read-only planning projection for one authentic member.

        The state machine can only compare instances of the public host model. Projecting the
        member's identity and three safe properties lets it classify a named member as UPDATE,
        while the untouched authentic record remains in _member_records for payload
        construction. Membership metadata is deliberately absent from this projection.
        """
        member = parse_member_interface_response(member_record)
        descriptor = member.descriptor
        shape = self.MEMBER_PLANNING_SHAPES.get((descriptor.family, descriptor.network_os))
        if shape is None:
            raise RuntimeError(
                f"No host planning shape is registered for member policy '{descriptor.policy_type}' " f"({descriptor.family}/{descriptor.network_os})."
            )
        mode, projected_policy_type = shape
        projected_policy: dict[str, Any] = {"policyType": projected_policy_type}
        for field_name, alias in self.MEMBER_SAFE_FIELD_ALIASES.items():
            value = getattr(member.policy, field_name, None)
            # A defaults-only routed response may echo description as an empty string,
            # while the public routed-host input model accepts only non-empty descriptions.
            if descriptor.family == "routed" and field_name == "description" and value == "":
                continue
            if value is not None:
                projected_policy[alias] = value
        return {
            "switchIp": switch_ip,
            "interfaceName": member.interface_name,
            "interfaceType": "ethernet",
            "configData": {
                "mode": mode,
                "networkOS": {
                    "networkOSType": descriptor.network_os,
                    "policy": projected_policy,
                },
            },
        }

    def _append_named_member_projections(self, result: list[dict]) -> list[dict]:
        """Append compatible real members explicitly named by a mutating task.

        Omitted members never enter the public host-family scope, including under overridden.
        Gathered remains host-only. Concrete orchestrators call this after their normal
        default-interface filters so a safe-only projection is never discarded as a default.
        """
        params = self.rest_send.params if self.rest_send and self.rest_send.params else {}
        if params.get("state") == "gathered" or not self.MEMBER_FAMILY:
            return result
        named = self._named_member_targets()
        if not named:
            return result

        projected = list(result)
        projected_keys = {(item.get("switchIp"), str(item.get("interfaceName", "")).lower()) for item in projected if isinstance(item, dict)}
        for switch_ip, switch_id in self._switches_to_query().items():
            for lower_name, record in self._switch_interfaces(switch_id).items():
                task_key = (switch_ip, lower_name)
                if task_key not in named or task_key in projected_keys:
                    continue
                policy_type = self._existing_policy_type(record)
                disposition = classify_member_policy(policy_type)
                descriptor = get_member_policy_descriptor(policy_type)
                if descriptor is not None and descriptor.family == self.MEMBER_FAMILY:
                    member_key = (switch_id, lower_name)
                    self._member_records[member_key] = record
                    projected.append(self._member_planning_projection(record, switch_ip))
                    projected_keys.add(task_key)
                    continue
                # A delete cannot safely normalize any member policy, including a
                # protected or wrong-family one. Add identity only so the generic
                # delete planner routes it through preflight_delete, which inspects
                # the authentic cached record and fails before a write.
                if params.get("state") == "deleted" and disposition != MemberPolicyDisposition.NOT_MEMBER:
                    projected.append(
                        {
                            "switchIp": switch_ip,
                            "interfaceName": record.get("interfaceName"),
                            "interfaceType": "ethernet",
                        }
                    )
                    projected_keys.add(task_key)
        return projected

    @staticmethod
    def _requested_member_updates(
        model_instance: ModelType,
    ) -> tuple[frozenset[str], dict[str, Any]]:
        """Extract exactly the policy fields explicitly supplied by the caller."""
        config_data = getattr(model_instance, "config_data", None)
        network_os = getattr(config_data, "network_os", None)
        policy = getattr(network_os, "policy", None)
        if policy is None:
            return frozenset(), {}
        requested_fields = frozenset(field for field in policy.model_fields_set if field != "policy_type")
        requested_values = {field: getattr(policy, field) for field in requested_fields}
        return requested_fields, requested_values

    @staticmethod
    def _member_key(switch_id: str, interface_name: str) -> tuple[str, str]:
        """Return the canonical key shared by member records, intents, and ownership."""
        return switch_id, interface_name.lower()

    def member_update_intent(self, switch_id: str, interface_name: str) -> MemberUpdateIntent | None:
        """Return validated member-limited intent for one interface, if present."""

        return self._member_intents.get(self._member_key(switch_id, interface_name))

    def prepare_member_update_intents(self, model_instances: Sequence[ModelType]) -> None:
        """Capture explicit caller intent before aggregate planning models are merged."""

        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = self._existing_interface(model_instance.interface_name, switch_id)
            self._prepare_member_intent(model_instance, existing_data)

    def validate_new_member_patch_intent(self, model_instance: ModelType) -> MemberUpdateIntent:
        """Validate explicit safe intent without granting future ownership."""
        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        if state != "merged":
            raise RuntimeError("New aggregate member patches require state: merged.")
        fields, values = self._requested_member_updates(model_instance)
        if not fields or fields - self.PORT_CHANNEL_MODIFIABLE_FIELDS:
            raise RuntimeError("New aggregate member patches may request only description, admin_state, or safe extra_config.")
        values = normalize_safe_member_updates(values)
        return MemberUpdateIntent(requested_state=state, effective_state="merged", requested_fields=fields, requested_values=values)

    def validate_new_member_preparation(
        self,
        model_instance: ModelType,
        *,
        expected_current: dict[str, Any] | None = None,
        require_prepared: bool = False,
    ) -> dict[str, Any]:
        """Prove one explicit NX-OS host is safe to prepare before attachment.

        This grants no member ownership and writes nothing. The workflow must
        refresh complete local and reciprocal peer inventories before using this
        proof for transport, then repeat it after staging the host conversion.
        Existing member policies, parent claims and unexplained operational
        membership never qualify for a host-policy write.
        """
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        if self.deploy or not isinstance(model_instance, self.model_class):
            raise RuntimeError("New member preparation requires a stage-only family model.")
        self.validate_new_member_patch_intent(model_instance)
        shapes = {"accessHost": "access", "trunkHost": "trunk", "routedHost": "routed"}
        desired_type = self._desired_policy_type(model_instance)
        if desired_type not in shapes or self._desired_network_os(model_instance) != "nx-os" or shapes[desired_type] != self.MEMBER_FAMILY:
            raise RuntimeError("New member preparation supports only matching NX-OS access, trunk or routed hosts.")
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        snapshot = self.state_snapshot
        if not snapshot.has_switch(switch_id):
            raise RuntimeError("New member preparation requires a complete clean switch inventory.")
        current = self._existing_interface(model_instance.interface_name, switch_id)
        if (
            not isinstance(current, dict)
            or current.get("interfaceType") != "ethernet"
            or str(current.get("interfaceName") or "").casefold() != model_instance.interface_name.casefold()
            or current.get("switchId") not in (None, switch_id)
        ):
            raise RuntimeError("New member preparation requires one existing physical Ethernet identity.")
        config = current.get("configData")
        network_os = config.get("networkOS") if isinstance(config, dict) else None
        policy = network_os.get("policy") if isinstance(network_os, dict) else None
        current_type = policy.get("policyType") if isinstance(policy, dict) else None
        if (
            not isinstance(config, dict)
            or not isinstance(network_os, dict)
            or not isinstance(policy, dict)
            or network_os.get("networkOSType") != "nx-os"
            or current_type not in shapes
            or config.get("mode") != shapes[current_type]
        ):
            raise RuntimeError("New member preparation refuses nonstandard, fabric-owned or malformed host policies.")
        for values in (config, policy):
            if any(values.get(field) not in (None, "") for field in ("primaryInterface", "portChannelId")):
                raise RuntimeError("New member preparation refuses configured aggregate ownership.")
        oper = current.get("operData")
        if not isinstance(oper, dict):
            raise RuntimeError("New member preparation requires valid operational membership evidence.")
        oper_id = oper.get("portChannelId")
        if type(oper_id) is not int or oper_id not in (-1, 0):
            raise RuntimeError("New member preparation refuses positive or ambiguous operational membership.")
        if expected_current is not None and (
            expected_current.get("interfaceType") != current.get("interfaceType")
            or str(expected_current.get("interfaceName") or "").casefold() != model_instance.interface_name.casefold()
            or expected_current.get("switchId") not in (None, switch_id)
            or expected_current.get("configData") != config
        ):
            raise RuntimeError("New member preparation changed since planning; refusing stale host conversion.")
        peer_id = self._member_peer_serial_cache.get(switch_id)
        if peer_id is not None and not snapshot.has_switch(peer_id):
            raise RuntimeError("New member preparation requires the complete reciprocal peer inventory.")
        inventories = snapshot.clean_interfaces_by_switch
        index = EthernetMembershipIndex(inventories, peer_switch_ids=self._member_peer_serial_cache)
        if index.get_member(switch_id, model_instance.interface_name) is not None or index.claiming_parents(switch_id, model_instance.interface_name):
            raise RuntimeError("New member preparation refuses existing aggregate membership or parent claims.")
        # With no current member policy, do not infer a vPC slot from a host row.
        # Both peer slots are deliberately protected until authentic membership
        # can be verified after the explicit standalone parent is staged.
        for owner_id in (switch_id, *((peer_id,) if peer_id is not None else ())):
            for record in inventories[owner_id].values():
                record_policy = self._interface_policy(record)
                if record_policy is None or (owner_id != switch_id and record.get("interfaceType") != "vpc"):
                    continue
                for field in ("ports", "peer1MemberPorts", "peer2MemberPorts"):
                    if field not in record_policy:
                        continue
                    names = EthernetMembershipIndex._valid_vpc_member_names(record_policy[field])
                    if names is None:
                        raise RuntimeError("New member preparation refuses malformed parent membership lists.")
                    if model_instance.interface_name.casefold() in names:
                        raise RuntimeError("New member preparation refuses a local or reciprocal peer parent claim.")
        for record in inventories[switch_id].values():
            name = str(record.get("interfaceName") or "").casefold()
            if record.get("interfaceType") == "subInterface" and name.rsplit(".", 1)[0] == model_instance.interface_name.casefold():
                raise RuntimeError("New member preparation refuses a physical parent with existing subinterfaces.")
        if (switch_id, model_instance.interface_name.casefold()) in self._fabric_link_endpoints():
            raise RuntimeError("New member preparation refuses a fabric-link endpoint.")
        if require_prepared:
            if current_type != desired_type or config.get("mode") != shapes[desired_type]:
                raise RuntimeError("Prepared host policy does not match the explicit parent family.")
            desired_policy = model_instance.to_payload()["configData"]["networkOS"]["policy"]
            current_policy_model = type(model_instance.config_data.network_os.policy).from_response(policy)
            desired_policy_model = type(current_policy_model).from_response(desired_policy)
            for field in desired_policy_model.model_fields_set:
                expected = getattr(desired_policy_model, field)
                actual = getattr(current_policy_model, field)
                alias = type(desired_policy_model).model_fields[field].alias or field
                if actual != expected or (type(expected) is bool and type(policy.get(alias)) is not bool):
                    raise RuntimeError(f"Prepared host readback differs for {alias!r}; refusing parent attachment.")
            for field in ("description", "adminState", "extraConfig"):
                if field in desired_policy and policy.get(field) != desired_policy[field]:
                    raise RuntimeError(f"Prepared host readback differs for explicit {field!r}.")
        return deepcopy(current)

    def refresh_new_member_preparation_contexts(
        self,
        model_instances: Sequence[ModelType],
        *,
        expected_records: dict[tuple[str, str], dict[str, Any]] | None = None,
        require_prepared: bool = False,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """GET-refresh complete ownership evidence before or after preparation.

        Only the exact named switches and their resolved reciprocal vPC peers are
        read. There is no normalization, rediscovery or deployment. Fresh fabric
        link intent is checked for every target before any caller may continue.
        """
        models = list(model_instances)
        switch_ids = {self._resolve_switch_id(model.switch_ip) for model in models}
        refresh_ids = set(switch_ids)
        for switch_id in sorted(switch_ids):
            peer_id = self._load_staged_detachment_peer(switch_id, load_peer_inventory=False)
            if peer_id is not None:
                refresh_ids.add(peer_id)
        self.state_snapshot.refresh(sorted(refresh_ids))
        self._membership_index_cache = None
        self._membership_index_inventory_switches = frozenset()
        # Preparing host policies changes interface intent, not fabric links or
        # switch/vPC topology. Keep their execution-scoped evidence shared.
        observed = {}
        for model in models:
            key = self._member_key(self._resolve_switch_id(model.switch_ip), model.interface_name)
            if key in observed or (expected_records is not None and key not in expected_records):
                raise RuntimeError("New member preparation requires unique exact planned target records.")
            observed[key] = self.validate_new_member_preparation(
                model,
                expected_current=expected_records[key] if expected_records is not None else None,
                require_prepared=require_prepared,
            )
        return observed

    def prepare_new_member_patch_intent(self, model_instance: ModelType, *, parent_switch_id: str, parent_name: str, parent_policy_type: str) -> None:
        """Retain safe caller fields and an exact owner expectation for refresh.

        The workflow planner has separately proven the explicit parent's final
        membership and the target's current lack of ownership. This receipt is
        not an ownership proof and cannot authorize a member PUT itself.
        """
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        if switch_id != parent_switch_id or not parent_name or not parent_policy_type:
            raise RuntimeError("New aggregate member patch has invalid parent identity.")
        key = self._member_key(switch_id, model_instance.interface_name)
        self._member_intents[key] = self.validate_new_member_patch_intent(model_instance)
        self._new_member_patch_owners[key] = parent_switch_id, parent_name.casefold(), parent_policy_type

    def refresh_member_update_contexts(self, model_instances: Sequence[ModelType]) -> None:
        """Refresh and revalidate members after an owning parent mutation.

        Parent writes can change controller-derived member fields.  Re-read each
        affected switch (and a validated vPC peer when present), rebuild the
        authoritative membership index, and retain the caller's original safe
        intent while replacing every payload source with fresh controller data.
        """

        models = list(model_instances)
        refresh_switch_ids: set[str] = set()
        for model_instance in models:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            key = self._member_key(switch_id, model_instance.interface_name)
            if key not in self._member_intents or (key not in self._validated_member_ownership and key not in self._new_member_patch_owners):
                raise RuntimeError(f"Member-safe intent or ownership proof is missing for {model_instance.interface_name} on switch {switch_id}.")
            refresh_switch_ids.add(switch_id)
            ownership = self._validated_member_ownership.get(key)
            if ownership is not None and ownership.peer_owner is not None:
                refresh_switch_ids.add(ownership.peer_owner.switch_id)

        self.state_snapshot.refresh(sorted(refresh_switch_ids))
        self._membership_index_cache = None
        self._membership_index_inventory_switches = frozenset()
        self._validated_member_ownership.clear()
        for model_instance in models:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = self._existing_interface(model_instance.interface_name, switch_id)
            if existing_data is None:
                raise RuntimeError(f"Member {model_instance.interface_name} disappeared after its owning parent mutation.")
            if not self._prepare_member_intent(model_instance, existing_data):
                raise RuntimeError(f"Interface {model_instance.interface_name} is no longer an authentic supported member after its owning parent mutation.")
            expected_owner = self._new_member_patch_owners.get(self._member_key(switch_id, model_instance.interface_name))
            if expected_owner is not None:
                owner = self._validated_member_ownership[self._member_key(switch_id, model_instance.interface_name)].owner
                actual_owner = owner.switch_id, owner.interface_name.casefold(), owner.policy_type
                if actual_owner != expected_owner:
                    self._validated_member_ownership.pop(self._member_key(switch_id, model_instance.interface_name), None)
                    raise RuntimeError(f"New member {model_instance.interface_name} has unexpected aggregate ownership after parent staging.")
                del self._new_member_patch_owners[self._member_key(switch_id, model_instance.interface_name)]

    def member_update_projection(self, switch_id: str, interface_name: str) -> dict[str, Any] | None:
        """Return the authentic member record after applying validated safe intent.

        This is a reporting projection only. It uses the same PR #561 payload
        builder and ownership proof as the real PUT, so aggregate check mode can
        describe the effective member state without pretending the host-shaped
        planning model replaces the member policy.
        """

        key = self._member_key(switch_id, interface_name)
        intent = self._member_intents.get(key)
        ownership = self._validated_member_ownership.get(key)
        current = self._member_records.get(key)
        if intent is None or ownership is None or current is None:
            return None
        payload = build_member_update_payload(
            current,
            intent.requested_values,
            switch_id=switch_id,
            pair_validated=bool(ownership.pair_validated),
        )
        projected = deepcopy(current)
        projected["switchId"] = switch_id
        projected["configData"] = deepcopy(payload["configData"])
        return projected

    def _cache_member_peer_switch_id(
        self,
        switch_id: str,
        peer_switch_id: str,
        *,
        source: str,
    ) -> str:
        """Validate and cache one reciprocal vPC switch-pair relationship."""
        if not isinstance(peer_switch_id, str) or not peer_switch_id:
            raise RuntimeError(f"{source} for switch {switch_id!r} is missing a valid " f"peerSwitchId; received {peer_switch_id!r}.")
        if peer_switch_id == switch_id:
            raise RuntimeError(f"{source} for switch {switch_id!r} points to itself.")

        cached_peer = self._member_peer_serial_cache.get(switch_id)
        if cached_peer is not None and cached_peer != peer_switch_id:
            raise RuntimeError(f"Conflicting vPC pair evidence for switch {switch_id!r}: " f"{cached_peer!r} and {peer_switch_id!r}.")
        reciprocal = self._member_peer_serial_cache.get(peer_switch_id)
        if reciprocal is not None and reciprocal != switch_id:
            raise RuntimeError(f"Cached vPC pair evidence for peer {peer_switch_id!r} resolves " f"{reciprocal!r}, not {switch_id!r}.")
        for owner, peer in self._member_peer_serial_cache.items():
            if peer == peer_switch_id and owner != switch_id:
                raise RuntimeError(f"Cached vPC pair evidence assigns peer {peer_switch_id!r} " f"to both {owner!r} and {switch_id!r}.")

        self._member_peer_serial_cache[switch_id] = peer_switch_id
        self._member_peer_serial_cache[peer_switch_id] = switch_id
        return peer_switch_id

    def _resolve_member_peer_switch_id(self, switch_id: str) -> str:
        """Resolve one omitted vPC peer through the established cached pair endpoint."""
        self._sync_member_topology_generation()
        cached = self._member_peer_serial_cache.get(switch_id)
        if cached is not None:
            return cached
        endpoint = EpVpcPairGet()
        endpoint.fabric_name = self.fabric_name
        endpoint.switch_id = switch_id
        result = self.state_snapshot.topology_pair(
            switch_id,
            lambda: self._request(path=endpoint.path, verb=endpoint.verb, not_found_ok=True),
        )
        if not isinstance(result, dict) or not result:
            raise RuntimeError(f"Cannot resolve the vPC peer for switch {switch_id!r}: the " "vpcPair endpoint returned no pair evidence.")
        record_switch_id = result.get("switchId")
        if record_switch_id not in (None, switch_id):
            raise RuntimeError(f"vPC pair evidence requested for switch {switch_id!r} declares " f"switchId {record_switch_id!r}.")
        peer_switch_id = result.get("peerSwitchId")
        if not isinstance(peer_switch_id, str) or not peer_switch_id:
            raise RuntimeError(f"vPC pair evidence for switch {switch_id!r} is missing a valid " f"peerSwitchId; received {result!r}.")
        return self._cache_member_peer_switch_id(
            switch_id,
            peer_switch_id,
            source="vPC pair endpoint evidence",
        )

    @staticmethod
    def _interface_policy(record: dict[str, Any]) -> dict[str, Any] | None:
        """Return one interface record's policy mapping when its envelope is valid."""
        config_data = record.get("configData")
        if not isinstance(config_data, dict):
            return None
        network_os = config_data.get("networkOS")
        if not isinstance(network_os, dict):
            return None
        policy = network_os.get("policy")
        return policy if isinstance(policy, dict) else None

    def _pair_aware_member_parent(
        self,
        switch_id: str,
        member_record: dict[str, Any],
    ) -> tuple[str, dict[str, Any], dict[str, Any]] | None:
        """Return a compatible cached vPC parent for one named member routing hint."""
        policy = self._interface_policy(member_record)
        if policy is None:
            return None
        descriptor = get_member_policy_descriptor(policy.get("policyType"))
        if descriptor is None or not descriptor.pair_aware:
            return None
        parent_name = policy.get("primaryInterface")
        if not isinstance(parent_name, str) or not parent_name:
            return None
        parent_inventory = self.state_snapshot.cached_switch(switch_id) or {}
        parent_record = parent_inventory.get(parent_name.lower())
        if not isinstance(parent_record, dict):
            return None
        parent_policy = self._interface_policy(parent_record)
        parent_config = parent_record.get("configData")
        parent_network_os = parent_config.get("networkOS") if isinstance(parent_config, dict) else None
        if (
            parent_record.get("interfaceType") != descriptor.parent_interface_type
            or not isinstance(parent_policy, dict)
            or parent_policy.get("policyType") not in descriptor.parent_policy_types
            or not isinstance(parent_network_os, dict)
            or parent_config.get("mode") != descriptor.parent_wire_mode
            or parent_network_os.get("networkOSType") != descriptor.parent_network_os
        ):
            return None
        return parent_name, parent_record, parent_policy

    def _prefetch_named_member_peer_inventories(self) -> None:
        """Prefetch every unique vPC peer needed by explicitly named members.

        Pair relationships are all resolved and checked before any peer inventory
        request. This lets one membership index validate arbitrarily many pairs and
        also keeps conflicting or malformed pair evidence fail-closed before writes.
        """
        pairs: set[frozenset[str]] = set()
        seen_parents: set[tuple[str, str]] = set()
        for (switch_id, _member_name), member_record in sorted(self._member_records.items()):
            parent = self._pair_aware_member_parent(switch_id, member_record)
            if parent is None:
                continue
            parent_name, _parent_record, parent_policy = parent
            parent_key = (switch_id, parent_name.lower())
            if parent_key in seen_parents:
                continue
            seen_parents.add(parent_key)

            peer_switch_id = parent_policy.get("peerSwitchId")
            if peer_switch_id in (None, ""):
                peer_switch_id = self._resolve_member_peer_switch_id(switch_id)
            else:
                peer_switch_id = self._cache_member_peer_switch_id(
                    switch_id,
                    peer_switch_id,
                    source=f"vPC parent {parent_name!r}",
                )
            pairs.add(frozenset((switch_id, peer_switch_id)))

        for pair in sorted(tuple(sorted(pair)) for pair in pairs):
            for switch_id in pair:
                if not self.state_snapshot.has_switch(switch_id):
                    self._switch_interfaces(switch_id)

    def _membership_index(self) -> EthernetMembershipIndex:
        """Return the index built from cached inventories and vPC pair evidence."""
        inventory_switches = self.state_snapshot.cached_switch_ids
        if self._membership_index_cache is not None and inventory_switches != self._membership_index_inventory_switches:
            # Direct orchestrator callers can load another switch after an earlier
            # safe PUT. The PUT itself does not invalidate ownership, but an index
            # predating a newly cached inventory cannot validate that switch.
            self._membership_index_cache = None
        if self._membership_index_cache is None:
            self._prefetch_named_member_peer_inventories()
            self._membership_index_cache = EthernetMembershipIndex(
                self.state_snapshot.clean_interfaces_by_switch,
                peer_switch_ids=self._member_peer_serial_cache,
            )
            self._membership_index_inventory_switches = self.state_snapshot.cached_switch_ids
        return self._membership_index_cache

    def _validate_member_ownership(self, switch_id: str, interface_name: str):
        """Validate ownership with at most one cached pair and peer-inventory GET."""
        try:
            try:
                return self._membership_index().validate(switch_id, interface_name)
            except MissingPeerIdentityError as exc:
                # A schema-valid parent echo may omit peerSwitchId. Reuse the
                # vPC modules' authoritative per-switch vpcPair endpoint and
                # retain both orientations so every member of the pair shares it.
                self._resolve_member_peer_switch_id(exc.switch_id)
                self._membership_index_cache = None
                return self._membership_index().validate(switch_id, interface_name)
        except MissingPeerInventoryError as exc:
            # The per-switch interface cache guarantees one peer inventory GET,
            # shared by every later member in the same module invocation.
            self._switch_interfaces(exc.peer_switch_id)
            self._membership_index_cache = None
            return self._membership_index().validate(switch_id, interface_name)

    @staticmethod
    def _desired_network_os(model_instance: ModelType) -> str | None:
        """Return the public host model's requested network OS discriminator."""
        config_data = getattr(model_instance, "config_data", None)
        network_os = getattr(config_data, "network_os", None)
        return getattr(network_os, "network_os_type", None)

    def _prepare_member_intent(self, model_instance: ModelType, existing_data: dict | None) -> bool:
        """Validate a real member target and retain its original explicit safe-field intent.

        Returns True only for an exact supported member policy. Unknown, protected,
        wrong-family, replacement-state, and ambiguous ownership cases fail closed.
        """
        policy_type = self._existing_policy_type(existing_data)
        disposition = classify_member_policy(policy_type)
        if disposition == MemberPolicyDisposition.NOT_MEMBER:
            return False
        if existing_data is None:
            raise AssertionError("Member classification requires an existing interface record")

        descriptor = get_member_policy_descriptor(policy_type)
        if descriptor is None:
            raise RuntimeError(
                f"Interface {model_instance.interface_name} on switch {model_instance.switch_ip} "
                f"uses protected or unsupported member policy '{policy_type}'."
            )
        if descriptor.family != self.MEMBER_FAMILY:
            raise RuntimeError(
                f"Interface {model_instance.interface_name} uses member policy '{policy_type}' "
                f"from the '{descriptor.family}' family; the '{self.MEMBER_FAMILY}' ethernet "
                f"module cannot modify it."
            )

        desired_network_os = self._desired_network_os(model_instance)
        if desired_network_os is not None and desired_network_os != descriptor.network_os:
            raise RuntimeError(
                f"Interface {model_instance.interface_name} uses member policy '{policy_type}' "
                f"for network OS '{descriptor.network_os}', but the task requested "
                f"'{desired_network_os}'."
            )

        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        if state != "merged":
            raise RuntimeError(
                f"Interface {model_instance.interface_name} uses port-channel member policy "
                f"'{policy_type}'. Standalone ethernet modules support member-safe updates only "
                f"with state: merged; requested state: {state}."
            )

        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        key = self._member_key(switch_id, model_instance.interface_name)
        retained_intent = self._member_intents.get(key)
        if retained_intent is None:
            requested_fields, requested_values = self._requested_member_updates(model_instance)
            non_safe = requested_fields - self.PORT_CHANNEL_MODIFIABLE_FIELDS
            if non_safe:
                raise RuntimeError(
                    f"Interface {model_instance.interface_name} is a port-channel member. "
                    f"The following explicitly requested fields cannot be modified: "
                    f"{sorted(non_safe)}. Only these fields can be modified: "
                    f"{sorted(self.PORT_CHANNEL_MODIFIABLE_FIELDS)}."
                )
            # Performs value normalization and rejects membership-changing extra_config.
            requested_values = normalize_safe_member_updates(requested_values)
            retained_intent = MemberUpdateIntent(
                requested_state=state,
                effective_state="merged",
                requested_fields=requested_fields,
                requested_values=requested_values,
            )

        # query_all() already records every named member for state-machine use.
        # Direct update() callers reach this method without that discovery pass;
        # register the authentic record now so peer prefetch precedes index build.
        self._member_records[key] = existing_data
        ownership = self._validate_member_ownership(switch_id, model_instance.interface_name)
        if descriptor.pair_aware and not ownership.pair_validated:
            raise RuntimeError(f"Pair-aware ownership validation did not complete for vPC member " f"{model_instance.interface_name}.")

        self._validated_member_ownership[key] = ownership
        self._member_intents[key] = retained_intent
        return True

    def _host_policy_replay_is_noop(self, model_instance: ModelType, existing_data: dict | None) -> bool:
        """Return whether host-shaped intent would leave the current wire policy unchanged.

        Contradictory controller evidence (a host policy plus an operational
        port-channel ID) must normally fail closed.  Fabric-wide overridden
        input can nevertheless contain an exact replay of an unrelated
        bystander so that it is preserved while another interface is reset.
        With deployment disabled, that exact replay causes no controller
        write and is safe to let the state machine classify as ``no_diff``.

        Any parsing or comparison uncertainty returns ``False`` so the caller
        retains the fail-closed behavior.
        """
        if existing_data is None:
            return False
        try:
            response = deepcopy(existing_data)
            response.setdefault("switchIp", model_instance.switch_ip)
            response.setdefault("interfaceName", model_instance.interface_name)
            existing_model = self.model_class.from_response(response)
            state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
            exclude_unset = state == "merged"
            candidate = model_instance
            if not exclude_unset:
                candidate = model_instance.prepare_for_replacement(existing_model)
            return existing_model.get_diff(candidate, exclude_unset=exclude_unset)
        except Exception:  # pylint: disable=broad-exception-caught
            return False

    def _staged_detachment_mtu_only(self, model_instance: ModelType, existing_data: dict | None) -> bool:
        """Recognize only a same-policy merged NX-OS routed MTU change.

        This is an eligibility check, not membership permission. The complete
        parent/peer/link proof below must also succeed before any write.
        """
        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        if state != "merged" or self.deploy or existing_data is None or self.MEMBER_FAMILY != "routed":
            return False
        if self._existing_port_channel_id(existing_data) is None or self._existing_policy_type(existing_data) != "routedHost":
            return False
        if self._desired_network_os(model_instance) != "nx-os" or self._desired_policy_type(model_instance) != "routedHost":
            return False
        try:
            response = deepcopy(existing_data)
            response["switchIp"] = model_instance.switch_ip
            existing_model = self.model_class.from_response(response)
            requested_policy = model_instance.config_data.network_os.policy
            existing_policy = existing_model.config_data.network_os.policy
            if requested_policy.mtu is None or requested_policy.mtu == existing_policy.mtu:
                return False
            # Workflow updates are already merged and explicitly carry frozen
            # identity fields. Merging that model again attempts to assign
            # interface_type even when unchanged and Pydantic rejects it.
            # Instead, vary only MTU in a copy of observed state, then require
            # every caller-supplied field to match that bounded candidate.
            candidate = existing_model.model_copy(deep=True)
            candidate.config_data.network_os.policy.mtu = requested_policy.mtu
            return candidate.get_diff(model_instance, exclude_unset=True)
        except Exception:  # pylint: disable=broad-exception-caught
            return False

    def _staged_detachment_default_corrections(self, model_instance: ModelType, existing_data: dict | None) -> dict[str, Any]:
        """Recognize bounded same-policy merged host default corrections only.

        Existing routed MTU eligibility is preserved. New admin correction is
        restricted to typed observed/requested booleans on routed/trunk hosts;
        authority, complete membership, peers and links are separate guards.
        """
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        if self._staged_detachment_mtu_only(model_instance, existing_data):
            return {"mtu": model_instance.config_data.network_os.policy.mtu}
        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        expected_policy = {"routed": "routedHost", "trunk": "trunkHost"}.get(self.MEMBER_FAMILY)
        if (
            state != "merged"
            or self.deploy
            or existing_data is None
            or expected_policy is None
            or self._existing_port_channel_id(existing_data) is None
            or self._existing_policy_type(existing_data) != expected_policy
            or self._desired_network_os(model_instance) != "nx-os"
            or self._desired_policy_type(model_instance) != expected_policy
            or existing_data.get("configData", {}).get("mode") != self.MEMBER_FAMILY
        ):
            return {}
        try:
            raw_policy = existing_data["configData"]["networkOS"]["policy"]
            response = deepcopy(existing_data)
            response["switchIp"] = model_instance.switch_ip
            existing_model = self.model_class.from_response(response)
            requested_policy = model_instance.config_data.network_os.policy
            existing_policy = existing_model.config_data.network_os.policy
            target_admin = requested_policy.admin_state
            if type(target_admin) is not bool or type(raw_policy.get("adminState")) is not bool or target_admin is raw_policy["adminState"]:
                return {}
            candidate = existing_model.model_copy(deep=True)
            candidate.config_data.network_os.policy.admin_state = target_admin
            corrections = {"adminState": target_admin}
            if self.MEMBER_FAMILY == "routed" and requested_policy.mtu is not None and requested_policy.mtu != existing_policy.mtu:
                candidate.config_data.network_os.policy.mtu = requested_policy.mtu
                corrections["mtu"] = requested_policy.mtu
            return corrections if candidate.get_diff(model_instance, exclude_unset=True) else {}
        except Exception:  # pylint: disable=broad-exception-caught
            return {}

    def _staged_detachment_admin_authority(self, corrections: dict[str, Any]) -> tuple[str, str, bool] | None:
        """Independently read typed same-fabric authority for admin correction."""
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        if "adminState" not in corrections:
            return None
        endpoint = EpManageFabricsGet()
        endpoint.fabric_name = self.fabric_name
        fabric = self._request(path=endpoint.path, verb=endpoint.verb)
        management = fabric.get("management") if isinstance(fabric, dict) else None
        if (
            not isinstance(fabric, dict)
            or fabric.get("name") != self.fabric_name
            or not isinstance(management, dict)
            or management.get("type") != "vxlanIbgp"
            or type(management.get("hostInterfaceAdminState")) is not bool
            or type(corrections["adminState"]) is not bool
            or corrections["adminState"] is not management["hostInterfaceAdminState"]
        ):
            raise RuntimeError("Staged host admin cleanup requires fresh typed same-fabric admin default authority")
        return self.fabric_name, management["type"], management["hostInterfaceAdminState"]

    def _staged_detachment_peer_metadata(self, switch_id: str, context: FabricContext) -> tuple[bool | None, str | None, bool]:
        """Read exact raw switch metadata; identity maps contain IP strings only."""
        # Exact controller/receipt types are part of the validation contract.
        # pylint: disable=unidiomatic-typecheck
        records = [row for row in context.switches if isinstance(row, dict) and row.get("switchId") == switch_id]
        address = context.switch_map_by_id.get(switch_id)
        same_address = [row for row in context.switches if isinstance(row, dict) and row.get("fabricManagementIp") == address]
        if (
            len(records) != 1
            or address is None
            or len(same_address) != 1
            or records[0].get("fabricManagementIp") != self.fabric_context.switch_map_by_id.get(switch_id)
        ):
            raise RuntimeError(f"Staged detachment requires one unchanged switch identity for {switch_id!r}")
        record = records[0]
        configured = record.get("vpcConfigured")
        metadata = record.get("vpcData")
        if (configured is not None and type(configured) is not bool) or (metadata is not None and not isinstance(metadata, dict)):
            raise RuntimeError(f"Malformed vPC switch metadata for staged detachment on {switch_id!r}")
        peer = (metadata or {}).get("peerSwitchId")
        if peer is not None and (not isinstance(peer, str) or not peer or peer == switch_id or peer not in context.switch_map_by_id):
            raise RuntimeError(f"Malformed vPC peer hint for staged detachment on {switch_id!r}")
        return configured, peer, bool(metadata)

    def _sync_member_topology_generation(self) -> None:
        """Reject retained family-level ownership proof after invalidation."""
        snapshot = self.state_snapshot
        if self._staged_detachment_generation != snapshot.topology_generation:
            self._staged_detachment_pair_checked.clear()
            self._member_peer_serial_cache.clear()
            self._validated_member_ownership.clear()
            self._membership_index_cache = None
            self._membership_index_inventory_switches = frozenset()
            self._staged_detachment_generation = snapshot.topology_generation

    def _load_staged_detachment_peer(self, switch_id: str, *, load_peer_inventory: bool = True) -> str | None:
        """Load authoritative pair evidence even after a member policy disappears."""
        snapshot = self.state_snapshot
        self._sync_member_topology_generation()
        if switch_id not in self._staged_detachment_pair_checked:
            # Preserve the planner's identity authority while sharing one fresh
            # raw-metadata observation across every family in this execution.
            context = snapshot.topology_context(
                lambda: FabricContext(rest_send=self.rest_send, fabric_name=self.fabric_name),
            )
            configured, raw_peer, populated_metadata = self._staged_detachment_peer_metadata(switch_id, context)
            incoming = {
                row.get("switchId")
                for row in context.switches
                if isinstance(row, dict) and isinstance(row.get("vpcData"), dict) and row["vpcData"].get("peerSwitchId") == switch_id
            }
            endpoint = EpVpcPairGet()
            endpoint.fabric_name = self.fabric_name
            endpoint.switch_id = switch_id
            result = snapshot.topology_pair(
                switch_id,
                lambda: self._request(path=endpoint.path, verb=endpoint.verb, not_found_ok=True),
            )
            if result:
                if not isinstance(result, dict) or result.get("switchId") not in (None, switch_id):
                    raise RuntimeError(f"Invalid vPC pair evidence for staged detachment on {switch_id!r}")
                peer_id = result.get("peerSwitchId")
                if peer_id not in self.fabric_context.switch_map_by_id:
                    raise RuntimeError(f"Staged detachment peer {peer_id!r} is not a switch in this fabric")
                if (raw_peer is not None and raw_peer != peer_id) or incoming - {peer_id}:
                    raise RuntimeError(f"Exact vPC pair conflicts with raw switch peer metadata on {switch_id!r}")
                _peer_configured, reciprocal_hint, _peer_populated = self._staged_detachment_peer_metadata(peer_id, context)
                if reciprocal_hint is not None and reciprocal_hint != switch_id:
                    raise RuntimeError(f"Raw peer switch metadata is non-reciprocal for {switch_id!r}")
                peer_endpoint = EpVpcPairGet()
                peer_endpoint.fabric_name = self.fabric_name
                peer_endpoint.switch_id = peer_id
                peer_pair = snapshot.topology_pair(
                    peer_id,
                    lambda: self._request(path=peer_endpoint.path, verb=peer_endpoint.verb, not_found_ok=True),
                )
                if not isinstance(peer_pair, dict) or peer_pair.get("switchId") not in (None, peer_id) or peer_pair.get("peerSwitchId") != switch_id:
                    raise RuntimeError(f"Non-reciprocal vPC pair evidence for staged detachment on {switch_id!r}")
                self._cache_member_peer_switch_id(switch_id, peer_id, source="staged detachment vPC pair evidence")
            elif switch_id in self._member_peer_serial_cache or configured is not False or raw_peer is not None or populated_metadata or incoming:
                raise RuntimeError(f"Missing vPC pair evidence conflicts with or cannot resolve switch metadata on {switch_id!r}")
            self._staged_detachment_pair_checked.add(switch_id)
        peer_id = self._member_peer_serial_cache.get(switch_id)
        if peer_id is not None and load_peer_inventory:
            self._switch_interfaces(peer_id)
        return peer_id

    def _require_staged_detachment_mtu(self, model_instance: ModelType) -> None:
        """Use fresh complete caches, conservative peer claims, and link ownership."""
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        self._switch_interfaces(switch_id)
        self._load_staged_detachment_peer(switch_id)
        index = EthernetMembershipIndex(
            self.state_snapshot.clean_interfaces_by_switch,
            peer_switch_ids=self._member_peer_serial_cache,
        )
        current = self._existing_interface(model_instance.interface_name, switch_id)
        corrections = self._staged_detachment_default_corrections(model_instance, current)
        if not corrections:
            raise RuntimeError("Staged host cleanup no longer has bounded default correction intent")
        self._staged_detachment_admin_authority(corrections)
        index.require_staged_host_detachment(
            switch_id,
            model_instance.interface_name,
            host_policy_type={"routed": "routedHost", "trunk": "trunkHost"}[self.MEMBER_FAMILY],
        )
        if (switch_id, model_instance.interface_name.casefold()) in self._fabric_link_endpoints():
            raise RuntimeError(f"Staged detachment MTU update refuses fabric-link endpoint {switch_id}/{model_instance.interface_name}")

    def _refresh_staged_detachment_context(self, model_instance: ModelType) -> dict | None:
        """Recheck controller intent immediately before singular or bulk mutation."""
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        current = self._existing_interface(model_instance.interface_name, switch_id)
        corrections = self._staged_detachment_default_corrections(model_instance, current)
        if not corrections:
            return current
        expected_config = deepcopy(current["configData"])
        authority = self._staged_detachment_admin_authority(corrections)
        peer_id = self._load_staged_detachment_peer(switch_id, load_peer_inventory=False)
        self.state_snapshot.refresh([switch_id, *((peer_id,) if peer_id is not None else ())])
        # Bounded admin/MTU correction does not mutate fabric-link topology.
        refreshed = self._existing_interface(model_instance.interface_name, switch_id)
        if (
            refreshed is None
            or refreshed.get("configData") != expected_config
            or self._staged_detachment_default_corrections(model_instance, refreshed) != corrections
            or self._staged_detachment_admin_authority(corrections) != authority
        ):
            raise RuntimeError(
                f"Staged detachment default context changed for {switch_id}/{model_instance.interface_name} "
                "during pre-write refresh; refusing the stale planned payload. Rerun with fresh controller state."
            )
        return refreshed

    def prepare_bulk_modify_context(self, model_instance: ModelType, previous_model: ModelType | None = None) -> None:
        """Refresh bounded staged-detachment evidence before the bulk write guard."""
        super().prepare_bulk_modify_context(model_instance, previous_model)
        self._refresh_staged_detachment_context(model_instance)

    def _bulk_modify_payload(self, model_instance: ModelType, switch_id: str) -> dict[str, Any]:
        """Preserve raw staged host policy and change only bounded default fields."""
        current = self._existing_interface(model_instance.interface_name, switch_id)
        corrections = self._staged_detachment_default_corrections(model_instance, current)
        if not corrections:
            return super()._bulk_modify_payload(model_instance, switch_id)
        self._require_staged_detachment_mtu(model_instance)
        config = deepcopy(current["configData"])
        policy = config["networkOS"]["policy"]
        # Undeclared GET-only ptp echo is not accepted host write intent.
        # Only the observed false default can be dropped; any other echo blocks.
        if "ptp" in policy:
            ptp = policy["ptp"]
            if not (ptp is False or isinstance(ptp, str) and ptp == "false"):
                raise RuntimeError("Staged detachment default cleanup refuses a non-default ptp echo")
            policy.pop("ptp")
        policy.update(corrections)
        return {
            "interfaceName": current["interfaceName"],
            "interfaceType": current["interfaceType"],
            "switchId": switch_id,
            "configData": config,
        }

    def _check_port_channel_restrictions(
        self,
        model_instance: ModelType,
        existing_data: dict | None = None,
        *,
        allow_unchanged: bool = False,
    ) -> None:
        """
        # Summary

        Check if the interface is a port-channel member and validate that only whitelisted fields are being modified.
        If the interface is a port-channel member and non-whitelisted fields are being changed, raise `RuntimeError`.

        A field is treated as a "change" only when the proposed value differs from the corresponding value in the
        existing wire-state policy. This matters for `state: merged`, where the state machine passes the post-merge
        model (which carries every existing wire field) — flagging every non-None field would block legitimate
        whitelisted-only changes.

        Under `state: replaced` / `overridden` the proposed model is the user's config as-is, and a field it omits is a
        removal: the PUT body omits it and ND resets it to the template default. Such a removal counts as a change
        whenever the existing value is not already that default — the existing policy's `to_reverse_diff_dict` strips
        default-valued keys with the same `reverse_diff_defaults` scrub `NDBaseModel.get_diff` uses — so a
        description-only replacement of a member carrying `ip`/`prefix`/`mtu` is rejected instead of silently clearing
        them (PR #550 review).

        ## Raises

        ### RuntimeError

        - If the interface is a port-channel member and non-whitelisted fields are being modified or removed.
        """
        port_channel_id = self._existing_port_channel_id(existing_data)
        if port_channel_id is None:
            return
        policy_type = self._existing_policy_type(existing_data)
        if classify_member_policy(policy_type) == MemberPolicyDisposition.NOT_MEMBER:
            if allow_unchanged and not self.deploy and self._host_policy_replay_is_noop(model_instance, existing_data):
                return
            if self._staged_detachment_default_corrections(model_instance, existing_data):
                self._require_staged_detachment_mtu(model_instance)
                return
            raise RuntimeError(
                f"Interface {model_instance.interface_name} has operational port-channel "
                f"membership {port_channel_id}, but its configured policy is "
                f"'{policy_type}'. Refusing a host-policy write because membership evidence "
                f"is inconsistent; reconcile the parent port-channel first."
            )

        if model_instance.config_data is None:
            return

        # existing_data is guaranteed non-None here (the helper returns None for a None input).
        if existing_data is None:
            raise AssertionError("existing_data is None despite _existing_port_channel_id returning a value")
        existing_policy = existing_data.get("configData", {}).get("networkOS", {}).get("policy") or {}

        policy = model_instance.config_data.network_os.policy if model_instance.config_data.network_os else None
        if policy is None:
            return

        # Parse the wire policy through the same model so both sides share identical Pydantic coercion before
        # comparison. Comparing the model's typed value (e.g. float 50.0 for a storm-control level, int 10 for
        # access_vlan) directly against the raw wire value (which ND may echo as int 50 or str "50"/"10") would
        # flag an unchanged field as modified (50.0 != "50") and wrongly raise on an idempotent re-run of a
        # port-channel member. from_response() applies the same coercion ND data already round-trips through in
        # query_all, so a value the model could not represent would have failed there first.
        existing_model = type(policy).from_response(existing_policy)

        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        removal_state = state in ("replaced", "overridden")
        # Aliased dump of the existing policy with default-valued keys stripped: any alias still present is a
        # user-configured value that an omitted proposed field would clear under replaced/overridden.
        existing_configured = existing_model.to_reverse_diff_dict() if removal_state else {}

        changed_fields = set()
        for field_name, field_info in type(policy).model_fields.items():
            if field_name == "policy_type":
                continue
            proposed_value = getattr(policy, field_name)
            if proposed_value is None:
                if removal_state and (field_info.alias or field_name) in existing_configured:
                    changed_fields.add(field_name)
                continue
            if proposed_value != getattr(existing_model, field_name):
                changed_fields.add(field_name)

        non_whitelisted = changed_fields - self.PORT_CHANNEL_MODIFIABLE_FIELDS
        if non_whitelisted:
            raise RuntimeError(
                f"Interface {model_instance.interface_name} is a member of port-channel {port_channel_id}. "
                f"The following fields cannot be modified on port-channel members: {sorted(non_whitelisted)}. "
                f"Only these fields can be modified: {sorted(self.PORT_CHANNEL_MODIFIABLE_FIELDS)}."
            )

    @staticmethod
    def _existing_policy_type(existing_data: dict | None) -> str | None:
        """
        # Summary

        Return the `configData.networkOS.policy.policyType` of an interface's current wire state, or `None` when the interface is
        absent from the inventory or carries no policy.

        ## Raises

        None
        """
        if not isinstance(existing_data, dict):
            return None
        policy = ((existing_data.get("configData") or {}).get("networkOS") or {}).get("policy") or {}
        policy_type = policy.get("policyType")
        return policy_type if isinstance(policy_type, str) and policy_type else None

    def _check_fabric_ownership(self, model_instance: ModelType, existing_data: dict | None) -> None:
        """
        # Summary

        Refuse to create/update an interface whose CURRENT wire policy is fabric-owned. The type-specific `query_all` filters keep
        system routed policy types (`numbered`, `multiSiteLinkMember`, `vrfLiteLinkMember`, ...) out of `before[]`, but that alone only
        protects them from `state: overridden`: an interface the task names explicitly is invisible to the state machine, classified as
        a create, and the bulk POST would replace the fabric link's intent with the host policy (PR #550 review). This guard inspects
        the unfiltered per-switch inventory before any POST/PUT and allows the write only when the existing policy type is one a user
        can create (`CONVERTIBLE_POLICY_TYPES`, e.g. trunkHost -> routedHost) or when the interface has no policy at all.

        Policy type alone cannot express IOS-XE ownership (a fabric-link endpoint can read as a plain `iosXeRoutedHost`, which is
        convertible), so an IOS-XE target that passes the policy-type check is additionally checked against the fabric's links
        (`_check_xe_fabric_link`). NX-OS targets never fetch the links: ND stamps a system policy type on every NX-OS link member.

        ## Raises

        ### RuntimeError

        - If the existing wire policy type is not in `CONVERTIBLE_POLICY_TYPES`.
        - Propagated from `_check_xe_fabric_link` (IOS-XE fabric-link endpoint, or links query failure).
        """
        existing_type = self._existing_policy_type(existing_data)
        disposition = classify_member_policy(existing_type)
        if disposition != MemberPolicyDisposition.NOT_MEMBER:
            if get_member_policy_descriptor(existing_type) is None:
                raise RuntimeError(
                    f"Interface {model_instance.interface_name} on switch {model_instance.switch_ip} is owned by the fabric "
                    f"(system policy '{existing_type}'). Refusing to overwrite it with policy "
                    f"'{self._desired_policy_type(model_instance)}'. Only explicitly supported user-owned member policies "
                    f"can use the dedicated member-safe update path."
                )
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            key = self._member_key(switch_id, model_instance.interface_name)
            if key in self._validated_member_ownership:
                return
            raise RuntimeError(
                f"Interface {model_instance.interface_name} on switch "
                f"{model_instance.switch_ip} uses member policy '{existing_type}', but "
                f"the dedicated member ownership and safe-field checks have not passed."
            )
        if existing_type is None or existing_type in self.CONVERTIBLE_POLICY_TYPES:
            self._check_xe_fabric_link(model_instance, existing_data)
            return
        raise RuntimeError(
            f"Interface {model_instance.interface_name} on switch {model_instance.switch_ip} is owned by the fabric "
            f"(system policy '{existing_type}'). Refusing to overwrite it with policy '{self._desired_policy_type(model_instance)}'. "
            f"Only interfaces carrying a user-managed host policy can be converted; fabric links must be changed through the fabric "
            f"link workflow, not an interface module."
        )

    def _reset_mode(self, switch_id: str) -> ResetMode:
        """
        # Summary

        Return the mode an ethernet interface on `switch_id` is reset to: the default for the switch role (`reset_mode_for_role`), read
        from the switch inventory `FabricContext` already caches. An unknown switch or a missing role is `"trunk"`.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        return reset_mode_for_role(self.fabric_context.get_switch_role(switch_id))

    def _interface_reset_mode(self, iface: dict) -> ResetMode:
        """
        # Summary

        Return the reset mode for the switch an interface record belongs to (`_reset_mode`), identified by the record's `switchId`
        or, when the record carries only `switchIp`, by resolving that address. A record that identifies no known switch is `"trunk"`.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        switch_id = iface.get("switchId")
        if not isinstance(switch_id, str) or not switch_id:
            switch_id = self.fabric_context.switch_map.get(str(iface.get("switchIp") or ""), "")
        return self._reset_mode(switch_id)

    @classmethod
    def _is_absent_delete_reset_target(cls, existing_data: dict, mode: ResetMode = "trunk") -> bool:
        """
        # Summary

        Return `True` only for the exact defaults-only policy an ethernet reset in `mode` leaves on the interface: `trunkHost` /
        `iosXeTrunkHost` in `trunk` mode, `routedHost` / `iosXeRoutedHost` in `routed` mode. The caller passes the mode for the
        interface's switch role (`_reset_mode`), so a defaults-only policy of the other mode is never mistaken for a completed reset.
        NaC callers that omit the mode still get the original trunk-default check.

        A different host policy can have pending CLI too, but an absent delete from this module has no authority to deploy it. Unknown
        or non-default fields fail closed rather than being mistaken for a completed reset.

        ## Raises

        None
        """
        config_data = existing_data.get("configData") or {}
        if not isinstance(config_data, dict) or any(key not in {"mode", "networkOS"} for key in config_data):
            return False
        network_os = config_data.get("networkOS") or {}
        if not isinstance(network_os, dict) or any(key not in {"networkOSType", "policy"} for key in network_os):
            return False
        policy = network_os.get("policy") or {}
        if existing_data.get("interfaceType") != "ethernet" or not isinstance(policy, dict):
            return False
        network_os_type = network_os.get("networkOSType")
        if (
            network_os_type not in ("nx-os", "ios-xe")
            or mode not in ("trunk", "routed")
            or config_data.get("mode") != mode
            or policy.get("policyType") != reset_policy_type(mode, network_os_type)
        ):
            return False
        if mode == "routed":
            return is_default_routed_host_policy(policy)
        if network_os_type == "nx-os":
            defaults = InterfaceDefaultPolicyModel().model_dump(by_alias=True)
        else:
            defaults = XeEthernetTrunkHostPolicyModel.reverse_diff_defaults
        # TODO(4.3.1) interface-get-field-normalization
        # ND 4.3.1 echoes these two NX-OS reset defaults with string values
        # (live-verified on a normalized access port on 2026-10-06). Permit
        # only the exact default values; non-default or unknown fields still
        # prevent an absent task from deploying another policy's pending CLI.
        return all(
            key == "policyType"
            or (key == "description" and value in (None, ""))
            or (network_os_type == "nx-os" and key == "accessVlan" and value in (1, "1"))
            or (network_os_type == "nx-os" and key == "ptp" and (value is False or isinstance(value, str) and value == "false"))
            or (key == "extraConfig" and has_retained_reset_auto_negotiation(config_data))
            or (key in defaults and value == defaults[key])
            for key, value in policy.items()
        )

    def enable_bounded_workflow_reset_evidence(self) -> None:
        """Opt the aggregate workflow into internal-only bounded read retention.

        Workflow normal/info/debug output does not expose raw REST records;
        standalone modules retain their original complete response histories.
        """
        self._bounded_workflow_reset_evidence = True

    def _fabric_reset_negotiation_rows(self, *, switch_ids: Sequence[str] | None = None, refresh: bool = False) -> dict[str, dict]:
        """Index all switch identities, then require CLI proof only for reset targets.

        Interface preview omits some old policy commands that fabric deployment
        will execute. Cache a complete read only during planning; retained reset
        writes and their verification explicitly request a fresh observation.
        Validate newly selected switches on cache hits, since a previously
        unrelated switch may become another workflow family's reset target.
        """
        provider = self._reset_negotiation_preview_cache_provider
        if provider is not None:
            return provider._fabric_reset_negotiation_rows(switch_ids=switch_ids, refresh=refresh)
        targets = set(switch_ids) if switch_ids is not None else {serial for _name, serial, _marker in self._reset_negotiation_preview_scope.values()}
        if not targets:
            raise RuntimeError("Reset negotiation fabric preview lacks an exact target scope")
        fresh = self._reset_negotiation_fabric_preview is None or refresh
        if fresh:
            self._reset_negotiation_fabric_preview = None
            self._reset_negotiation_fabric_validated.clear()
            self._reset_negotiation_fabric_blocks.clear()
            response_start = self.rest_send.response_count
            sequence_start = self.results.task_sequence_number if self.results is not None else 0
            path = f"/api/v1/manage/fabrics/{quote(self.fabric_name, safe='')}/actions/preview"
            result = self._request(path=path, verb=HttpVerbEnum.GET)
            items = result.get("items") if isinstance(result, dict) else None
            if not isinstance(items, list) or not items:
                raise RuntimeError("Reset negotiation fabric preview lacks a non-empty items list")
            indexed = {}
            for row in items:
                if not isinstance(row, dict):
                    raise RuntimeError("Reset negotiation fabric preview contains a malformed switch row")
                switch_id = row.get("switchId")
                if not isinstance(switch_id, str) or not switch_id or switch_id != switch_id.strip() or switch_id in indexed:
                    raise RuntimeError("Reset negotiation fabric preview has missing or duplicate switch identities")
                indexed[switch_id] = row
        else:
            indexed = self._reset_negotiation_fabric_preview
        for switch_id in sorted(targets - self._reset_negotiation_fabric_validated):
            row = indexed.get(switch_id)
            if row is None:
                raise RuntimeError(f"Reset negotiation fabric preview omits switch {switch_id}")
            if row.get("status") not in {"inSync", "outOfSync"}:
                raise RuntimeError(f"Reset negotiation fabric preview has unsupported status for {switch_id}")
            for field in ("runningConfigs", "pendingConfigs", "expectedConfigs"):
                if not isinstance(row.get(field), list) or any(not isinstance(line, str) for line in row[field]):
                    raise RuntimeError(f"Reset negotiation fabric preview lacks valid {field} for {switch_id}")
        self._reset_negotiation_fabric_preview = indexed
        self._reset_negotiation_fabric_validated.update(targets)
        if fresh and self._bounded_workflow_reset_evidence:
            self.rest_send.compact_successful_read_history(response_start, path=path)
            if self.results is not None:
                self.results.compact_successful_read_history(sequence_start, path=path)
        return indexed

    @staticmethod
    def _fabric_interface_lines(lines: list[str], interface_name: str) -> list[str]:
        """Extract exact interface blocks, excluding unrelated CLI and contexts."""
        target = interface_name.casefold()
        selected = False
        result = []
        for raw in (line for chunk in lines for line in chunk.splitlines()):
            line = raw.strip().casefold()
            if not line:
                continue
            header = re.fullmatch(r"interface\s+(.+)", line)
            if header is not None:
                selected = header.group(1) == target
                if selected:
                    result.append(f"interface {target}")
                continue
            if line == "configure terminal" or line in {"end", "exit"} or line.startswith("no interface "):
                selected = False
                continue
            if raw and not raw[0].isspace() and not line.startswith(("!", "#")):
                # The fabric response uses indentation for interface commands.
                # A different top-level context must not leak into this port.
                selected = False
            if selected:
                result.append(line)
        return result

    @staticmethod
    def _fabric_interface_index(lines: list[str]) -> dict[str, list[str]]:
        """Parse exact CLI contexts once; preserve the extractor's full semantics."""
        indexed: dict[str, list[str]] = {}
        selected = None
        for raw in (line for chunk in lines for line in chunk.splitlines()):
            line = raw.strip().casefold()
            if not line:
                continue
            header = re.fullmatch(r"interface\s+(.+)", line)
            if header is not None:
                selected = header.group(1)
                indexed.setdefault(selected, []).append(f"interface {selected}")
                continue
            if line == "configure terminal" or line in {"end", "exit"} or line.startswith("no interface "):
                selected = None
                continue
            if raw and not raw[0].isspace() and not line.startswith(("!", "#")):
                selected = None
            if selected is not None:
                indexed[selected].append(line)
        return indexed

    def _scoped_fabric_reset_lines(self, fabric_row: dict, kind: str, interface_name: str) -> list[str]:
        """Reuse parsed blocks only inside one current immutable preview epoch."""
        owner = self._reset_negotiation_cache_owner()
        if not owner._bounded_workflow_reset_evidence:
            return self._fabric_interface_lines(fabric_row[f"{kind}Configs"], interface_name)
        key = (fabric_row["switchId"], kind)
        if key not in owner._reset_negotiation_fabric_blocks:
            owner._reset_negotiation_fabric_blocks[key] = self._fabric_interface_index(fabric_row[f"{kind}Configs"])
        return list(owner._reset_negotiation_fabric_blocks[key].get(interface_name.casefold(), ()))

    def _reset_negotiation_cache_owner(self):
        return self._reset_negotiation_preview_cache_provider or self

    def _reset_negotiation_marker(self, switch_id: str) -> tuple[int, int]:
        snapshot = self.state_snapshot
        return snapshot.topology_generation, snapshot.switch_revision(switch_id)

    def register_reset_negotiation_preview_scope(self, models: Sequence[ModelType]) -> None:
        """Register only observed NX-OS reset candidates; do not send requests."""
        owner = self._reset_negotiation_cache_owner()
        for model in models:
            switch_id = self._resolve_switch_id(model.switch_ip)
            current = self.state_snapshot.cached_interface(switch_id, model.interface_name)
            config = (current or {}).get("configData") or {}
            network = config.get("networkOS") or {}
            policy = network.get("policy") or {}
            if (
                current is not None
                and current.get("interfaceType") == "ethernet"
                and network.get("networkOSType") == "nx-os"
                and policy.get("policyType") in self.CONVERTIBLE_POLICY_TYPES
                and policy.get("negotiateAuto") is True
            ):
                owner._reset_negotiation_preview_scope[self._member_key(switch_id, model.interface_name)] = (
                    model.interface_name,
                    switch_id,
                    self._reset_negotiation_marker(switch_id),
                )

    def invalidate_reset_negotiation_previews(self, *, clear_scope: bool = True) -> None:
        """Never carry CLI evidence across an attempted workflow mutation."""
        owner = self._reset_negotiation_cache_owner()
        owner._reset_negotiation_interface_preview.clear()
        owner._reset_negotiation_preview_markers.clear()
        owner._reset_negotiation_fabric_preview = None
        owner._reset_negotiation_fabric_validated.clear()
        owner._reset_negotiation_fabric_blocks.clear()
        if clear_scope:
            owner._reset_negotiation_preview_scope.clear()

    @staticmethod
    def _reset_negotiation_interface_cli(row: dict, interface_name: str, switch_id: str) -> dict[str, list[str]]:
        """Keep the original per-target CLI guard for every row in a batch."""
        configs = row["combinedConfigs"]
        by_type = {}
        expected_header = f"interface {interface_name.casefold()}"
        for kind in ("running", "pending", "expected"):
            values = [item.get("config") for item in configs if item["configType"].strip().casefold() == kind]
            if len(values) != 1 or not isinstance(values[0], str):
                raise RuntimeError(f"Reset negotiation preview lacks exact {kind} CLI for {switch_id}/{interface_name}")
            lines = [line.strip().casefold() for line in values[0].splitlines() if line.strip()]
            headers = [line for line in lines if re.match(r"(?:no )?interface\s", line)]
            if any(header != expected_header for header in headers):
                raise RuntimeError(f"Reset negotiation preview includes another interface for {switch_id}/{interface_name}")
            if kind == "running" and expected_header not in headers:
                raise RuntimeError(f"Reset negotiation preview does not identify running interface {switch_id}/{interface_name}")
            by_type[kind] = lines
        return by_type

    def _load_reset_negotiation_interface_previews(self, pairs: Sequence[tuple[str, str]]) -> None:
        """Validate complete exact coverage before publishing any batch evidence."""
        owner = self._reset_negotiation_cache_owner()
        groups = defaultdict(list)
        seen = set()
        for name, switch_id in pairs:
            key = self._normalized_interface_pair(name, switch_id)
            if key is None or key in seen:
                raise RuntimeError("Reset negotiation preview scope is invalid or duplicated")
            seen.add(key)
            groups[switch_id].append((name, switch_id))
        prepared, markers = {}, {}
        try:
            for group in groups.values():
                for offset in range(0, len(group), self.RESET_NEGOTIATION_PREVIEW_ITEMS):
                    batch = group[offset : offset + self.RESET_NEGOTIATION_PREVIEW_ITEMS]
                    recorded = owner.rest_send.response_count
                    result = owner._preview_interfaces({"interfaces": [{"interfaceName": name, "switchId": serial} for name, serial in batch]})
                    if owner.rest_send.response_count <= recorded:
                        raise RuntimeError("Reset negotiation preview returned without a fresh response")
                    _pending, error = self._pending_preview_pairs(result, list(batch))
                    if error is not None:
                        raise RuntimeError(f"Cannot verify reset negotiation batch: {error}")
                    for row in result["configurationDiffs"]:
                        name, serial = row["interfaceName"], row["switchId"]
                        key = self._member_key(serial, name)
                        prepared[key] = self._reset_negotiation_interface_cli(row, name, serial)
                        markers[key] = self._reset_negotiation_marker(serial)
        except Exception:
            self.invalidate_reset_negotiation_previews(clear_scope=False)
            raise
        owner._reset_negotiation_interface_preview.update(prepared)
        owner._reset_negotiation_preview_markers.update(markers)

    @contextmanager
    def _fresh_reset_negotiation_previews(self, pairs: Sequence[tuple[str, str]]):
        """One fresh read-only epoch before a write or after accepted staging."""
        owner = self._reset_negotiation_cache_owner()
        keys = {self._member_key(serial, name) for name, serial in pairs}
        active = owner._reset_negotiation_preview_epoch
        if active is not None:
            if not keys <= active:
                raise RuntimeError("Nested reset negotiation proof exceeds its fresh exact scope")
            yield
            return
        self.invalidate_reset_negotiation_previews(clear_scope=False)
        owner._reset_negotiation_preview_epoch = keys
        try:
            self._load_reset_negotiation_interface_previews(pairs)
            recorded = owner.rest_send.response_count
            owner._fabric_reset_negotiation_rows(switch_ids=[serial for _name, serial in pairs], refresh=True)
            if owner.rest_send.response_count <= recorded:
                raise RuntimeError("Reset negotiation fabric preview returned without a fresh response")
            yield
        finally:
            owner._reset_negotiation_preview_epoch = None
            self.invalidate_reset_negotiation_previews(clear_scope=False)

    def _reset_negotiation_preview(
        self,
        interface_name: str,
        switch_id: str,
        *,
        refresh_fabric: bool = False,
    ) -> dict[str, list[str]]:
        """Read exact CLI using only the current planning or fresh guard epoch."""
        owner = self._reset_negotiation_cache_owner()
        key = self._member_key(switch_id, interface_name)
        active = owner._reset_negotiation_preview_epoch
        if refresh_fabric and active is None:
            with self._fresh_reset_negotiation_previews([(interface_name, switch_id)]):
                return self._reset_negotiation_preview(interface_name, switch_id, refresh_fabric=True)
        if active is not None and key not in active:
            raise RuntimeError("Reset negotiation proof names an interface outside its fresh epoch")
        marker = self._reset_negotiation_marker(switch_id)
        registered = owner._reset_negotiation_preview_scope.get(key)
        cacheable = active is not None or registered is not None and registered[2] == marker
        previous_marker = owner._reset_negotiation_preview_markers.get(key)
        if active is None and previous_marker is not None and previous_marker != marker:
            self.invalidate_reset_negotiation_previews(clear_scope=False)
        if not cacheable or key not in owner._reset_negotiation_interface_preview or owner._reset_negotiation_preview_markers.get(key) != marker:
            if active is not None:
                raise RuntimeError("Fresh reset negotiation observation changed during its proof")
            pairs = (
                [(name, serial) for name, serial, version in owner._reset_negotiation_preview_scope.values() if serial == switch_id and version == marker]
                if cacheable
                else [(interface_name, switch_id)]
            )
            self._load_reset_negotiation_interface_previews(pairs)
        by_type = deepcopy(owner._reset_negotiation_interface_preview[key])
        fabric_rows = self._fabric_reset_negotiation_rows(switch_ids=[switch_id])
        expected_header = f"interface {interface_name.casefold()}"
        if switch_id not in fabric_rows:
            raise RuntimeError(f"Reset negotiation fabric preview omits switch {switch_id}")
        fabric_row = fabric_rows[switch_id]
        for kind in ("running", "pending", "expected"):
            scoped = self._scoped_fabric_reset_lines(fabric_row, kind, interface_name)
            if kind in {"running", "expected"} and expected_header not in scoped:
                raise RuntimeError(f"Reset negotiation fabric preview does not identify {kind} interface {switch_id}/{interface_name}")
            by_type[f"fabric_{kind}"] = scoped
        return by_type

    # TODO(4.3.1) TBD
    # Guard ND-generated "no negotiate auto" reset cleanup with fresh interface
    # and fabric previews before retaining the positive negotiation command.
    def _retain_reset_auto_negotiation(self, interface_name: str, switch_id: str, current: dict | None, *, refresh: bool = False) -> bool:
        """Keep an explicit enabled negotiation command during an automatic-speed reset.

        Initial deletions retain the positive running command from either
        preview surface. Accepted reset recovery requires an actual negative
        pending command; it does not infer safety from the narrower preview.
        """
        if self._reset_mode(switch_id) == "routed":
            # A routed reset replaces the policy with a defaults-only routed host; the trunk reset's negotiation cleanup does not apply.
            return False
        key = self._member_key(switch_id, interface_name)
        config = (current or {}).get("configData") or {}
        network = config.get("networkOS") or {}
        policy = network.get("policy") or {}
        if (
            current is None
            or current.get("interfaceType") != "ethernet"
            or network.get("networkOSType") != "nx-os"
            or policy.get("policyType") not in self.CONVERTIBLE_POLICY_TYPES
            or policy.get("negotiateAuto") is not True
        ):
            return False
        if self._is_retained_reset_candidate(current):
            self._reset_auto_negotiation_retained.add(key)
            # A previous invocation may have accepted this override and then
            # failed its CLI guard. In-memory deployment blocks do not survive
            # that invocation; require fresh proof before treating it as an
            # already-satisfied reset on every replay.
            self._reset_auto_negotiation_deploy_blocks.add(key)
            self._verify_reset_auto_negotiation([(interface_name, switch_id)])
            self._reset_auto_negotiation_checked.add(key)
            return True
        if not refresh and key in self._reset_auto_negotiation_checked:
            return key in self._reset_auto_negotiation_retained
        is_reset = self._is_absent_delete_reset_target(current, self._reset_mode(switch_id))
        if is_reset and not refresh:
            # The switch inventory's cached inSync flag can lag staging. Only
            # the fabric deployment preview can rule out old cleanup entities.
            fabric_row = self._fabric_reset_negotiation_rows(switch_ids=[switch_id], refresh=refresh).get(switch_id)
            if fabric_row is None:
                raise RuntimeError(f"Reset negotiation fabric preview omits switch {switch_id}")
            if fabric_row["status"] == "inSync":
                pending = self._scoped_fabric_reset_lines(fabric_row, "pending", interface_name)
                if "no negotiate auto" not in pending:
                    self._reset_auto_negotiation_checked.add(key)
                    return False
        preview = self._reset_negotiation_preview(interface_name, switch_id, refresh_fabric=refresh)
        unsafe = "no negotiate auto" in preview["pending"] or "no negotiate auto" in preview["fabric_pending"]
        retain = "negotiate auto" in preview["running"] or "negotiate auto" in preview["fabric_running"] or is_reset and unsafe
        if retain:
            self._reset_auto_negotiation_retained.add(key)
            if is_reset and unsafe:
                self._reset_auto_negotiation_repairs.add(key)
        else:
            self._reset_auto_negotiation_retained.discard(key)
        self._reset_auto_negotiation_checked.add(key)
        return retain

    @staticmethod
    def _is_retained_reset_candidate(current: dict) -> bool:
        """Find retained policies that the existing default filter could hide.

        Known non-default fields still make this ordinary configured intent
        eligible for deletion. Unknown fields ignored by the family filter do
        not establish a reset: the caller must run the strict fresh verifier.
        """
        if not has_retained_reset_auto_negotiation(current.get("configData") or {}):
            return False
        # Runtime import avoids the base/subclass import cycle and reuses the
        # exact filter used by the workflow's prospective no-op classification.
        from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import (
            EthernetTrunkHostInterfaceOrchestrator,
        )

        return EthernetTrunkHostInterfaceOrchestrator._is_unconfigured_default(current)

    def requires_reset_auto_negotiation(self, model_instance: ModelType, current: dict | None) -> bool:
        """Plan a bounded repair only for an exact accepted default reset echo."""
        if current is None:
            return False
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        if ai_ebgp_reset_target(self.fabric_context, switch_id) is not None:
            return False  # The AI typed reset uses its own scoped preview proof.
        if self._reset_mode(switch_id) == "routed":
            return False
        if self._is_retained_reset_candidate(current):
            # A loose family filter can ignore unknown API fields. Do not let
            # its no-op result bypass strict verification on a later process.
            self._retain_reset_auto_negotiation(model_instance.interface_name, switch_id, current, refresh=True)
            return False
        if not self._is_absent_delete_reset_target(current, self._reset_mode(switch_id)):
            return False
        self._retain_reset_auto_negotiation(model_instance.interface_name, switch_id, current)
        return self._member_key(switch_id, model_instance.interface_name) in self._reset_auto_negotiation_repairs

    @property
    def reset_auto_negotiation_repairs(self) -> tuple[tuple[str, str], ...]:
        """Exact planner-proven reset repair identities as (switch ID, interface name)."""
        return tuple(sorted(self._reset_auto_negotiation_repairs))

    @property
    def reset_auto_negotiation_deploy_blocks(self) -> tuple[tuple[str, str], ...]:
        """Accepted physical resets missing required fresh staging or CLI proof."""
        return tuple(sorted(self._reset_auto_negotiation_deploy_blocks))

    def deploy_targets(self, targets: Sequence[tuple[str, str]]) -> ResponseType | None:
        blocked = [pair for pair in targets if self._member_key(pair[1], pair[0]) in self._reset_auto_negotiation_deploy_blocks]
        if blocked:
            raise RuntimeError(f"Reset negotiation staging remains unverified for {blocked}; refusing deployment")
        return super().deploy_targets(targets)

    def deploy_accepted_mutations(self) -> list[tuple[str, str]]:
        """Never let the standalone failure finalizer bypass reset CLI proof."""
        if self.deploy:
            unsent = self._unsent_delete_pairs()
            accepted = [pair for pair in self.pending_deploys if pair not in unsent]
            blocked = [pair for pair in accepted if self._member_key(pair[1], pair[0]) in self._reset_auto_negotiation_deploy_blocks]
            if blocked:
                raise RuntimeError(f"Accepted reset negotiation staging remains unverified for {blocked}; failure-path deployment is blocked")
        return super().deploy_accepted_mutations()

    def retains_reset_auto_negotiation(self, model_instance: ModelType, current: dict | None) -> bool:
        """Return the preview-proven prospective reset's negotiation retention."""
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        if ai_ebgp_reset_target(self.fabric_context, switch_id) is not None:
            return False
        return self._retain_reset_auto_negotiation(model_instance.interface_name, switch_id, current)

    def _refresh_retained_reset_context(self, pairs: Sequence[tuple[str, str]]) -> None:
        """Compare fresh intent and CLI before writing a retained reset payload."""
        retained = [pair for pair in pairs if self._member_key(pair[1], pair[0]) in self._reset_auto_negotiation_retained]
        if not retained:
            return
        before = {(name, switch_id): deepcopy(self._existing_interface(name, switch_id)) for name, switch_id in retained}
        self.state_snapshot.refresh(list(dict.fromkeys(switch_id for _name, switch_id in retained)))
        self._membership_index_cache = None
        with self._fresh_reset_negotiation_previews(retained):
            for name, switch_id in retained:
                current = self._existing_interface(name, switch_id)
                old = before[(name, switch_id)]
                if (
                    old is None
                    or current is None
                    or old.get("configData") != current.get("configData")
                    or old.get("interfaceType") != current.get("interfaceType")
                    or not self._retain_reset_auto_negotiation(name, switch_id, current, refresh=True)
                ):
                    raise RuntimeError(f"Reset negotiation context changed for {switch_id}/{name}; rerun with fresh state")
                if self._membership_index().claiming_parents(switch_id, name):
                    raise RuntimeError(f"Reset negotiation target {switch_id}/{name} acquired aggregate ownership; refusing the reset")
                if self._has_blocking_child_subinterfaces(name, switch_id):
                    raise RuntimeError(f"Reset negotiation target {switch_id}/{name} has child subinterfaces; refusing the reset")

    @contextmanager
    def staged_child_deletion_context(self, checker):
        """Use workflow-proven child deletions only during this reset phase.

        Standalone modules have no resolver and retain the live-child guard.
        Restore prior context even if reset validation or transport fails.
        """
        previous = getattr(self, "_staged_child_deletion_check", None)
        self._staged_child_deletion_check = checker
        try:
            yield
        finally:
            self._staged_child_deletion_check = previous

    def _has_blocking_child_subinterfaces(self, name: str, switch_id: str) -> bool:
        """Reject every child except an exact current workflow deletion proof."""
        checker = getattr(self, "_staged_child_deletion_check", None)
        for candidate, current in self._switch_interfaces(switch_id).items():
            if not candidate.startswith(name.casefold() + "."):
                continue
            if (
                not isinstance(current, dict)
                or current.get("switchId") != switch_id
                or str(current.get("interfaceName") or "").casefold() != candidate
                or checker is None
                or not checker(switch_id, current)
            ):
                return True
        return False

    def _verify_reset_auto_negotiation(self, pairs: Sequence[tuple[str, str]]) -> None:
        """Refuse success if controller staging still negates retained negotiation."""
        retained = [pair for pair in pairs if self._member_key(pair[1], pair[0]) in self._reset_auto_negotiation_retained]
        if not retained:
            return
        owner = self._reset_negotiation_cache_owner()
        active = owner._reset_negotiation_preview_epoch
        keys = {self._member_key(serial, name) for name, serial in retained}
        if active is None or not keys <= active:
            self.state_snapshot.refresh(list(dict.fromkeys(switch_id for _name, switch_id in retained)))
        with self._fresh_reset_negotiation_previews(retained):
            for name, switch_id in retained:
                current = self._existing_interface(name, switch_id)
                if (
                    current is None
                    or not self._is_absent_delete_reset_target(current, self._reset_mode(switch_id))
                    or not has_retained_reset_auto_negotiation(current.get("configData") or {})
                ):
                    raise RuntimeError(f"Reset negotiation correction did not reach exact default intent for {switch_id}/{name}")
                preview = self._reset_negotiation_preview(name, switch_id, refresh_fabric=True)
                if (
                    "no negotiate auto" in preview["pending"]
                    or "no negotiate auto" in preview["fabric_pending"]
                    or "negotiate auto" not in preview["expected"]
                    or "negotiate auto" not in preview["fabric_expected"]
                ):
                    raise RuntimeError(f"Reset negotiation preview remains unsafe for {switch_id}/{name}; deployment is not authorized")
                self._reset_auto_negotiation_deploy_blocks.discard(self._member_key(switch_id, name))

    def _can_replay_absent_delete(self, existing_data: dict | None, switch_id: str | None = None) -> bool:
        """Replay only exact ethernet reset echoes, never another policy's staged CLI.

        The reset target depends on the switch role, so the switch must be known. ``switch_id`` is the switch the caller
        resolved from the task and read ``existing_data`` from; it is used when the record omits ``switchId``, which the
        interface response schema permits. A record that names a different switch is never replayed.

        A reset echo with a child subinterface still listed under it is refused (``RuntimeError``) instead of replayed: the
        replay would deploy the parent's pending configuration underneath a configured child (PR #726 review). The cached
        switch inventory answers this, so no request is added.
        """
        if existing_data is None:
            return False
        record_switch_id = existing_data.get("switchId")
        if switch_id is None:
            switch_id = record_switch_id if isinstance(record_switch_id, str) else ""
        elif record_switch_id not in (None, switch_id):
            return False
        ai_target = ai_ebgp_reset_target(self.fabric_context, switch_id)
        name = existing_data.get("interfaceName")
        if ai_target is not None:
            if not matches_ai_ebgp_reset(existing_data, ai_target):
                return False
            if not isinstance(name, str) or not name:
                raise RuntimeError("AI VXLAN EVPN reset replay needs an exact interface identity")
        elif not self._is_absent_delete_reset_target(existing_data, self._reset_mode(switch_id)):
            return False
        if isinstance(name, str) and name and switch_id and self._has_blocking_child_subinterfaces(name, switch_id):
            raise RuntimeError(
                f"Interface {name} on switch {switch_id} is already at its reset default, but child subinterfaces still exist under it. "
                "Refusing to deploy its pending configuration; remove the child subinterfaces first."
            )
        if ai_target is not None:
            if not self.rest_send.check_mode:
                self.verify_ai_ebgp_resets([(name, switch_id)])
            return True
        if has_retained_reset_auto_negotiation(existing_data.get("configData") or {}):
            # Standalone Ethernet modules use this entry point rather than the
            # workflow planner for an accepted reset whose deploy is pending.
            if not isinstance(name, str) or not name or not isinstance(switch_id, str) or not switch_id:
                raise RuntimeError("Retained reset replay requires an exact switch and interface identity")
            self._retain_reset_auto_negotiation(name, switch_id, existing_data, refresh=True)
        return True

    @staticmethod
    def _desired_policy_type(model_instance: ModelType) -> str | None:
        """
        # Summary

        Return the `policy_type` the proposed model carries (`config_data.network_os.policy.policy_type`), or `None` when the model has
        no policy. Used only for error reporting.

        ## Raises

        None
        """
        config_data = getattr(model_instance, "config_data", None)
        network_os = getattr(config_data, "network_os", None)
        policy = getattr(network_os, "policy", None)
        policy_type = getattr(policy, "policy_type", None)
        return getattr(policy_type, "value", policy_type)

    def preflight_safety(self, model_instances: Sequence[ModelType]) -> None:
        """Run platform, fabric-ownership, and member-safety checks without capability API calls."""
        super().preflight_safety(model_instances)
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = self._existing_interface(model_instance.interface_name, switch_id)
            member_target = self._prepare_member_intent(model_instance, existing_data)
            self._check_fabric_ownership(model_instance, existing_data)
            if not member_target:
                self._check_port_channel_restrictions(model_instance, existing_data, allow_unchanged=True)

    def preflight(self, model_instances: Sequence[ModelType]) -> None:
        """
        # Summary

        Extend the shared interface preflight (switch resolution, capability opt-in) with the fabric-ownership and port-channel
        membership guards, so a `--check` run rejects an overwrite of a fabric-owned interface or a prohibited change to a
        port-channel member exactly like a normal run would inside `create`/`update` (PR #550 review). Each interface's current wire
        state comes from the per-switch `interfaceList` cache that `query_all` already populated, so no additional requests are
        issued. Non-mutating: the mutation itself re-runs the same guards against the same cached state.

        ## Raises

        ### RuntimeError

        - Propagated from `NDBaseInterfaceOrchestrator.preflight` (unresolvable `switch_ip`, capability preflight).
        - If any proposed interface currently carries a fabric-owned policy (`_check_fabric_ownership`).
        - If any proposed interface is a port-channel member and a non-whitelisted field would be modified.
        - If the interface-list query used to resolve port-channel membership fails.
        """
        super().preflight(model_instances)

    def preflight_delete(self, model_instances: Sequence[ModelType]) -> None:
        """
        # Summary

        Pre-delete validation run by `NDStateMachine` for `state: deleted` before `delete`/`delete_bulk` — which are skipped
        in `--check` mode — so a dry run fails on an unresolvable `switch_ip`, on an explicitly named port-channel member, or on an
        IOS-XE fabric-link endpoint exactly like a normal run would (PR #550 review). Wire state comes from the per-switch
        `interfaceList` cache `query_all` populated; the only additional request is the once-per-run links GET, and only when an
        IOS-XE interface is named. The fabric-wide `overridden` delete set is not routed through this hook: `delete_bulk` skips
        port-channel members and IOS-XE interfaces silently there.

        For an existing NX-OS interface, the state machine builds the delete set from `before[]`, and `query_all` already keeps the
        system policy types out of it. An absent target is checked against the raw inventory before any deploy replay. An IOS-XE
        fabric-link endpoint reads as a plain `iosXeRoutedHost` and passes that
        filter in the routed module, so it must be refused here (`_check_xe_fabric_link`). Even when a defaults-only endpoint is
        scoped out of `query_all`, an explicitly named `state: deleted` target reaches this hook through the state machine's absent
        target path. The guard therefore checks those names too, including the defaults-only fabric-link endpoints left by ND
        fabric provisioning (lab-verified 2026-09-08: WAN1 GigabitEthernet3, ISN->SITE2 `ebgpVrfLite`).

        ## Raises

        ### RuntimeError

        - If one or more `switch_ip` values do not match any switch in the fabric.
        - If any named interface carries a fabric-owned policy.
        - If any named interface is a port-channel member.
        - If the interface-list query used to resolve port-channel membership fails.
        - Propagated from `_check_xe_fabric_link` (IOS-XE fabric-link endpoint, or links query failure).
        """
        self._require_resolvable_switches(model_instances)
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = self._existing_interface(model_instance.interface_name, switch_id)
            self._check_port_channel_delete_restriction(model_instance, existing_data, switch_id=switch_id)
            self._check_fabric_ownership(model_instance, existing_data)
            self._check_xe_fabric_link(model_instance, existing_data)
            if existing_data is not None and ai_ebgp_reset_target(self.fabric_context, switch_id) is not None:
                self._require_ai_ebgp_reset_source(model_instance.interface_name, switch_id, existing_data)

    @staticmethod
    def _existing_port_channel_id(existing_data: dict | None) -> int | None:
        """
        # Summary

        Return the `portChannelId` value from the interface's `operData`, or `None` when the interface is
        not a port-channel member.

        ND 4.2.1 (lab-verified): every ethernet interface carries `operData.portChannelId`. `-1` means the
        interface is not a member of any port-channel; any other integer is the parent port-channel's ID.
        The field is NOT present in `configData.networkOS.policy` — looking there always returns `None`
        and was the cause of the membership check silently never firing.

        Only a positive integer is treated as membership (NX-OS port-channel IDs are 1-4096). `None`, the
        `-1` sentinel, `0`, and any negative value all return `None`, so every caller can check membership
        uniformly with `is None` / `is not None` and a `0`/non-positive value can never be mistaken for a
        real port-channel by a truthiness test.

        ## Raises

        None
        """
        if existing_data is None:
            return None
        pc_id = existing_data.get("operData", {}).get("portChannelId")
        if not isinstance(pc_id, int) or pc_id < 1:
            return None
        return pc_id

    def _port_channel_delete_restriction(
        self,
        model_instance: ModelType,
        existing_data: dict | None,
        *,
        switch_id: str,
    ) -> str | None:
        """Return the intent-first reason an ethernet delete must be refused.

        Configured intent is authoritative.  A supported member policy is
        protected immediately.  Otherwise the complete cached switch inventory
        is consulted for a parent port-channel or vPC claim before operational
        data is considered.  A recognized user-managed host policy with no
        parent claim is safe to reset even when ND still echoes a stale positive
        ``operData.portChannelId``.

        Unknown/protected member-like policies and unexplained positive
        operational membership remain fail-closed.
        """

        policy_type = self._existing_policy_type(existing_data)
        descriptor = get_member_policy_descriptor(policy_type)
        if descriptor is not None:
            configured_id = None
            if existing_data is not None:
                try:
                    configured_id = parse_member_interface_response(existing_data).normalized_port_channel_id
                except ValueError:
                    configured_id = None
            owner = f"port-channel {configured_id}" if configured_id is not None else f"member policy '{policy_type}'"
            return (
                f"Interface {model_instance.interface_name} is a member of {owner}. "
                "Refusing to normalize a port-channel member (this would strip its "
                "channel-group membership). Remove it from the parent first."
            )

        # State-machine and normal orchestrator flows populate this cache through
        # query_all() / _existing_interface() before deletion.  ``existing_data``
        # is also a documented synthetic test override; when such a direct caller
        # supplies it without a cache, classify only the supplied evidence rather
        # than issuing a surprising extra request.
        parent_claims = (
            self._membership_index().claiming_parents(switch_id, model_instance.interface_name) if self.state_snapshot.has_switch(switch_id) else ()
        )
        if parent_claims:
            parents = ", ".join(sorted(f"{claim.interface_name} ({claim.interface_type}, policy {claim.policy_type!r})" for claim in parent_claims))
            return (
                f"Interface {model_instance.interface_name} is still claimed by parent intent: {parents}. "
                "Refusing to normalize it because that would strip its channel-group membership. "
                "Remove it from the parent and wait for intent reconciliation before retrying."
            )

        disposition = classify_member_policy(policy_type)
        if disposition != MemberPolicyDisposition.NOT_MEMBER:
            return (
                f"Interface {model_instance.interface_name} uses protected or unsupported member policy "
                f"'{policy_type}'. Refusing to normalize it without a modeled ownership contract; "
                "reconcile the parent port-channel first."
            )

        port_channel_id = self._existing_port_channel_id(existing_data)
        if port_channel_id is None:
            return None
        if policy_type in self.CONVERTIBLE_POLICY_TYPES:
            logger.info(
                "Allowing delete of host-policy interface %s on switch %s despite stale operational port-channel %s; "
                "the cached intent contains no parent claim",
                model_instance.interface_name,
                switch_id,
                port_channel_id,
            )
            return None
        return (
            f"Interface {model_instance.interface_name} reports operational membership in port-channel "
            f"{port_channel_id}, but its configured policy is {policy_type!r} and no parent intent claim was found. "
            "Refusing to normalize inconsistent ownership evidence; reconcile the parent and retry."
        )

    def _check_port_channel_delete_restriction(
        self,
        model_instance: ModelType,
        existing_data: dict | None,
        *,
        switch_id: str | None = None,
    ) -> None:
        """
        # Summary

        Apply the shared intent-first deletion classifier and refuse unsafe
        normalization.  Current member policy and parent intent take precedence;
        stale positive operational membership does not override a recognized host
        policy after the parent claim has disappeared.

        ## Raises

        ### RuntimeError

        - If configured or parent intent still claims membership.
        - If member-like or operational evidence is inconsistent and cannot be
          proven safe.
        """
        resolved_switch_id = switch_id or self._resolve_switch_id(model_instance.switch_ip)
        restriction = self._port_channel_delete_restriction(
            model_instance,
            existing_data,
            switch_id=resolved_switch_id,
        )
        if restriction is not None:
            raise RuntimeError(restriction)

    def remove_pending(self) -> ResponseType | None:
        """
        # Summary

        Flush deferred delete-side work. IOS-XE interfaces queued via `_queue_xe_reset` are reset first, one-at-a-time via
        per-interface PUT with the `_xe_reset_payload` body (`_xe_reset_interfaces`). Interfaces queued via `_queue_normalize`
        are then reset in a single bulk `interfaceActions/normalize` POST using the `int_trunk_host` template; interfaces queued
        via `_queue_reset` (those whose wire state carries an unresettable Class C field, and every interface on a switch
        role whose default is a routed host) are reset one-at-a-time via PUT-as-replace. After all paths run, each interface
        carries the default for its switch role and is invisible to subsequent `query_all()` calls on the type-specific filters.

        Fail-fast across the stages: an XE reset failure stops before the NX-OS queues are attempted.

        Physical ethernet interfaces cannot be deleted via `interfaceActions/remove` (silently does nothing for
        physical interfaces) or `DELETE` (returns 500). The normalize endpoint works when given the full
        `int_trunk_host` template defaults with `mode: "trunk"` and `policyType: "trunkHost"`. The PUT path is
        required for `bandwidth` / `debounceLinkupTimer` / `inheritBandwidth` because ND's validator rejects 0/null
        on those three fields, so the normalize template cannot drive them back to default.

        Both queues are drained pair by pair as the controller accepts each reset, so after a failure they hold exactly the
        pairs whose reset was rejected or never attempted (see `_normalize_interfaces` for the mixed HTTP 207 case).

        ## Raises

        ### RuntimeError

        - If an IOS-XE reset PUT fails (raised by `_xe_reset_interfaces` with partial-state detail).
        - If a bulk normalize request fails (raised by `_normalize_interfaces` naming the rejected, accepted, and not-attempted
          interfaces); the message additionally names any per-interface resets that were consequently not attempted.
        - If a per-interface PUT reset fails (raised by `_reset_interfaces` with partial-state detail).
        """
        if not self._pending_normalizes and not self._pending_resets and not self._pending_xe_resets:
            return None
        results: list = []
        if self._pending_xe_resets:
            results.extend(self.remove_pending_queue("platform_reset") or [])
        if self._pending_normalizes:
            try:
                results.extend(self.remove_pending_queue("normalize") or [])
            except RuntimeError as e:
                not_attempted = [name for name, switch_id in self._pending_resets]
                if not_attempted:
                    raise RuntimeError(f"{e} Per-interface resets were not attempted: {not_attempted}.") from e
                raise
        if self._pending_resets:
            # `_reset_interfaces` raises a RuntimeError carrying precise partial-state detail on failure; let it
            # propagate unwrapped rather than re-interpolate the full (now-stale) pending list as an "everything failed" message.
            reset_results = self.remove_pending_queue("reset") or []
            results.extend(reset_results)
        return results

    def remove_pending_queue(self, queue_name: str) -> list[ResponseType] | None:
        """Flush exactly one physical-interface reset queue.

        Keeping platform resets, NX normalize, and NX PUT resets independently flushable lets the aggregate workflow preserve
        family-specific IOS-XE payloads while retaining the global platform-reset -> normalize -> reset ordering.
        """
        if queue_name == "platform_reset":
            return self._xe_reset_interfaces() if self._pending_xe_resets else None
        if queue_name == "normalize":
            return self._normalize_interfaces() if self._pending_normalizes else None
        if queue_name == "reset":
            return self._reset_interfaces() if self._pending_resets else None
        raise ValueError(f"{type(self).__name__} does not support deferred delete queue {queue_name!r}.")

    def _normalize_groups(self) -> list[list[tuple[str, str]]]:
        """
        # Summary

        Split the normalize queue into the request groups `_normalize_interfaces` sends. The normalize 207 response identifies each
        result only by interface `name` (no switch), so a mixed 207 can only be correlated back to `(interface_name, switch_id)` pairs
        when no name repeats within a request. When every queued name is unique the whole queue is one group (one POST, the common
        case); when the same name is queued on more than one switch the queue is grouped per switch (queue order preserved), which
        makes every response item unambiguous at the cost of one POST per switch.

        ## Raises

        None
        """
        names = [name.lower() for name, _switch_id in self._pending_normalizes]
        unique_names = len(set(names)) == len(names)
        groups: dict[tuple[str, bool], list[tuple[str, str]]] = defaultdict(list)
        for name, switch_id in self._pending_normalizes:
            retain = self._retain_reset_auto_negotiation(name, switch_id, self._existing_interface(name, switch_id))
            groups[("" if unique_names else switch_id, retain)].append((name, switch_id))
        return list(groups.values())

    def _normalize_interfaces(self) -> list[ResponseType]:
        """
        # Summary

        Normalize the queued interfaces via `interfaceActions/normalize` using the `InterfaceDefaultConfig` model (the full
        `int_trunk_host` template defaults), one POST per `_normalize_groups` group, dequeuing each group from `_pending_normalizes`
        as the controller accepts it.

        The endpoint answers HTTP 207 with an independent `results[]` status per interface, so a request can reset one interface and
        reject another. On a failed request, the members the response reports as an exact `success` (`_accepted_multistatus_names`;
        vault `multi-status-207-status-field-inconsistent`) are dequeued — their reset IS on the controller, and the module's
        failure-path finalizer (`deploy_accepted_mutations`) must ship it rather than strand it staged, where a retry would filter
        the interface out (its intent is already `trunkHost`) and never deploy it (PR #550 review). Rejected, status-less, and
        unknown-status members stay queued as unsent. Fail-fast across groups: after a failed group the remaining groups are not
        attempted and stay queued. Each group is sent by `_post_normalize`, which resends once without `description` when ND 4.3.1
        rejects the template's empty string.

        ## Raises

        ### RuntimeError

        - If a normalize request fails. The message names the interfaces the controller rejected, the ones it accepted from the same
          request (whose deploy stays queued), and the ones not attempted.
        """
        api_endpoint = EpManageInterfacesNormalize()
        api_endpoint.fabric_name = self.fabric_name
        results: list[ResponseType] = []
        groups = self._normalize_groups()
        for index, group in enumerate(groups):
            # Capture the source policy before the accepted normalize changes
            # the shared snapshot. Only routed-to-trunk resets need this
            # controller-specific sibling-field correction barrier.
            routed = []
            for name, switch_id in group:
                current = self._existing_interface(name, switch_id) or {}
                config = current.get("configData") or {}
                network = config.get("networkOS") or {}
                if (
                    current.get("interfaceType") == "ethernet"
                    and config.get("mode") == "routed"
                    and network.get("networkOSType") == "nx-os"
                    and (network.get("policy") or {}).get("policyType") == "routedHost"
                ):
                    routed.append((name, switch_id))
            self._reset_auto_negotiation_deploy_blocks.update(self._member_key(switch_id, name) for name, switch_id in routed)
            response_start = self.rest_send.response_count
            try:
                results.append(self._post_normalize(api_endpoint, group))
            except Exception as e:
                response = self.rest_send.response_current if self.rest_send.response_count > response_start else None
                accepted = self._dequeue_accepted_normalizes(group, response)
                accepted_pairs = [pair for pair in group if pair not in self._pending_normalizes]
                verification_error = None
                if accepted_pairs:
                    try:
                        # Partial success needs the same staging proof as a
                        # successful group before its accepted subset can deploy.
                        accepted_routed = [pair for pair in routed if pair in accepted_pairs]
                        results.extend(self._correct_normalized_routed_residue(accepted_routed))
                        self._verify_reset_auto_negotiation(accepted_pairs)
                    except Exception as error:
                        verification_error = error
                rejected = [name for name, switch_id in group if (name, switch_id) in self._pending_normalizes]
                not_attempted = [name for later in groups[index + 1 :] for name, _switch_id in later]
                msg = f"Bulk normalize failed for {rejected}: {e}."
                if accepted:
                    msg += f" The controller accepted {accepted} from the same request; their deploy stays queued."
                else:
                    msg += " None of these interfaces were reset."
                if not_attempted:
                    msg += f" Not attempted: {not_attempted}."
                if verification_error is not None:
                    msg += f" Accepted reset staging remains unverified: {verification_error}."
                raise RuntimeError(msg) from e
            # A successful normalize can leave stale routed-policy fields in
            # the new trunk policy. Complete their guarded replacement now,
            # before draining the logical delete or authorizing deployment.
            results.extend(self._correct_normalized_routed_residue(routed))
            for pair in group:
                self._pending_normalizes.remove(pair)
            self._verify_reset_auto_negotiation(group)
        return results

    # TODO(4.2.1) normalize-retains-routed-fields
    # ND can retain routed sibling fields after normalize. This correction uses
    # the qualified field set checked by has_typed_routed_sibling_residue.
    def _correct_normalized_routed_residue(self, pairs: Sequence[tuple[str, str]]) -> list[ResponseType]:
        """Finish accepted routed normalization with staging only.

        ND can echo typed sibling routed fields after the normalize POST. A
        fresh exact default policy with only that known residue is eligible for
        one defaults-only PUT-as-replace. Unknown or changed intent is never
        overwritten, and an uncorrected readback cannot drain the normalize
        queue or reach the final deployment.
        """
        if not pairs:
            return []
        serials = list(dict.fromkeys(switch_id for _name, switch_id in pairs))
        self.state_snapshot.refresh(serials)
        self._membership_index_cache = None
        corrections: list[tuple[str, str]] = []
        for name, switch_id in pairs:
            current = self._existing_interface(name, switch_id)
            if current is None or current.get("switchId") != switch_id or current.get("interfaceName") != name or current.get("interfaceType") != "ethernet":
                raise RuntimeError(f"Normalized reset has no exact fresh interface identity for {switch_id}/{name}")
            model = self.model_class.from_config(
                {"switch_ip": self.fabric_context.get_switch_ip(switch_id), "interface_name": name},
                context={"state": "deleted"},
            )
            self._check_port_channel_delete_restriction(model, current, switch_id=switch_id)
            self._check_fabric_ownership(model, current)
            if self._has_blocking_child_subinterfaces(name, switch_id):
                raise RuntimeError(f"Normalized reset {switch_id}/{name} acquired child subinterfaces; refusing correction")
            if self._is_absent_delete_reset_target(current, self._reset_mode(switch_id)):
                continue
            if not has_typed_routed_sibling_residue(current.get("configData")):
                raise RuntimeError(f"Normalized reset has unexpected fresh policy fields for {switch_id}/{name}")
            without_residue = deepcopy(current)
            policy = without_residue["configData"]["networkOS"]["policy"]
            for field in ROUTED_SIBLING_RESET_FIELDS:
                policy.pop(field, None)
            if not self._is_absent_delete_reset_target(without_residue, self._reset_mode(switch_id)):
                raise RuntimeError(f"Normalized reset changed beyond typed routed residue for {switch_id}/{name}")
            if (switch_id, name.casefold()) in self._fabric_link_endpoints():
                raise RuntimeError(f"Normalized reset {switch_id}/{name} is a fabric-link endpoint; refusing correction")
            corrections.append((name, switch_id))
        results: list[ResponseType] = []
        for name, switch_id in corrections:
            endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            endpoint.set_identifiers(name)
            current = self._existing_interface(name, switch_id)
            retain = self._retain_reset_auto_negotiation(name, switch_id, current)
            self._refresh_retained_reset_context([(name, switch_id)])
            if retain:
                self._reset_auto_negotiation_deploy_blocks.add(self._member_key(switch_id, name))
            payload = InterfaceDefaultConfig.to_reset_payload(name, switch_id, retain_auto_negotiation=retain)
            results.append(self._request(path=endpoint.path, verb=endpoint.verb, data=payload))
        if corrections:
            self.state_snapshot.refresh(list(dict.fromkeys(switch_id for _name, switch_id in corrections)))
            self._membership_index_cache = None
            for name, switch_id in corrections:
                current = self._existing_interface(name, switch_id)
                if (
                    current is None
                    or current.get("switchId") != switch_id
                    or current.get("interfaceName") != name
                    or not self._is_absent_delete_reset_target(current, self._reset_mode(switch_id))
                ):
                    raise RuntimeError(f"Routed residue correction did not reach exact fresh reset intent for {switch_id}/{name}")
                if self._membership_index().claiming_parents(switch_id, name):
                    raise RuntimeError(f"Routed residue correction {switch_id}/{name} acquired aggregate ownership")
                if self._has_blocking_child_subinterfaces(name, switch_id):
                    raise RuntimeError(f"Routed residue correction {switch_id}/{name} acquired child subinterfaces")
        for name, switch_id in pairs:
            key = self._member_key(switch_id, name)
            if key not in self._reset_auto_negotiation_retained:
                self._reset_auto_negotiation_deploy_blocks.discard(key)
        return results

    def _post_normalize(self, api_endpoint: EpManageInterfacesNormalize, group: list[tuple[str, str]]) -> ResponseType:
        """
        # Summary

        POST one normalize group and return the response `DATA`. The first attempt of a run sends the full `int_trunk_host` template,
        including `description: ""`, which is what ND 4.2.1 needs to clear a description (4.2.1 leaves an omitted field untouched).
        ND 4.3.1 enforces the spec's `interfaceDescription` minLength 1 and rejects that body outright with HTTP 400
        `Error at /configData/networkOS/policy/description: minimum string length is 1`, while it does reset an omitted field. On that
        exact rejection the group is resent once without `description`, and `_normalize_omits_description` stays set so later groups
        in the run skip the failing attempt. Lab-verified on 4.2.1.10 and 4.3.1.175 (2026-09-11); vault
        `empty-interface-description-accepted`. Any other failure, and a failure of the resend, propagates unchanged so the caller's
        partial-success bookkeeping is unaffected: a 400 rejects the whole request, so nothing in the group was accepted by the first
        attempt.

        ## Raises

        ### Exception

        - If the normalize request fails for any reason other than the ND 4.3.1 empty-description rejection, or if the resend fails.
        """
        self._refresh_retained_reset_context(group)
        retain = all(self._member_key(switch_id, name) in self._reset_auto_negotiation_retained for name, switch_id in group)
        if retain:
            self._reset_auto_negotiation_deploy_blocks.update(self._member_key(switch_id, name) for name, switch_id in group)
        payload = InterfaceDefaultConfig.to_normalize_payload(
            group,
            omit_description=self._normalize_omits_description,
            retain_auto_negotiation=retain,
        )
        response_count = self.rest_send.response_count
        try:
            return self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
        except Exception:
            # TODO(4.3.1) empty-interface-description-accepted
            # The spec types the ethernet policy `description` as `interfaceDescription` (minLength 1) on both releases. ND 4.2.1 does
            # not enforce it and needs `description: ""` to clear a description (an omitted field is left untouched); ND 4.3.1 enforces
            # it (HTTP 400 `minimum string length is 1`) but resets an omitted field. Send the empty string first and, on that exact
            # 400, resend the group without the key. Lab-verified 2026-09-11 on 4.2.1.10 and 4.3.1.175. The sibling site in
            # `ethernet_dot1q_tunnel_host_interface.py` carries the same marker.
            if not self._normalize_omits_description and self._rejected_empty_description(response_count):
                self._normalize_omits_description = True
                payload = InterfaceDefaultConfig.to_normalize_payload(group, omit_description=True, retain_auto_negotiation=retain)
                return self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
            raise

    def _rejected_empty_description(self, response_count: int) -> bool:
        """
        # Summary

        Return `True` if the most recent response is a fresh HTTP 400 whose schema errors name `/configData/networkOS/policy/description`
        with `minimum string length`, i.e. ND 4.3.1 refusing the template's empty description. `response_count` is
        `rest_send.response_count` before the request: `RestSend` keeps the previous `response_current` when the sender raises (issue #554),
        so the response is only read when the count grew. The count is read, never the copying `responses` list, because this runs once
        per normalize group and the history holds one inventory response per switch (PR #563 review).

        ## Raises

        None
        """
        if self.rest_send.response_count <= response_count:
            return False
        response = self.rest_send.response_current
        if response.get("RETURN_CODE") != 400:
            return False
        data = response.get("DATA")
        errors = data.get("errors") if isinstance(data, dict) else None
        if not isinstance(errors, list):
            return False
        for error in errors:
            detail = str(error.get("description", "")) if isinstance(error, dict) else ""
            if "/policy/description" in detail and "minimum string length" in detail:
                return True
        return False

    def _dequeue_accepted_normalizes(
        self,
        group: list[tuple[str, str]],
        response: dict | None = None,
    ) -> list[str]:
        """
        # Summary

        After a failed normalize request for `group`, dequeue from `_pending_normalizes` every member that the response captured for
        that exact request reported as an exact `success` (HTTP 207 Multi-Status only; see `_accepted_multistatus_names`) and return
        their names in request order. Names are unique within a group by construction (`_normalize_groups`), so a response `name` maps
        to exactly one pair. Returns an empty list when the request produced no response or was not a partial 207. The optional fallback
        preserves compatibility for direct callers while `_normalize_interfaces` always supplies request-scoped evidence (issue #554).

        ## Raises

        None
        """
        accepted_names = self._accepted_multistatus_names(response)
        accepted: list[str] = []
        for interface_name, switch_id in group:
            if interface_name.lower() in accepted_names:
                self._pending_normalizes.remove((interface_name, switch_id))
                accepted.append(interface_name)
        return accepted

    def _require_ai_ebgp_reset_source(self, interface_name: str, switch_id: str, raw: dict | None) -> None:
        """Require a supported host policy and protect ports used by fabric links."""
        config = (raw or {}).get("configData") or {}
        network = config.get("networkOS") or {}
        policy = network.get("policy") or {}
        allowed = {"access": "accessHost", "trunk": "trunkHost", "routed": "routedHost", "dot1qTunnel": "dot1qTunnelHost"}
        if (
            not raw
            or raw.get("interfaceType") != "ethernet"
            or raw.get("switchId") not in (None, switch_id)
            or str(raw.get("interfaceName") or "").casefold() != interface_name.casefold()
            or network.get("networkOSType") != "nx-os"
            or not isinstance(config.get("mode"), str)
            or allowed.get(config["mode"]) != policy.get("policyType")
            or config["mode"] not in allowed
            or any(owner not in (None, "") for owner in (raw.get("primaryInterface"), config.get("primaryInterface"), policy.get("primaryInterface")))
            or any(policy.get(field) not in (None, "") for field in ("extraConfig", "qosPolicy", "queuingPolicy"))
            or any(policy.get(field) is not None and policy[field] is not False and policy[field] != "false" for field in ("qos", "pfc", "ptp"))
        ):
            raise RuntimeError(f"AI VXLAN EVPN Ethernet reset has no safe standalone policy for {switch_id}/{interface_name}")

        if (switch_id, interface_name.casefold()) in self._fabric_link_endpoints(include_discovered=True):
            raise RuntimeError(f"AI VXLAN EVPN Ethernet reset cannot change the observed fabric link endpoint {switch_id}/{interface_name}")

    def _ai_ebgp_reset_preview_rows(self, switch_ids: set[str]) -> dict[str, dict]:
        """Recompute only the reset switches; accept a reciprocal peer with no commands."""
        path = f"/api/v1/manage/fabrics/{quote(self.fabric_name, safe='')}/switchActions/preview?forceShowRun=true&recompute=true&showBrief=false"
        preview = self._request(path=path, verb=HttpVerbEnum.POST, data={"switchIds": sorted(switch_ids)})
        rows = preview.get("items") if isinstance(preview, dict) else None
        if not isinstance(rows, list):
            raise RuntimeError("AI VXLAN EVPN Ethernet reset preview lacks switch results")
        verified = {}
        for row in rows:
            if not isinstance(row, dict):
                raise RuntimeError("AI VXLAN EVPN Ethernet reset preview contains a malformed switch result")
            switch_id = row.get("switchId")
            if not isinstance(switch_id, str) or switch_id in verified or row.get("fabricName") != self.fabric_name:
                raise RuntimeError("AI VXLAN EVPN Ethernet reset preview contains an ambiguous switch identity")
            record = self.fabric_context.get_switch_record(switch_id) or {}
            if row.get("switchIp") != record.get("fabricManagementIp") or not record.get("fabricManagementIp"):
                raise RuntimeError(f"AI VXLAN EVPN Ethernet reset preview changed the identity of {switch_id}")
            if row.get("status") not in {"inSync", "outOfSync"} or any(
                not isinstance(row.get(field), list) or not all(isinstance(line, str) for line in row[field])
                for field in ("runningConfigs", "expectedConfigs", "pendingConfigs")
            ):
                raise RuntimeError(f"AI VXLAN EVPN Ethernet reset preview is incomplete for {switch_id}")
            if switch_id not in switch_ids:
                peer = (record.get("vpcData") or {}).get("peerSwitchId")
                peer_record = self.fabric_context.get_switch_record(peer) if isinstance(peer, str) else None
                if (
                    peer not in switch_ids
                    or record.get("fabricName") != self.fabric_name
                    or (peer_record or {}).get("fabricName") != self.fabric_name
                    or ((peer_record or {}).get("vpcData") or {}).get("peerSwitchId") != switch_id
                    or row["status"] != "inSync"
                    or row["pendingConfigs"]
                ):
                    raise RuntimeError(f"AI VXLAN EVPN Ethernet reset preview contains unexpected switch {switch_id}")
            verified[switch_id] = row
        if not switch_ids <= set(verified):
            raise RuntimeError("AI VXLAN EVPN Ethernet reset preview omitted a target switch")
        return verified

    def verify_ai_ebgp_resets(
        self,
        targets: Sequence[tuple[str, str]],
        *,
        retired_channels: Mapping[tuple[str, str], int] | None = None,
    ) -> None:
        """Verify staged reset policies and removal of old switching CLI."""
        pairs = tuple(dict.fromkeys(targets))
        if not pairs:
            return
        switch_ids = {switch_id for _name, switch_id in pairs}
        inventory = self.state_snapshot.refresh(switch_ids)
        staged = {}
        for name, switch_id in pairs:
            current = inventory.get(switch_id, {}).get(name.casefold())
            target = ai_ebgp_reset_target(self.fabric_context, switch_id)
            retired_channel_id = (retired_channels or {}).get((name.casefold(), switch_id))
            if (
                not current
                or current.get("switchId") not in (None, switch_id)
                or str(current.get("interfaceName") or "").casefold() != name.casefold()
                or target is None
                or not matches_ai_ebgp_reset(current, target, retired_channel_id=retired_channel_id)
            ):
                raise RuntimeError(f"AI VXLAN EVPN Ethernet reset did not reach the exact configured default for {switch_id}/{name}")
            self._require_ai_ebgp_reset_source(name, switch_id, current)
            staged[name, switch_id] = (target[0], retired_channel_id)

        previews = self._ai_ebgp_reset_preview_rows(switch_ids)
        cli = {
            switch_id: tuple(self._fabric_interface_index(previews[switch_id][field]) for field in ("runningConfigs", "expectedConfigs", "pendingConfigs"))
            for switch_id in switch_ids
        }
        for (name, switch_id), (mode, retired_channel_id) in staged.items():
            running, expected, pending = (set(blocks.get(name.casefold(), ())) for blocks in cli[switch_id])
            removed_switching = [
                line for line in running if line.startswith(("switchport trunk ", "switchport access vlan ", "switchport mode trunk")) and line not in expected
            ]
            if not expected or "switchport mode trunk" in expected or any(f"no {line}" not in pending for line in removed_switching):
                raise RuntimeError(f"AI VXLAN EVPN Ethernet reset preview still carries old switchport intent for {switch_id}/{name}")
            if mode == "access" and "switchport mode access" not in expected:
                raise RuntimeError(f"AI VXLAN EVPN access reset preview lacks access mode for {switch_id}/{name}")
            if mode == "routed" and any(line.startswith("switchport") for line in expected):
                raise RuntimeError(f"AI VXLAN EVPN routed reset preview contains Layer 2 configuration for {switch_id}/{name}")
            if retired_channel_id is not None:
                if any(line.startswith("channel-group ") for line in expected):
                    raise RuntimeError(f"AI VXLAN EVPN retirement preview still assigns a channel group to {switch_id}/{name}")
                for line in running:
                    if not line.startswith("channel-group "):
                        continue
                    old_membership = re.fullmatch(rf"channel-group {retired_channel_id} mode (active|passive|on)", line)
                    if old_membership is None or f"no channel-group {retired_channel_id} force mode {old_membership[1]}" not in pending:
                        raise RuntimeError(f"AI VXLAN EVPN retirement preview does not remove the old channel group from {switch_id}/{name}")

    def _reset_interfaces(self) -> list[ResponseType]:
        """
        # Summary

        Reset queued interfaces one-at-a-time via PUT-as-replace using the minimal `InterfaceDefaultConfig.to_reset_payload`
        body. There is no bulk PUT equivalent. This path clears unresettable
        Class C fields, existing storm thresholds, and qualified routed residue.

        Fail-fast: on the first PUT failure the remaining interfaces are not attempted. ND has no rollback for a per-interface
        PUT, so interfaces reset before the failure stay at fabric default; the raised error names which interfaces
        succeeded, which one failed, and which were not attempted so the user can reconcile the partial state.

        ## Raises

        ### RuntimeError

        - If a per-interface PUT request fails. The message names the failed interface, the interfaces successfully reset
          before it (now at fabric default, not rolled back), and the interfaces not attempted.
        """
        results: list[ResponseType] = []
        succeeded: list[str] = []
        # Iterate over a snapshot: each pair is dequeued as soon as its PUT succeeds, so after a failure the queue holds exactly
        # the failed and not-attempted pairs and the failure-path finalizer (`_unsent_delete_pairs`) never deploys them.
        pending = list(self._pending_resets)
        accepted_ai = []
        for index, (interface_name, switch_id) in enumerate(pending):
            api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(interface_name)
            ai_target = ai_ebgp_reset_target(self.fabric_context, switch_id)
            routed = ai_target is None and self._reset_mode(switch_id) == "routed"
            if ai_target is not None:
                self._require_ai_ebgp_reset_source(interface_name, switch_id, self._existing_interface(interface_name, switch_id))
                payload = ai_ebgp_reset_payload(interface_name, switch_id, ai_target)
                self._reset_auto_negotiation_deploy_blocks.add(self._member_key(switch_id, interface_name))
            elif routed:
                # The switch role's default is a routed host: replace the policy with the defaults-only routed body. The trunk reset's
                # negotiation bookkeeping (and its preview reads) does not apply to a routed target.
                payload = InterfaceDefaultConfig.to_routed_reset_payload(interface_name, switch_id)
            else:
                retain = self._retain_reset_auto_negotiation(interface_name, switch_id, self._existing_interface(interface_name, switch_id))
                self._refresh_retained_reset_context([(interface_name, switch_id)])
                payload = InterfaceDefaultConfig.to_reset_payload(interface_name, switch_id, retain_auto_negotiation=retain)
                if retain:
                    self._reset_auto_negotiation_deploy_blocks.add(self._member_key(switch_id, interface_name))
            try:
                results.append(self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload))
            except Exception as e:
                not_attempted = [name for name, switch_id in pending[index + 1 :]]
                raise RuntimeError(
                    f"Reset failed at {interface_name} on {switch_id}: {e}. "
                    f"Successfully reset before failure: {succeeded or 'none'}. "
                    f"Not attempted: {not_attempted or 'none'}. "
                    f"Interfaces reset before the failure are now at fabric default and were not rolled back."
                ) from e
            succeeded.append(interface_name)
            self._pending_resets.remove((interface_name, switch_id))
            if ai_target is not None:
                accepted_ai.append((interface_name, switch_id))
            elif not routed:
                self._verify_reset_auto_negotiation([(interface_name, switch_id)])
        if accepted_ai:
            self.verify_ai_ebgp_resets(accepted_ai)
            self._reset_auto_negotiation_deploy_blocks.difference_update(self._member_key(switch_id, name) for name, switch_id in accepted_ai)
        return results

    def _xe_reset_interfaces(self) -> list[ResponseType]:
        """
        # Summary

        Reset queued IOS-XE interfaces one-at-a-time via per-interface PUT with the `_xe_reset_payload` body. There is no bulk
        equivalent for IOS-XE (`interfaceActions/normalize` carries the NX-shaped `int_trunk_host` body).

        Fail-fast: on the first PUT failure the remaining XE interfaces are not attempted. ND has no rollback for a per-interface
        PUT, so interfaces reset before the failure stay at fabric default; the raised error names which XE interfaces succeeded,
        which one failed, and which were not attempted so the user can reconcile the partial state.

        ## Raises

        ### RuntimeError

        - If an XE reset PUT request fails (with partial-state detail as described above).
        """
        results: list[ResponseType] = []
        succeeded: list[str] = []
        # Iterate over a snapshot: each pair is dequeued as soon as its PUT succeeds, so after a failure the queue holds exactly
        # the failed and not-attempted pairs and the failure-path finalizer (`_unsent_delete_pairs`) never deploys them.
        pending = list(self._pending_xe_resets)
        for index, (interface_name, switch_id) in enumerate(pending):
            api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(interface_name)
            payload = self._xe_reset_payload(interface_name, switch_id, self._reset_mode(switch_id))
            try:
                results.append(self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload))
            except Exception as e:
                not_attempted = [name for name, _switch_id in pending[index + 1 :]]
                raise RuntimeError(
                    f"IOS-XE reset failed at {interface_name} on {switch_id}: {e}. "
                    f"Successfully reset before failure: {succeeded or 'none'}. "
                    f"Not attempted: {not_attempted or 'none'}. "
                    f"Interfaces reset before the failure are now at fabric default and were not rolled back."
                ) from e
            succeeded.append(interface_name)
            self._pending_xe_resets.remove((interface_name, switch_id))
        return results

    def _unsent_delete_pairs(self) -> set[tuple[str, str]]:
        """
        # Summary

        Extend the base set of not-yet-accepted delete pairs with ethernet's deferred queues: the bulk normalize queue (dequeued
        per request group as the controller accepts it, and per exact-success member on a mixed HTTP 207), the per-interface
        reset queue, and the IOS-XE reset queue (both dequeued pair by pair as each PUT succeeds). See
        `NDBaseInterfaceOrchestrator._unsent_delete_pairs` / `deploy_accepted_mutations`.

        ## Raises

        None
        """
        return super()._unsent_delete_pairs() | set(self._pending_normalizes) | set(self._pending_resets) | set(self._pending_xe_resets)

    def create(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Create an ethernet interface configuration. Resolves `switch_ip` from the model instance, fetches the
        interface's current wire state to enforce the fabric-ownership and port-channel membership guards, injects `switchId`,
        and wraps the payload in an `interfaces` array. Queues a deploy for later bulk execution via `deploy_pending`.

        An `existing_data` keyword argument, when supplied, overrides the fetched wire state (used by tests).

        ## Raises

        ### RuntimeError

        - If the interface currently carries a fabric-owned policy (`_check_fabric_ownership`).
        - If the interface is a port-channel member and non-whitelisted fields are being modified.
        - If the interface-list query used to resolve port-channel membership fails.
        - If the create API request fails.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = kwargs.get("existing_data") or self._existing_interface(model_instance.interface_name, switch_id)
            existing_policy_type = self._existing_policy_type(existing_data)
            if classify_member_policy(existing_policy_type) != MemberPolicyDisposition.NOT_MEMBER:
                raise RuntimeError(
                    f"Interface {model_instance.interface_name} already exists with member "
                    f"policy '{existing_policy_type}'; a member must never be sent through "
                    f"the create endpoint."
                )
            self._check_fabric_ownership(model_instance, existing_data)
            self._check_port_channel_restrictions(model_instance, existing_data)
            api_endpoint = self._configure_endpoint(self.create_endpoint(), switch_sn=switch_id)
            payload = model_instance.to_payload()
            payload["switchId"] = switch_id
            request_body = {"interfaces": [payload]}
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=request_body)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            raise RuntimeError(f"Create failed for {model_instance.get_identifier_value()}: {e}") from e

    def prepare_bulk_member_update(self, model_instance: ModelType) -> dict[str, Any] | None:
        """Opt-in qualification candidate for ordinary NX-OS member updates."""
        version = self.rest_send.controller_version or ""
        match = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
        if match is None or tuple(map(int, match.groups())) < (4, 3, 1):
            return None
        switch_id = self._resolve_switch_id(model_instance.switch_ip)
        if self.state_snapshot is None or not self.state_snapshot.has_switch(switch_id):
            return None
        current = self.state_snapshot.cached_interface(switch_id, model_instance.interface_name)
        descriptor = get_member_policy_descriptor(self._existing_policy_type(current))
        if descriptor is None or descriptor.network_os != "nx-os" or descriptor.pair_aware:
            return None
        if not isinstance(current, dict) or current.get("switchId") != switch_id or current.get("interfaceType") != "ethernet":
            raise RuntimeError("Member bulk update requires an exact observed Ethernet identity")
        if not self._prepare_member_intent(model_instance, current):
            raise RuntimeError("Member bulk update requires explicit member-safe intent")
        self._check_fabric_ownership(model_instance, current)
        key = self._member_key(switch_id, model_instance.interface_name)
        return build_member_update_payload(
            current,
            self._member_intents[key].requested_values,
            switch_id=switch_id,
            pair_validated=bool(self._validated_member_ownership[key].pair_validated),
        )

    def modify_bulk_members_prepared(self, payloads, *, payload_orchestrators, payload_models, grouping_mode="switch_policy"):
        """Experimental bounded-group transport retaining member safety.

        Existing generic bulk guards remain unchanged. This path is available
        only through the workflow's explicit member-batching opt-in. Wider
        modes are separately named experimental qualification controls.
        """
        if grouping_mode not in {"switch_policy", "experimental_policy", "experimental_mixed"}:
            raise ValueError("Unknown member batching qualification mode")
        if not 2 <= len(payloads) <= 10000 or len(payload_orchestrators) != len(payloads) or len(payload_models) != len(payloads):
            raise ValueError("Member bulk update requires 2–10000 aligned items")
        snapshot = self.state_snapshot
        requested, owners, observed, grouping = {}, {}, {}, set()
        for payload, owner, model in zip(payloads, payload_orchestrators, payload_models):
            if not isinstance(owner, EthernetBaseOrchestrator) or owner.state_snapshot is not snapshot or owner.fabric_name != self.fabric_name:
                raise ValueError("Member bulk update requires shared family and fabric context")
            expected = owner.prepare_bulk_member_update(model)
            if expected is None or expected != payload:
                raise ValueError("Member bulk payload differs from its proved safe singular body")
            serial, name = payload["switchId"], payload["interfaceName"]
            key = serial.casefold(), name.casefold()
            if key in requested:
                raise ValueError("Member bulk update contains a repeated exact identity")
            grouping.add((serial, payload["configData"]["networkOS"]["policy"]["policyType"]))
            requested[key], owners[key] = (serial, name), owner
            observed[key] = snapshot.cached_interface(serial, name)
        if grouping_mode == "switch_policy" and len(grouping) != 1:
            raise ValueError("switch_policy requires one switch and member policy per request")
        if grouping_mode == "experimental_policy" and len({policy for _serial, policy in grouping}) != 1:
            raise ValueError("experimental_policy requires one member policy per request")
        from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_interfaces import EpManageInterfacesModify

        endpoint = EpManageInterfacesModify()
        endpoint.fabric_name = self.fabric_name
        recorded = self.rest_send.response_count
        try:
            result = self._request(path=endpoint.path, verb=endpoint.verb, data={"interfaces": list(payloads)})
        except Exception:
            accepted = set()
            if self.rest_send.response_count > recorded and self.rest_send.return_code == 207:
                accepted, _exact = self._bulk_modify_classify_result_pairs(requested)
            for key in accepted:
                serial, name = requested[key]
                owners[key]._queue_deploy(name, serial)
            snapshot.mark_dirty({serial for serial, _name in requested.values()})
            raise
        if self.rest_send.response_count <= recorded:
            snapshot.mark_dirty({serial for serial, _name in requested.values()})
            raise RuntimeError("Member bulk dispatch returned without a fresh response")
        accepted, exact = self._bulk_modify_classify_result_pairs(requested)
        for key in accepted:
            serial, name = requested[key]
            owners[key]._queue_deploy(name, serial)
        if self.rest_send.return_code != 207 or not exact or accepted != set(requested):
            snapshot.mark_dirty({serial for serial, _name in requested.values()})
            raise RuntimeError("Member bulk result did not prove exact success for every requested identity")
        upserts = {}
        for payload in payloads:
            key = payload["switchId"].casefold(), payload["interfaceName"].casefold()
            row = deepcopy(observed[key])
            row["configData"] = deepcopy(payload["configData"])
            owners[key]._member_records[owners[key]._member_key(payload["switchId"], payload["interfaceName"])] = row
            upserts.setdefault(payload["switchId"], []).append(row)
        for switch_id, rows in upserts.items():
            snapshot.apply_overlay(switch_id, upserts=rows)
        return result

    def _update_member(self, model_instance: ModelType, switch_id: str, existing_data: dict) -> ResponseType:
        """PUT a validated member-policy payload without changing its membership.

        The original explicit caller fields were captured in preflight before the state
        machine merged its host-shaped planning projection. Direct orchestrator callers are
        also safe: when no intent exists yet, the same validation is performed here.
        """
        key = self._member_key(switch_id, model_instance.interface_name)
        if key not in self._member_intents:
            self._prepare_member_intent(model_instance, existing_data)
        self._check_fabric_ownership(model_instance, existing_data)

        intent = self._member_intents.get(key)
        ownership = self._validated_member_ownership.get(key)
        if intent is None or ownership is None:
            raise RuntimeError(f"Member-safe intent or ownership proof is missing for " f"{model_instance.interface_name} on switch {switch_id}.")
        api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
        api_endpoint.set_identifiers(model_instance.interface_name)
        payload = build_member_update_payload(
            existing_data,
            intent.requested_values,
            switch_id=switch_id,
            pair_validated=bool(ownership.pair_validated),
        )
        result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)

        # Keep discovery coherent without a post-write GET. Only configData changed; retain
        # operational evidence and other response metadata from the cached record.
        updated_record = deepcopy(existing_data)
        updated_record["switchId"] = switch_id
        updated_record["configData"] = deepcopy(payload["configData"])
        if self.state_snapshot.has_switch(switch_id):
            self.state_snapshot.apply_overlay(switch_id, upserts=[updated_record])
        self._member_records[key] = updated_record
        # The safe overlay cannot change member policy, primaryInterface, port-channel
        # identity, or parent membership lists. Retain the cached ownership index and
        # its proofs across later member PUTs in this invocation.
        self._queue_deploy(model_instance.interface_name, switch_id)
        return result

    def update(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Update an ethernet interface configuration. Resolves `switch_ip` from the model instance, fetches the
        interface's current wire state to enforce the fabric-ownership and port-channel membership guards, injects
        `switchId` into the payload. Queues a deploy for later bulk execution via `deploy_pending`.

        An `existing_data` keyword argument, when supplied, overrides the fetched wire state (used by tests).

        ## Raises

        ### RuntimeError

        - If the interface currently carries a fabric-owned policy (`_check_fabric_ownership`).
        - If the interface is a port-channel member and non-whitelisted fields are being modified.
        - If the interface-list query used to resolve port-channel membership fails.
        - If the update API request fails.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = kwargs.get("existing_data") or self._existing_interface(model_instance.interface_name, switch_id)
            existing_policy_type = self._existing_policy_type(existing_data)
            if get_member_policy_descriptor(existing_policy_type) is not None:
                if existing_data is None:
                    raise AssertionError("Member update requires existing interface data")
                return self._update_member(model_instance, switch_id, existing_data)
            if self._staged_detachment_default_corrections(model_instance, existing_data):
                existing_data = self._refresh_staged_detachment_context(model_instance)
            self._check_fabric_ownership(model_instance, existing_data)
            self._check_port_channel_restrictions(model_instance, existing_data)
            api_endpoint = self._configure_endpoint(self.update_endpoint(), switch_sn=switch_id)
            api_endpoint.set_identifiers(model_instance.interface_name)
            payload = self._bulk_modify_payload(model_instance, switch_id)
            payload["switchId"] = switch_id
            result = self._request(path=api_endpoint.path, verb=api_endpoint.verb, data=payload)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return result
        except Exception as e:
            raise RuntimeError(f"Update failed for {model_instance.get_identifier_value()}: {e}") from e

    def _bulk_modify_guard(self, model_instance: ModelType, current: dict[str, Any]) -> None:
        """Keep the singular Ethernet ownership and membership guards on the fast path."""
        self._check_fabric_ownership(model_instance, current)
        self._check_port_channel_restrictions(model_instance, current)

    def delete(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Queue an ethernet interface for a reset to the default for its switch role (`_reset_mode`, issue #723). The request is
        deferred to `remove_pending()`. On a role whose default is a trunk host (leaf, tor) the interface is queued for bulk
        normalization to the `int_trunk_host` template via `interfaceActions/normalize`, or for the per-interface reset PUT when it
        carries fields normalize cannot clear. On a role whose default is a routed host (spine and border roles) it is always queued
        for the per-interface reset PUT, which carries the defaults-only `routedHost` body: normalize merges a routed template
        instead of replacing the policy. An IOS-XE interface is instead queued for the per-interface XE reset PUT
        (`_queue_xe_reset`) after the fabric-link endpoint check (`_check_xe_fabric_link`); its body follows the switch role too.

        After the reset the interface carries the role default (`trunkHost` or a defaults-only `routedHost`), which the
        type-specific filters in `query_all()` keep out of scope on subsequent runs.

        A deploy is also queued to push the normalized config to the switch.

        Refuses to act on a port-channel member: normalizing would strip the channel-group membership and silently
        detach the interface from its port-channel, which is almost never the intent behind a delete request.

        An `existing_data` keyword argument, when supplied, overrides the fetched wire state (used by tests).

        ## Raises

        ### RuntimeError

        - If switch IP resolution fails.
        - If the interface-list query used to resolve port-channel membership fails.
        - If the interface is a port-channel member.
        - Propagated from `_check_xe_fabric_link` for an IOS-XE interface that is a fabric-link endpoint.
        """
        try:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            existing_data = kwargs.get("existing_data") or self._existing_interface(model_instance.interface_name, switch_id)
            self._check_port_channel_delete_restriction(model_instance, existing_data, switch_id=switch_id)
            self._check_fabric_ownership(model_instance, existing_data)
            if self._model_is_ios_xe(model_instance):
                self._check_xe_fabric_link(model_instance)
                self._queue_xe_reset(model_instance.interface_name, switch_id)
                self._queue_deploy(model_instance.interface_name, switch_id)
                return {}
            if (
                ai_ebgp_reset_target(self.fabric_context, switch_id) is not None
                or self._reset_mode(switch_id) == "routed"
                or self._has_unresettable_fields(existing_data)
            ):
                self._queue_reset(model_instance.interface_name, switch_id)
            else:
                self._queue_normalize(model_instance.interface_name, switch_id)
            self._queue_deploy(model_instance.interface_name, switch_id)
            return {}
        except Exception as e:
            raise RuntimeError(f"Delete failed for {model_instance.get_identifier_value()}: {e}") from e

    def create_bulk(self, model_instances: list[ModelType], **kwargs) -> ResponseType:
        """
        # Summary

        Create multiple ethernet interfaces in bulk. Groups interfaces by `(switch_id, policy_type)` and sends one POST per
        group with the group's interfaces in the `interfaces` array, reducing API calls from N to one-per-group (ND rejects a
        mixed-policyType array; issue #409). Each interface's current wire state is fetched (one cached `interfaceList` GET per
        switch) to enforce the fabric-ownership and port-channel membership guards — every guard runs before the first POST, so
        a fabric-owned target anywhere in the batch fails the whole batch with nothing written. Queues deploys for all created
        interfaces for later bulk execution via `deploy_pending`.

        A per-switch POST can fail with HTTP 207 Multi-Status while the controller still accepted some of the group's
        interfaces (`DATA.results[]` items reporting an exact `success`). Those accepted interfaces are queued for deploy
        before the error propagates, so the module's failure-path finalizer (`deploy_accepted_mutations`) ships them
        rather than leaving them staged; a retry would otherwise classify them as unchanged and never deploy them
        (PR #550 review). Only an exact `success` is trusted — see `_accepted_multistatus_names`.

        An `existing_data` keyword argument, when supplied, overrides the fetched wire state (used by tests).

        ## Raises

        ### RuntimeError

        - If any interface currently carries a fabric-owned policy (`_check_fabric_ownership`).
        - If any interface is a port-channel member and non-whitelisted fields are being modified.
        - If the interface-list query used to resolve port-channel membership fails.
        - If any create API request fails. When the failing response was a 207 that accepted part of the group, the
          message names the accepted interfaces.
        """
        try:
            groups = self.bulk_create_groups(model_instances, **kwargs)
            results = []
            for group_key, items in groups.items():
                results.append(self._post_bulk_create_group(group_key, items))
            return results
        except Exception as e:
            raise RuntimeError(f"Bulk create failed: {e}") from e

    def _prepare_bulk_item(self, model_instance: ModelType, switch_id: str, **kwargs) -> None:
        """
        # Summary

        Run Ethernet's ownership and member guards before the shared bulk grouping serializes an item. Every item is prepared before
        the first POST, preserving the batch's fail-before-write behavior.

        ## Raises

        ### RuntimeError

        - Via `_check_fabric_ownership` or `_check_port_channel_restrictions`.
        """
        existing_data = kwargs.get("existing_data") or self._existing_interface(model_instance.interface_name, switch_id)
        existing_policy_type = self._existing_policy_type(existing_data)
        if classify_member_policy(existing_policy_type) != MemberPolicyDisposition.NOT_MEMBER:
            raise RuntimeError(
                f"Interface {model_instance.interface_name} already exists with member "
                f"policy '{existing_policy_type}'; a member must never be sent through "
                "the create endpoint."
            )
        self._check_fabric_ownership(model_instance, existing_data)
        self._check_port_channel_restrictions(model_instance, existing_data)

    def delete_bulk(self, model_instances: list[ModelType], **kwargs) -> None:
        """
        # Summary

        Queue multiple ethernet interfaces for a deferred reset to their switch-role default and for deployment. Each NX-OS
        interface is queued as in `delete`: bulk normalization to the `int_trunk_host` template on a trunk-default role, the
        per-interface routed reset PUT on a routed-default role (issue #723). Both are flushed by `remove_pending` and deployed
        by `deploy_pending`. No API calls are made until those methods are called after `manage_state` completes.

        IOS-XE interfaces are routed per state: under `state: overridden` they are skipped (merge-only, logged at INFO);
        otherwise (a user-named `state: deleted` item) they pass the fabric-link endpoint check (`_check_xe_fabric_link`) and are queued for the
        XE reset path (`_queue_xe_reset`) plus deploy — never the family normalize.

        Port-channel members are handled per-state:

        - `state: overridden` — silently skipped (logged at INFO). Fabric-wide convergence should not require the
          user to explicitly list every PC member in the access config just to keep them attached to their bundle.
        - any other state (i.e. user-named `state: deleted` items) — fails fast with `RuntimeError`. The user
          asked for this interface by name, so we refuse loudly rather than silently strip the channel-group
          membership.

        ## Raises

        ### RuntimeError

        - If switch IP resolution fails for any interface.
        - If the interface-list query used to resolve port-channel membership fails.
        - If any interface in the batch is a port-channel member AND `state` is not `overridden`.
        - Propagated from `_check_xe_fabric_link` for an IOS-XE interface that is a fabric-link endpoint.
        """
        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        for model_instance in model_instances:
            switch_id = self._resolve_switch_id(model_instance.switch_ip)
            if self._model_is_ios_xe(model_instance) and state == "overridden":
                logger.info(
                    "Skipping IOS-XE interface %s on switch %s during state:overridden (IOS-XE interfaces are merge-only)",
                    model_instance.interface_name,
                    model_instance.switch_ip,
                )
                continue
            existing_data = kwargs.get("existing_data") or self._existing_interface(model_instance.interface_name, switch_id)
            restriction = self._port_channel_delete_restriction(
                model_instance,
                existing_data,
                switch_id=switch_id,
            )
            if restriction is not None:
                if state == "overridden":
                    logger.info(
                        "Skipping protected interface %s on switch %s during state:overridden: %s",
                        model_instance.interface_name,
                        model_instance.switch_ip,
                        restriction,
                    )
                    continue
                raise RuntimeError(restriction)
            self._check_fabric_ownership(model_instance, existing_data)
            if self._model_is_ios_xe(model_instance):
                self._check_xe_fabric_link(model_instance)
                self._queue_xe_reset(model_instance.interface_name, switch_id)
                self._queue_deploy(model_instance.interface_name, switch_id)
                continue
            if (
                ai_ebgp_reset_target(self.fabric_context, switch_id) is not None
                or self._reset_mode(switch_id) == "routed"
                or self._has_unresettable_fields(existing_data)
            ):
                self._queue_reset(model_instance.interface_name, switch_id)
            else:
                self._queue_normalize(model_instance.interface_name, switch_id)
            self._queue_deploy(model_instance.interface_name, switch_id)

    def query_one(self, model_instance: ModelType, **kwargs) -> ResponseType:
        """
        # Summary

        Query a single ethernet interface by name on a specific switch.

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

    def query_all(self, model_instance: ModelType | None = None, gathered_filters: list[dict] | None = None, **kwargs) -> ResponseType:
        """
        # Summary

        Validate the fabric context and query interfaces, filtering for ethernet interfaces with policy types
        managed by this orchestrator (as defined by `_managed_policy_types()`).

        For management states, switches are determined by `_switches_to_query`: fabric-wide for
        `state: overridden`, config-scoped for others. For `state: gathered`, the query plan is
        built from gathered filters via `_build_gathered_query_plan`.

        Under `state: overridden`, IOS-XE interfaces that are not named in the task config are dropped (IOS-XE is merge-only:
        a Catalyst or C8000V port can carry fabric-link intent with no ownership marker on the interface record, so a fabric-wide
        delete set must never include one). This happens at query scope — not merely at delete time — so the state machine never
        computes delete intent for them and the module's changed/diff reporting stays truthful.

        Compatible port-channel members are projected into mutating-state results only when explicitly named by
        the task. Omitted members remain outside family and overridden scope, and gathered remains host-only.
        `delete_bulk` also skips members so fabric-wide convergence cannot detach them from their port-channels.

        Runs `validate_prerequisites` on first call to ensure the fabric exists and is modifiable before returning any data.

        Each returned interface dict is enriched with a `switch_ip` field so that the model can be constructed
        with the composite identifier `(switch_ip, interface_name)`.

        ## Raises

        ### RuntimeError

        - If the fabric does not exist on the target ND node.
        - If the fabric is in deployment-freeze mode and the state mutates configuration.
        - If the query API request fails.
        """
        managed_types = self._managed_policy_types()
        try:
            self.validate_prerequisites()

            if gathered_filters is not None and self.gathered_lucene_spec is not None:
                return self._query_all_for_gathered(gathered_filters, managed_types)

            return self._query_all_for_management_states(managed_types)
        except Exception as e:
            raise RuntimeError(f"Query all failed: {e}") from e

    def _query_all_for_management_states(self, managed_types: set[str]) -> list[dict]:
        """
        # Summary

        Preserve the existing list-all behaviour used by merged, replaced, overridden, and deleted states.

        ## Raises

        ### RuntimeError
        - Via `_switch_interfaces` if the interface-list API request fails.
        """
        state = self.rest_send.params.get("state")
        named = self._named_interfaces() if state == "overridden" else set()
        all_interfaces = []
        for switch_ip, switch_id in self._switches_to_query().items():
            interfaces = list(self._switch_interfaces(switch_id).values())
            ethernet_interfaces = [iface for iface in interfaces if iface.get("interfaceType") == "ethernet"]
            managed = [
                iface for iface in ethernet_interfaces if iface.get("configData", {}).get("networkOS", {}).get("policy", {}).get("policyType") in managed_types
            ]
            if state in {"deleted", "overridden"} and managed:
                ai_target = ai_ebgp_reset_target(self.fabric_context, switch_id)
                if ai_target is not None:
                    managed = [iface for iface in managed if (switch_ip, iface.get("interfaceName")) in named or not matches_ai_ebgp_reset(iface, ai_target)]
            for iface in managed:
                iface["switchIp"] = switch_ip
            all_interfaces.extend(managed)
        if state == "overridden":
            all_interfaces = [iface for iface in all_interfaces if not self._is_ios_xe(iface) or (iface.get("switchIp"), iface.get("interfaceName")) in named]
        return all_interfaces

    def _query_all_for_gathered(self, gathered_filters: list[dict], managed_types: set[str]) -> list[dict]:
        """
        # Summary

        Run server-filtered gathered requests using Lucene expressions built from the orchestrator's
        ``gathered_lucene_spec``. Each expression targets one switch with one Lucene filter. Results
        are post-filtered by ``policyType`` and enriched with ``switchIp``.

        ## Raises

        ### ValueError

        - Via `_build_gathered_query_plan` if a filter references a non-existent switch_ip.

        ### RuntimeError

        - Via `_query_interfaces_with_lucene` if pagination limits are exceeded.
        """
        query_plan = self._build_gathered_query_plan(gathered_filters)

        all_interfaces = []
        for switch_ip, (switch_id, expressions) in query_plan.items():
            for expression in sorted(expressions):
                candidates = self._query_interfaces_with_lucene(
                    switch_id=switch_id,
                    expression=expression,
                )
                managed = [
                    iface for iface in candidates if iface.get("configData", {}).get("networkOS", {}).get("policy", {}).get("policyType") in managed_types
                ]
                for iface in managed:
                    iface["switchIp"] = switch_ip
                all_interfaces.extend(managed)

        return all_interfaces
