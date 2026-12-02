# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Ethernet routed-mode interface orchestrator for Nexus Dashboard (issue #447).

This module provides `EthernetRoutedInterfaceOrchestrator`, which manages CRUD operations for
ethernet routed-mode interfaces. It inherits all shared ethernet logic from `EthernetBaseOrchestrator`
(including the normalize-based delete for physical interfaces and the port-channel-membership guards)
and only defines the model class and managed policy types.

L3 routed IS supported on VXLAN fabrics: the GUI create wizard's "0 capable switches" is the unpublished
`capableSwitches` endpoint's create-wizard semantics surfacing in the UI, not a mode-capability verdict —
both the per-interface PUT and the bulk POST accept `routedHost` on a VXLAN leaf (lab-verified 2026-07-27).
"""

from __future__ import annotations

from typing import ClassVar

from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import GatheredLuceneSpec
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import is_default_routed_host_policy, routed_default_signature
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.enums import (
    EthernetRoutedPolicyTypeEnum,
    XeEthernetRoutedPolicyTypeEnum,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import EthernetRoutedInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import ResponseType


class EthernetRoutedInterfaceOrchestrator(EthernetBaseOrchestrator):
    """
    # Summary

    Orchestrator for ethernet routed-mode interface CRUD operations on Nexus Dashboard.

    Inherits all shared ethernet logic from `EthernetBaseOrchestrator`. Defines `model_class` as
    `EthernetRoutedInterfaceModel` and manages the `routedHost` (NX-OS) and `iosXeRoutedHost` (IOS-XE)
    policy types.

    The managed-set filter in `query_all` (via `_managed_policy_types`) is this module's underlay-safety
    boundary: the wire carries many system routed policy types (`numbered` fabric links, `multiSiteLinkMember`,
    `vrfLiteLinkMember`, `vpcPeerKeepAlive`, `mplsUplink`, `csrMultisiteIfcMember`, ...) that share
    `configData.mode: "routed"` with the managed types. Filtering by policy type — never by mode — keeps
    fabric underlay intent out of `before[]`, so `state: overridden` cannot bulldoze it. Treat any loosening
    of this filter as review-blocking.

    The filter alone does not protect a fabric link the task names EXPLICITLY (a mistyped `interface_name`): the
    state machine cannot see it, classifies it as a create, and the bulk POST would replace the link's intent
    (PR #550 review). `EthernetBaseOrchestrator._check_fabric_ownership` closes that gap by inspecting the unfiltered
    wire policy before any write (only `CONVERTIBLE_POLICY_TYPES` may be overwritten) and, for IOS-XE targets, by
    consulting the fabric's links (`_check_xe_fabric_link`): a C8000V fabric link can carry a plain `iosXeRoutedHost`
    with no ownership marker on the interface record (lab-verified 2026-09-03: WAN1 `GigabitEthernet3`, endpoint of
    the ISN->SITE2 `ebgpVrfLite` link). Both guards live in the base so every host-facing module shares them
    (PR #558 review).

    Like `EthernetTrunkHostInterfaceOrchestrator`, this orchestrator filters unconfigured fabric defaults out of
    `query_all` - but for the opposite reason. ND's fabric default interface policy is ROLE-DEPENDENT
    (lab-verified 2026-07-27): leaf free ports default to `trunkHost`, while EVERY unused port on a
    borderGateway defaults to a defaults-only `routedHost` (and core-router IOS-XE ports to `iosXeRoutedHost`).
    Without the `_is_unconfigured_default` filter, all of those ports would land in `before[]` and
    `state: overridden` would normalize every unused port on the switch. Treat any loosening of this filter
    as review-blocking, alongside the managed-set filter above. The filter is role-relative under `overridden`
    (issue #725): an unnamed defaults-only routed port is hidden only where a routed host is the switch-role
    default; on a trunk-default role (leaf, tor) it is a wrong-mode port, stays in scope, and is returned to the
    trunk default (`EthernetBaseOrchestrator._in_default_scope`). The one carve-out is an interface the task
    names explicitly: a defaults-only routed interface whose `(switch_ip, interface_name)` appears in the
    config is retained, so "make this port routed with all defaults" converges on the second run instead of
    re-creating forever, and a defaults-only borderGateway port named in the task is matched rather than
    re-created (PR #550 review). Unnamed role-default ports stay excluded, so `overridden` never touches a free port that is already at its role default.

    A mode flip (trunk -> routed) needs no special handling: a trunk-intent interface is invisible to
    `before[]` (not in the managed set), so the state machine classifies the task as a create, and the
    create POST rewrites the intent to routed (lab-verified 2026-07-27).

    HTTP 207 handling is inherited: `NdV1Strategy` classifies any non-exact-success `results[]` item as a
    failure, and `EthernetBaseOrchestrator.create_bulk` queues the exact-success members of a failed
    per-group POST for deploy so the module's failure-path finalizer ships them instead of stranding them
    staged. Bulk groups are keyed by `(switch_id, policy_type)` in the base (issue #409), so the feature-gated
    follow-up branches (`endPointLocator`, `ipfmL3Port`, `dataBrokerL3Host`) need no grouping work when they land.

    The IOS-XE delete-side contract (merge-only under `overridden`, per-interface reset PUT under `deleted`) is inherited
    from `EthernetBaseOrchestrator`; this module sets the reset target to a defaults-only `iosXeRoutedHost` in `routed` mode
    (lab-verified on C8000V); the fabric-link endpoint check on that path is
    inherited too.

    ## Raises

    ### RuntimeError

    - Via inherited methods. See `EthernetBaseOrchestrator` for full details.
    """

    model_class: ClassVar[type[NDBaseModel]] = EthernetRoutedInterfaceModel
    MEMBER_FAMILY: ClassVar[str] = "routed"

    # Routed gathered is gather-all only. This specification supplies the fixed
    # endpoint scope required by the shared paginated query path. No Ansible
    # configuration property is mapped to a controller filter.
    supports_gathered_server_filtering: ClassVar[bool] = False
    gathered_lucene_spec: ClassVar[GatheredLuceneSpec] = GatheredLuceneSpec(
        base_terms=(("interfaceType", "ethernet"),),
    )
    # TODO(4.2.1) capable-switches-empty-for-ethernet-on-vxlan
    # Deliberate opt-OUT of the capability preflight (both ClassVars ""): the unpublished capableSwitches
    # endpoint returns an empty switches[] for EVERY ethernet mode (trunk, access, routed) on a VXLAN fabric —
    # it answers "where can the GUI wizard create an interface of this type" (physical ports already exist,
    # so: nowhere), not "which switches support this mode" — while the write paths for routedHost succeed.
    # Opting in with ("ethernet", "routed") would veto every switch for an operation the API accepts.
    interface_type: ClassVar[str] = ""
    interface_mode: ClassVar[str] = ""

    def _managed_policy_types(self) -> set[str]:
        """
        # Summary

        Return the set of API-side policy type values managed by this orchestrator: the union of the NX-OS
        (`routedHost`) and IOS-XE (`iosXeRoutedHost`) managed routed policy types. System routed policy types and
        `userDefined` are excluded — see the class docstring's underlay-safety note.

        ## Raises

        None
        """
        return {e.value for e in EthernetRoutedPolicyTypeEnum} | {e.value for e in XeEthernetRoutedPolicyTypeEnum}

    @staticmethod
    def _unconfigured_default_signature(policy_type: str) -> dict | None:
        """
        # Summary

        Return the wire-form unconfigured-default signature for a managed `policy_type`: the policy model's
        `reverse_diff_defaults` table merged with the ND-injected read keys the model never declares, or `None` when the
        policy type is not managed by this orchestrator.

        ## Raises

        None
        """
        return routed_default_signature(policy_type)

    @staticmethod
    def _is_unconfigured_default(iface: dict) -> bool:
        """
        # Summary

        Return `True` if the given interface API response represents an unconfigured fabric-default routed interface:
        every key in its policy is either `policyType` or matches the wire-form schema default for that policy type
        (`_unconfigured_default_signature`). Any other key present (`ip`, `prefix`, `description`, `routingTag`,
        `vrfInterface`, ...) or any non-default value means the interface is user-configured and stays in scope.

        On switches whose fabric default interface policy is routed (borderGateway NX-OS ports, core-router IOS-XE
        ports), this predicate is the only thing keeping every unused port out of `before[]` — see the class docstring.

        ## Raises

        None
        """
        return is_default_routed_host_policy(((iface.get("configData") or {}).get("networkOS") or {}).get("policy"))

    def query_all(self, model_instance: NDBaseModel | None = None, **kwargs) -> ResponseType:
        """
        # Summary

        Query all managed routed interfaces in the fabric via the base orchestrator (which already applies the IOS-XE
        merge-only scope under `state: overridden`), then apply one more scope filter:

        1. Drop interfaces matching an unconfigured fabric-default signature UNLESS the task names them, keeping
           default-routed free ports (borderGateway / core-router fabric defaults) out of `before[]` so `state: overridden`
           converges only user-configured interfaces and idempotency holds across re-runs. A named defaults-only interface
           is retained so an explicit "routed with all defaults" intent converges (second run `changed: false`) and a
           named defaults-only borderGateway port is matched rather than re-created (PR #550 review). The one exception is
           a named defaults-only interface under `state: deleted` on a switch role whose default is a routed host (spine and
           border roles, NX-OS and IOS-XE): the reset lands exactly on that signature, so the interface is already at its
           reset target and stays out of scope — otherwise every `deleted` run would re-reset it and report a change. On a
           role whose default is a trunk host (leaf, tor) it stays in scope and is reset to that default (issue #723).
           Under `state: overridden` an unnamed defaults-only interface is hidden only when a routed host is the default for its
           switch role. On a role whose default is a trunk host, an NX-OS port at the routed defaults is in the wrong mode: it
           stays in scope, so `overridden` deletes it and the reset returns it to the trunk default (issue #725). A port another
           `nd_interfaces_workflow` resource group claims is never swept (`share_role_sweep_exclusions`).

        For `state: gathered`, use the shared bounded and paginated interface query across every switch in the fabric.
        Routed gathered remains gather-all only: caller-supplied gathered filters are discarded and the shared query
        receives an empty list, producing only the fixed `interfaceType:ethernet` expression from `gathered_lucene_spec`.

        For management states, preserve the existing management query path, switch scoping, interface cache, IOS-XE
        overridden protection, and default-interface handling.

        ## Raises

        ### RuntimeError

        - Propagated from `EthernetBaseOrchestrator.query_all` on query failure.
        """
        state = self.rest_send.params.get("state") if self.rest_send and self.rest_send.params else None
        kwargs.pop("gathered_filters", None)
        if state == "gathered":
            result = super().query_all(model_instance=model_instance, gathered_filters=[], **kwargs)
        else:
            result = super().query_all(model_instance=model_instance, **kwargs)
        if not isinstance(result, list):
            return result
        named = self._named_interfaces()
        filtered = [iface for iface in result if not self._is_unconfigured_default(iface) or self._in_default_scope(iface, "routed", named, state)]
        return self._append_named_member_projections(filtered)
