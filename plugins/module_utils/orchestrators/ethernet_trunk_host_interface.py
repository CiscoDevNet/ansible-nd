# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Ethernet trunk-mode host interface orchestrator for Nexus Dashboard (NX-OS `trunkHost`, IOS-XE `iosXeTrunkHost`; issue #535).

This module provides `EthernetTrunkHostInterfaceOrchestrator`, which manages CRUD operations
for ethernet trunk-mode host interfaces. It inherits all shared ethernet logic from
`EthernetBaseOrchestrator` (including the IOS-XE contract: per-(switch, policy_type) bulk grouping, merge-only under
`state: overridden`, per-interface reset PUT to a defaults-only `iosXeTrunkHost` under `state: deleted`), defines the
model class and managed policy types, and filters unconfigured trunk defaults of BOTH network OS families out of `query_all`.
"""

from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache
from typing import Any, ClassVar

from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import GatheredLuceneSpec
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.enums import (
    TrunkHostPolicyTypeEnum,
    XeTrunkHostPolicyTypeEnum,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_trunk_host_interface import (
    EthernetTrunkHostInterfaceModel,
    EthernetTrunkHostPolicyModel,
    XeEthernetTrunkHostPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.interface_default_config import (
    InterfaceDefaultConfig,
    ROUTED_SIBLING_RESET_FIELDS,
    has_typed_routed_sibling_residue,
    has_retained_reset_auto_negotiation,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import (
    EthernetBaseOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import (
    ResponseType,
)


@lru_cache(maxsize=1)
def _default_interface_policy() -> dict[str, object]:
    """Build defaults lazily so sanity imports do not require Pydantic."""
    return InterfaceDefaultConfig().to_payload()["configData"]["networkOS"]["policy"]


def _wire_value_matches_default(value: object, default: object) -> bool:
    """Compare a raw API value to a normalized default, accepting numeric strings."""
    if value is None:
        return True
    if isinstance(default, bool):
        return isinstance(value, bool) and value is default
    if isinstance(default, (int, float)):
        if isinstance(value, bool):
            return False
        try:
            return float(value) == float(default)
        except (TypeError, ValueError):
            return False
    return value == default


class EthernetTrunkHostInterfaceOrchestrator(EthernetBaseOrchestrator):
    """
    # Summary

    Orchestrator for ethernet trunk-mode host interface CRUD operations on Nexus Dashboard.

    Inherits all shared ethernet logic from `EthernetBaseOrchestrator`. Defines `model_class` as
    `EthernetTrunkHostInterfaceModel` and manages the `trunkHost` (NX-OS) and `iosXeTrunkHost` (IOS-XE) policy types.

    Unlike the other ethernet orchestrators, normalizing a trunkHost interface produces another
    trunkHost interface (the fabric default policy is `int_trunk_host`), so normalized interfaces
    remain in scope of this orchestrator's policy filter. `query_all` therefore additionally filters
    out interfaces whose policy matches the unconfigured `int_trunk_host` default signature so that
    idempotent re-runs of `state: overridden` do not see already-normalized interfaces as items to
    re-normalize. The same holds for IOS-XE: the XE reset PUT lands a Catalyst port on a defaults-only
    `iosXeTrunkHost` (`XeEthernetTrunkHostPolicyModel.reverse_diff_defaults`), which is filtered here by the same rule.
    Interfaces the task names are exempt from that filter outside `state: deleted`, so a defaults-only desired config is idempotent.
    Under `state: overridden` the filter is role-relative (issue #725): an unnamed defaults-only trunk port is hidden only where a
    trunk host is the switch-role default; on a routed-default role (spine and border roles) it is a wrong-mode port, stays in scope,
    and is returned to the routed default (`EthernetBaseOrchestrator._in_default_scope`).

    ## Raises

    ### RuntimeError

    - Via inherited methods. See `EthernetBaseOrchestrator` for full details.
    """

    model_class: ClassVar[type[NDBaseModel]] = EthernetTrunkHostInterfaceModel
    MEMBER_FAMILY: ClassVar[str] = "trunk"

    supports_gathered_server_filtering: ClassVar[bool] = True
    gathered_lucene_spec: ClassVar[GatheredLuceneSpec] = GatheredLuceneSpec(
        base_terms=(("interfaceType", "ethernet"),),
        field_map={
            ("interface_name",): "interfaceName",
        },
    )

    def _managed_policy_types(self) -> set[str]:
        """
        # Summary

        Return the set of API-side policy type values managed by this orchestrator: the union of the NX-OS (`trunkHost`)
        and IOS-XE (`iosXeTrunkHost`) trunk-host policy types.

        ## Raises

        None
        """
        return {e.value for e in TrunkHostPolicyTypeEnum} | {e.value for e in XeTrunkHostPolicyTypeEnum}

    @staticmethod
    def unsupported_nx_reset_fields(iface: dict) -> tuple[str, ...]:
        """Identify fields a modeled NX trunk reset cannot safely account for.

        Check raw containers before response-model parsing can discard unknown
        keys. Recognized nondefault policy fields still follow the normal reset
        paths, including the separate Class C replacement correction.
        """
        config = iface.get("configData")
        if config is None:
            config = {}
        if not isinstance(config, dict):
            return ("configData",)
        network = config.get("networkOS")
        if network is None:
            network = {}
        if not isinstance(network, dict):
            return ("configData.networkOS",)
        policy = network.get("policy")
        if policy is None:
            policy = {}
        if not isinstance(policy, dict):
            return ("configData.networkOS.policy",)
        fields = ["configData." + str(key) for key in config if key not in {"mode", "networkOS"}]
        if "mode" in config and config["mode"] != "trunk":
            fields.append("configData.mode")
        fields.extend("configData.networkOS." + str(key) for key in network if key not in {"networkOSType", "policy"})
        if "networkOSType" in network and network["networkOSType"] != "nx-os":
            fields.append("configData.networkOS.networkOSType")
        known_policy = {field.alias or name for name, field in EthernetTrunkHostPolicyModel.model_fields.items()}
        known_policy.update(_default_interface_policy())
        # TODO(4.3.1) interface-get-undocumented-ptp-field
        known_policy.add("ptp")  # Qualified false echo on normalized ND 4.3.1 NX-OS hosts.
        if iface.get("interfaceType") == "ethernet" and has_typed_routed_sibling_residue(config):
            known_policy.update(ROUTED_SIBLING_RESET_FIELDS)
        fields.extend("configData.networkOS.policy." + str(key) for key in policy if key not in known_policy)
        return tuple(sorted(fields))

    def apply_role_defaults(self, proposed: Iterable[Any], state: str | None) -> None:
        """
        # Summary

        Under `replaced` and `overridden`, give an NX-OS item that leaves `port_type_edge_trunk` unset the value of its switch role
        (issue #731). An unset option otherwise means the template default, true, so replacing a port on an aggregation switch, whose
        unconfigured default is false, turned it into an edge port while `deleted` returned it to false. Only a role whose value is not
        the template default is filled in, so every other role's items, diffs and request bodies are unchanged. An explicit value
        always wins, and `merged` is untouched.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        if state not in ("replaced", "overridden"):
            return
        for item in proposed:
            policy = getattr(getattr(getattr(item, "config_data", None), "network_os", None), "policy", None)
            if not isinstance(policy, EthernetTrunkHostPolicyModel) or policy.port_type_edge_trunk is not None:
                continue
            # An address no switch has is left for the preflight to report, with its own message.
            switch_id = self.fabric_context.switch_map.get(item.switch_ip)
            if switch_id and not self._edge_trunk_default(switch_id):
                policy.port_type_edge_trunk = False

    def _is_role_unconfigured_default(self, iface: dict) -> bool:
        """
        # Summary

        Return `_is_unconfigured_default` for an interface record, judged against the trunk default of the record's own switch role
        (issue #728).

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        return self._is_unconfigured_default(iface, self._interface_edge_trunk_default(iface))

    @staticmethod
    def _is_unconfigured_default(iface: dict, edge_trunk_default: bool = True) -> bool:
        """
        # Summary

        Return `True` if the given interface API response represents an unconfigured `int_trunk_host`
        default: every present policy field modeled by `InterfaceDefaultConfig` matches its normalized
        value, Class C fields are unset, and `vlanMappingEntries` is empty. Absent or null known fields
        are equivalent to omitted defaults. Such an interface is indistinguishable from a freshly
        normalized one and should be treated as out-of-scope for `state: overridden` idempotency.

        For an IOS-XE `iosXeTrunkHost` record the signature is the `ios_xe_int_trunk_host` template default echo
        (`XeEthernetTrunkHostPolicyModel.reverse_diff_defaults`): every policy key other than `policyType` must match its
        default (an empty `description` counts as absent); any other key, including a 4.3.1-only field the model does not
        declare, or any non-default value keeps the interface in scope.

        Class C fields are checked because they survive `interfaceActions/normalize` (ND's validator
        rejects 0/null for them); leaving them out of this filter would hide a configured-but-stuck
        interface from `state: deleted` and prevent the orchestrator from dispatching it to the
        per-interface PUT-as-replace reset path.

        `edge_trunk_default` is the `portTypeEdgeTrunk` value of the trunk default on the interface's switch role
        (`trunk_edge_port_default`): `False` on an aggregation switch, `True` elsewhere (issue #728). An NX-OS record whose
        `portTypeEdgeTrunk` differs from it is configured intent. A caller that does not know the switch gets `True`.

        ## Raises

        None
        """
        policy = iface.get("configData", {}).get("networkOS", {}).get("policy", {}) or {}
        if not isinstance(policy, dict):
            return False
        if policy.get("policyType") == XeTrunkHostPolicyTypeEnum.IOS_XE_TRUNK_HOST.value:
            return EthernetTrunkHostInterfaceOrchestrator._is_unconfigured_xe_default(policy)
        if EthernetTrunkHostInterfaceOrchestrator.unsupported_nx_reset_fields(iface):
            return False
        reset_fields = (
            set(_default_interface_policy())
            | {
                "policyType",
                "description",
                "allowedVlans",
                "nativeVlan",
                "vlanMappingEntries",
                "ptp",
            }
            | InterfaceDefaultConfig.UNRESETTABLE_FIELDS
            | InterfaceDefaultConfig.STORM_THRESHOLD_FIELDS
        )
        if any(key not in reset_fields for key in policy):
            return False
        ptp = policy.get("ptp")
        if ptp is not None and not (ptp is False or isinstance(ptp, str) and ptp == "false"):
            return False
        allowed_vlans = policy.get("allowedVlans")
        if allowed_vlans not in (None, "none"):
            return False
        description = policy.get("description")
        if description not in (None, ""):
            return False
        native_vlan = policy.get("nativeVlan")
        if native_vlan not in (None, 1):
            return False
        for field, default in _default_interface_policy().items():
            if field not in policy or policy[field] is None:
                continue
            if field == "extraConfig" and has_retained_reset_auto_negotiation(iface.get("configData") or {}):
                continue
            if field == "portTypeEdgeTrunk":
                default = edge_trunk_default
            if not _wire_value_matches_default(policy[field], default):
                return False
        # TODO(4.2.1) normalize-unresettable-policy-fields
        # Class C fields (bandwidth, debounceLinkupTimer, inheritBandwidth) survive interfaceActions/normalize because
        # ND's validator rejects 0/null for them, so a normalized interface still carries any prior value. We must treat
        # such an interface as configured (not an unconfigured default) so `state: deleted` keeps it in scope and routes
        # it to the per-interface PUT-as-replace reset path. See InterfaceDefaultConfig.UNRESETTABLE_FIELDS for this set.
        # TODO(4.3.1) TBD
        # STORM_THRESHOLD_FIELDS need the same replacement path: zero-level thresholds generate real storm CLI even
        # with stormControl disabled. This is a separate observed behavior from the ND 4.2.1 Class C fields above.
        if any(policy.get(field) is not None for field in InterfaceDefaultConfig.UNRESETTABLE_FIELDS | InterfaceDefaultConfig.STORM_THRESHOLD_FIELDS):
            return False
        if policy.get("vlanMappingEntries"):
            return False
        return True

    @staticmethod
    def _is_unconfigured_xe_default(policy: dict) -> bool:
        """
        # Summary

        Return `True` if an `iosXeTrunkHost` wire policy is the `ios_xe_int_trunk_host` template default echo
        (`XeEthernetTrunkHostPolicyModel.reverse_diff_defaults`): every key other than `policyType` matches its default, an empty
        `description` counting as absent. Any other key (including a 4.3.1-only field the model does not declare) or any
        non-default value means the interface is user-configured.

        ## Raises

        None
        """
        defaults = XeEthernetTrunkHostPolicyModel.reverse_diff_defaults
        for key, value in policy.items():
            if key == "policyType" or (key == "description" and value in (None, "")):
                continue
            if key not in defaults or value != defaults[key]:
                return False
        return True

    def query_all(self, model_instance: NDBaseModel | None = None, gathered_filters: list[dict] | None = None, **kwargs) -> ResponseType:
        """
        # Summary

        Query all trunkHost interfaces in the fabric via the base orchestrator, then filter out interfaces
        that match the unconfigured `int_trunk_host` default signature. This keeps default-configured
        interfaces out of `before`, so `state: overridden` idempotency holds across re-runs.

        For `state: gathered`, every unconfigured default is excluded so gathered output contains only
        user-managed trunkHost interfaces.

        An interface the task names explicitly is retained even when it matches the default signature, for every state except
        `deleted` (PR #558 review). A deliberately defaults-only desired config must read back as existing so the state machine
        classifies it as converged; hiding it would classify the same intent as a create on every run, re-post it, and report a
        change. Under `state: deleted` a named default interface stays hidden when the default for its switch role is a trunk host
        (leaf, tor): it is already at the reset target, so the deletion is satisfied and nothing is queued. On a role whose default is
        a routed host (spine and border roles) it stays in scope and is reset to that default (issue #723).

        Under `state: overridden` an unnamed default interface is hidden only when a trunk host is the default for its switch role.
        On a role whose default is a routed host, an NX-OS port at the trunk defaults is in the wrong mode: it stays in scope, so
        `overridden` deletes it and the reset returns it to the routed default (issue #725). A port another
        `nd_interfaces_workflow` resource group claims is never swept (`share_role_sweep_exclusions`).

        ## Raises

        ### RuntimeError

        - Propagated from `EthernetBaseOrchestrator.query_all` on query failure.
        """
        result = super().query_all(model_instance=model_instance, gathered_filters=gathered_filters, **kwargs)
        if not isinstance(result, list):
            return result
        if self.rest_send.params.get("state") == "gathered":
            return [iface for iface in result if not self._is_role_unconfigured_default(iface)]
        named = self._named_interfaces()
        state = self.rest_send.params.get("state")
        in_scope = [iface for iface in result if not self._is_role_unconfigured_default(iface) or self._in_default_scope(iface, "trunk", named, state)]
        return self._append_named_member_projections(in_scope)
