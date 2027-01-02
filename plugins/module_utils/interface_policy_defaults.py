# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Resolve ND interface template defaults for removal detection (issue #497).

Only matched managed policies in replaced/overridden need the extra read.
If ND cannot supply a default, leave the value visible to the reverse pass.
This can cause a redundant update, but cannot hide a reset to a new default.
The model tables still serve offline comparisons and interface role detection.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.common.template_validation import fetch_template_params, parameter_default
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection

# Manage Interfaces discriminators and Manage Config Templates names use different vocabularies.
_POLICY_TEMPLATES = {
    "accessHost": "int_access_host",
    "trunkHost": "int_trunk_host",
    "dot1qTunnelHost": "int_dot1q_tunnel_host",
    "routedHost": "int_routed_host",
    "accessPoHost": "int_port_channel_access_host",
    "trunkPoHost": "int_port_channel_trunk_host",
    "dot1qTunnelPoHost": "int_port_channel_dot1q_tunnel_host",
    "l3Po": "int_l3_port_channel",
    "accessVpcHost": "int_vpc_access_host",
    "trunkVpcHost": "int_vpc_trunk_host",
    "dot1qTunnelVpc": "int_vpc_dot1q_tunnel",
    "loopback": "int_loopback",
    "ipfmLoopback": "int_ipfm_loopback",
    "mplsLoopback": "int_mpls_loopback",
    "svi": "int_vlan",
    "subinterface": "int_subif",
    "iosXeAccess": "ios_xe_int_access_host",
    "iosXeTrunkHost": "ios_xe_int_trunk_host",
    "iosXeRoutedHost": "ios_xe_int_routed_host",
    "iosXeAccessPoHost": "ios_xe_int_port_channel_access_host",
    "iosXeTrunkPoHost": "ios_xe_int_port_channel_trunk_host",
    "iosXeL3PortChannel": "ios_xe_int_l3_port_channel",
    "iosXeLoopback": "ios_xe_int_loopback",
    "iosXeLoopbackShutNoshut": "ios_xe_int_loopback_admin_state",
    "iosXeInternalLoopback": "ios_xe_int_loopback_internal",
    "iosXeUnderlayLoopback": "ios_xe_int_underlay_loopback",
    "csrLoopback": "csr_int_loopback",
    "csr1kvLoopback": "csr1kv_loopback",
    "iosXeSvi": "ios_xe_int_vlan",
    "iosXeSviShutNoShut": "ios_xe_int_vlan_admin_state",
    "iosXeSubinterface": "ios_xe_int_subintf",
    "iosXeSubinterfaceShutNoshut": "ios_xe_int_subif_admin_state",
}


def _policy(item: NDBaseModel | None) -> NDBaseModel | None:
    network_os = getattr(getattr(item, "config_data", None), "network_os", None)
    return getattr(network_os, "policy", None)


def _has_omissions(current: NDBaseModel, desired: NDBaseModel) -> bool:
    """Ignore injected fields such as peerSwitchId, just as the reverse pass does."""
    fields = type(current).model_fields
    for name in current.model_fields_set:
        if name not in fields or (fields[name].alias or name) in current.reverse_diff_exclude:
            continue
        if getattr(current, name) is not None and getattr(desired, name) is None:
            return True
    return False


def _normalize_defaults(policy: NDBaseModel, parameters: list[dict[str, Any]]) -> dict[str, Any]:
    """Use the GET validators and diff serializer, including per-peer vPC aliases."""
    if not isinstance(parameters, list) or not parameters:
        return {}
    aliases = {}
    for name, field in type(policy).model_fields.items():
        alias = field.alias or name
        if name != "policy_type" and alias not in policy.reverse_diff_exclude:
            aliases[name.casefold()] = aliases[alias.casefold()] = alias

    # A vPC schema can name the write-side keys. Validate each through the collapsed
    # read field without deducing a default for the other peer from a single entry.
    peer_fields = {}
    if policy.policy_type == "trunkVpcHost":
        peer_fields = {"peer1AllowedVlans": "allowedVlans", "peer2AllowedVlans": "allowedVlans"}
    defaults = {}
    for parameter in parameters:
        if not isinstance(parameter, dict) or not isinstance(parameter.get("name"), str):
            continue
        name = parameter["name"]
        alias = peer_fields.get(name) or aliases.get(name.casefold())
        value = parameter_default(parameter)
        if alias is None or value is None:
            continue
        # A malformed default must not discard valid siblings or suppress a reset.
        try:
            model = type(policy).from_response({"policyType": policy.policy_type, alias: value})
            dumped = model.to_diff_dict(exclude_unset=True)
        except (TypeError, ValueError):
            continue
        for key, normalized in dumped.items():
            if key != "policyType" and (name not in peer_fields or key == name):
                defaults[key] = normalized
    return defaults


class InterfacePolicyDefaults:
    """One normalized result per policy type for the lifetime of an interface snapshot."""

    def __init__(self, request: Callable[..., Any]) -> None:
        self._request = request
        self._defaults: dict[str, dict[str, Any]] = {}

    def cached_copy(self, request: Callable[..., Any]) -> InterfacePolicyDefaults:
        """Reuse resolved schemas during a cache-only replay without carrying the original request callback."""
        result = InterfacePolicyDefaults(request)
        result._defaults = self._defaults.copy()
        return result

    def prepare(self, before: NDConfigCollection, proposed: NDConfigCollection) -> None:
        """Bind defaults on matched policies only when an existing value could be removed."""
        for item in proposed:
            current = _policy(before.get(item.get_identifier_value()))
            desired = _policy(item)
            if current is None or not isinstance(desired, type(current)):
                continue
            policy_type = getattr(current, "policy_type", None)
            template = _POLICY_TEMPLATES.get(policy_type)
            if template is None or not _has_omissions(current, desired):
                continue

            if policy_type not in self._defaults:
                # Cache the normalized result (including failures) instead of retaining the raw schema.
                parameters = fetch_template_params(template, request_fn=lambda path, verb: self._request(path=path, verb=verb), cache={})
                self._defaults[policy_type] = _normalize_defaults(current, parameters)
            defaults = self._defaults[policy_type]
            current.set_reverse_diff_defaults(defaults)
            desired.set_reverse_diff_defaults(defaults)
