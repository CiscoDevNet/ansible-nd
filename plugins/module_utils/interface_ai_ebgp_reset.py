# Copyright: (c) 2026, Mike Wiebe (@mikewiebe)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Verified NX-OS host port defaults for standalone AI VXLAN EVPN resets."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.fabric_context import FabricContext
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_access_interface import EthernetAccessPolicyModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import NexusEthernetRoutedPolicyModel

_AI_VXLAN_FABRIC_TYPES = ("aimlVxlanIbgp", "aimlVxlanEbgp")
_AI_ACCESS_ROLES = frozenset({"leaf", "tor"})
_AI_ROUTED_ROLES = frozenset({"spine", "border", "borderGateway"})

ResetTarget = tuple[str, dict[str, Any]]


def is_ai_vxlan_fabric_type(fabric_type: object) -> bool:
    """Return whether the controller reports one of the two AI VXLAN EVPN fabric types."""
    return fabric_type in _AI_VXLAN_FABRIC_TYPES


def ai_ebgp_reset_target(context: FabricContext, switch_id: str) -> ResetTarget | None:
    """Resolve the reset from verified fabric and switch inventory."""
    switch = context.get_switch_record(switch_id)
    if not isinstance(switch, Mapping) or not is_ai_vxlan_fabric_type(switch.get("fabricType")):
        if is_ai_vxlan_fabric_type(context.get_cached_fabric_type()):
            raise RuntimeError(f"AI VXLAN EVPN Ethernet reset needs a verified same-fabric NX-OS switch identity for {switch_id}")
        return None

    details = context.fabric_details
    management = details.get("management") if isinstance(details, Mapping) else None
    additional = switch.get("additionalData")
    if (
        switch.get("switchId") != switch_id
        or switch.get("fabricName") != context.fabric_name
        or switch.get("fabricManagementIp") != context.get_switch_ip(switch_id)
        or not isinstance(additional, Mapping)
        or additional.get("platformType") != "nx-os"
        or not isinstance(management, Mapping)
        or details.get("name") != context.fabric_name
        or management.get("type") != switch.get("fabricType")
    ):
        raise RuntimeError(f"AI VXLAN EVPN Ethernet reset needs a verified same-fabric NX-OS switch identity for {switch_id}")
    return ai_ebgp_reset_policy(switch, management)


def ai_ebgp_reset_policy(switch: Mapping, management: Mapping) -> ResetTarget:
    """Select the policy after the caller has verified the fabric and switch identity."""
    role = switch.get("switchRole")
    switch_id = switch.get("switchId")
    fabric_type = management.get("type")
    if not is_ai_vxlan_fabric_type(fabric_type) or switch.get("fabricType") != fabric_type:
        raise RuntimeError(f"AI VXLAN EVPN Ethernet reset policy needs AI VXLAN EVPN fabric authority for {switch_id}")
    if not isinstance(role, str) or role not in _AI_ACCESS_ROLES | _AI_ROUTED_ROLES:
        raise RuntimeError(f"AI VXLAN EVPN Ethernet reset is not qualified for switch role {role!r} on {switch_id}")
    # Use the same enabled host and 9216-byte MTU reset policy for both AI VXLAN EVPN variants.
    # Reject overrides until the corresponding reset has been verified.
    if management.get("hostInterfaceAdminState", True) is not True:
        raise RuntimeError(f"AI VXLAN EVPN Ethernet reset on {switch_id} needs the qualified enabled host interface default")
    if role in _AI_ACCESS_ROLES:
        if not _matches_default_value(management.get("l2HostInterfaceMtu"), 9216):
            raise RuntimeError(f"AI VXLAN EVPN Ethernet reset on {switch_id} needs the qualified 9216-byte host MTU")
        return "access", {
            "policyType": "accessHost",
            "adminState": True,
            "bpduFilter": "default",
            "bpduGuard": "enable",
            "linkType": "auto",
            "mtu": "jumbo",
            "netflow": False,
            "portTypeEdgeTrunk": True,
            "speed": "auto",
        }
    if not _matches_default_value(management.get("fabricMtu"), 9216):
        raise RuntimeError(f"AI VXLAN EVPN Ethernet reset on {switch_id} needs the qualified 9216-byte fabric MTU")
    return "routed", {"policyType": "routedHost", "adminState": True, "mtu": 9216, "netflow": False, "speed": "auto"}


def matches_ai_ebgp_reset(current: dict, target: ResetTarget, *, retired_channel_id: int | None = None) -> bool:
    """Require an exact configured default; tolerate only neutral ND echoes."""
    if current.get("interfaceType") != "ethernet" or current.get("primaryInterface") not in (None, ""):
        return False
    operational = current.get("operData")
    if operational is not None and not isinstance(operational, dict):
        return False
    channel = (operational or {}).get("portChannelId")
    if retired_channel_id is not None and (
        not isinstance(retired_channel_id, int) or isinstance(retired_channel_id, bool) or not 1 <= retired_channel_id <= 4096
    ):
        return False
    allowed = (-1, 0) if retired_channel_id is None else (-1, 0, retired_channel_id)
    if channel is not None and not (
        isinstance(channel, int)
        and not isinstance(channel, bool)
        and channel in allowed
        or isinstance(channel, str)
        and channel in {str(value) for value in allowed}
    ):
        return False
    mode, body = target
    config = current.get("configData")
    if not isinstance(config, dict) or set(config) != {"mode", "networkOS"} or config["mode"] != mode:
        return False
    network = config["networkOS"]
    if not isinstance(network, dict) or set(network) != {"networkOSType", "policy"} or network["networkOSType"] != "nx-os":
        return False
    policy = network["policy"]
    if not isinstance(policy, dict) or any(not _matches_default_value(policy.get(key), value) for key, value in body.items()):
        return False

    default_model = EthernetAccessPolicyModel if mode == "access" else NexusEthernetRoutedPolicyModel
    defaults = {**default_model.reverse_diff_defaults, **body}
    for key, value in policy.items():
        if (key == "description" and value in (None, "")) or (key == "ptp" and (value is False or value == "false")):
            continue
        if mode == "access" and key == "accessVlan" and (_matches_default_value(value, 1) or value == "1"):
            continue
        if key not in defaults or not _matches_default_value(value, defaults[key]):
            return False
    return True


def _matches_default_value(actual: Any, expected: Any) -> bool:
    """Keep Boolean and integer types exact while allowing Ansible string subclasses."""
    if isinstance(expected, str):
        return isinstance(actual, str) and actual == expected
    return type(actual) is type(expected) and actual == expected


def ai_ebgp_reset_payload(interface_name: str, switch_id: str, target: ResetTarget) -> dict:
    """Build a typed Ethernet replacement through the existing PUT path."""
    mode, policy = target
    return {
        "interfaceName": interface_name,
        "interfaceType": "ethernet",
        "switchId": switch_id,
        "configData": {"mode": mode, "networkOS": {"networkOSType": "nx-os", "policy": policy}},
    }
