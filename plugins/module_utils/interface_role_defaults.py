# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Switch-role defaults for physical ethernet interfaces.

Nexus Dashboard gives a free ethernet port a default policy that depends on the role of its switch, and returns a port to that default
when it releases it. This module owns the role to reset-mode mapping the ethernet interface modules use for `state: deleted` (issue #723).
"""

from __future__ import annotations

from typing import Any, Literal

from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import (
    NexusEthernetRoutedPolicyModel,
    XeEthernetRoutedPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.policy_base import InterfacePolicyStrictBase

ResetMode = Literal["trunk", "routed"]
ResetPlatform = Literal["nx-os", "ios-xe"]

# Roles with a lab-observed or team-decided default, keyed by the lower-cased `switchRole` value.
# Observed on ND 4.2.1.10 and ND 4.3.1.175 (2026-12-01 and 2026-12-02): leaf and tor free ports are trunk hosts; spine, super spine and
# every border role are routed hosts, on NX-OS, and on IOS-XE for the roles a campus fabric offers (Catalyst 9000v leaf, spine, border).
# The router roles are decisions, not observations: only external-connectivity and classic LAN fabrics offer them, and those give free
# ports no policy at all. Access and aggregation are the Enhanced Classic LAN roles, whose free ports are trunk hosts (observed on
# both builds, 2026-12-02).
_ROLE_RESET_MODES: dict[str, ResetMode] = {
    "leaf": "trunk",
    "tor": "trunk",
    "access": "trunk",
    "aggregation": "trunk",
    "spine": "routed",
    "superspine": "routed",
    "bordergateway": "routed",
    "corerouter": "routed",
    "edgerouter": "routed",
}

_RESET_POLICY_TYPES: dict[tuple[ResetMode, ResetPlatform], str] = {
    ("trunk", "nx-os"): "trunkHost",
    ("routed", "nx-os"): "routedHost",
    ("trunk", "ios-xe"): "iosXeTrunkHost",
    ("routed", "ios-xe"): "iosXeRoutedHost",
}


def known_reset_mode_for_role(role: object) -> ResetMode | None:
    """
    # Summary

    Return the default mode of a physical ethernet interface on a switch with the given `switchRole`, or `None` when the role has no
    known default: `"routed"` for spine, super spine, router and every role whose name starts with `border`, `"trunk"` for leaf, tor,
    access and aggregation. A missing, non-string, blank or unrecognized role is `None`. Matching ignores case and surrounding whitespace.

    Callers that act on interfaces the task did not name must use this function and do nothing for `None`: the `switchRole` property of
    the switch-list response is optional, and guessing a default for such a switch would reset its free ports to the wrong mode.

    ## Raises

    None
    """
    if not isinstance(role, str):
        return None
    normalized = role.strip().lower()
    known = _ROLE_RESET_MODES.get(normalized)
    if known is not None:
        return known
    return "routed" if normalized.startswith("border") else None


def reset_mode_for_role(role: object) -> ResetMode:
    """
    # Summary

    Return the mode a physical ethernet interface is reset to on a switch with the given `switchRole`: the role's known default
    (`known_reset_mode_for_role`), or `"trunk"` when the role is missing, blank or unrecognized. The fallback serves an interface the
    task names, which must be reset to something; it is not a statement about what the switch's free ports look like.

    ## Raises

    None
    """
    return known_reset_mode_for_role(role) or "trunk"


def trunk_edge_port_default(role: object) -> bool:
    """
    # Summary

    Return the `portTypeEdgeTrunk` value of the defaults-only NX-OS `trunkHost` policy on a switch with the given `switchRole`: `False`
    for `aggregation`, `True` for every other role and for a missing or non-string role. Matching ignores case and surrounding whitespace.

    Observed on ND 4.2.1.10 and ND 4.3.1.175 (2026-12-02): in an Enhanced Classic LAN fabric the free ports of an aggregation switch
    carry `portTypeEdgeTrunk: false`, those of an access switch `true`, and it is the only field in which the two defaults differ
    (issue #728).

    ## Raises

    None
    """
    return not (isinstance(role, str) and role.strip().lower() == "aggregation")


def reset_policy_type(mode: ResetMode, platform: ResetPlatform) -> str:
    """
    # Summary

    Return the host policy type a reset in `mode` lands on for `platform` (`trunkHost` / `routedHost` on NX-OS, `iosXeTrunkHost` /
    `iosXeRoutedHost` on IOS-XE).

    ## Raises

    ### KeyError

    - If `mode` or `platform` is not a supported value.
    """
    return _RESET_POLICY_TYPES[(mode, platform)]


# Policy model per routed host policy type. The unconfigured-default signature is derived from each model's `reverse_diff_defaults`
# table (the schema-sourced template defaults, in dumped form) so the routed module's `query_all` scope filter, its replaced/overridden
# reverse pass and the role-default reset check share one source of truth.
_ROUTED_POLICY_MODELS: dict[str, type[InterfacePolicyStrictBase]] = {
    "routedHost": NexusEthernetRoutedPolicyModel,
    "iosXeRoutedHost": XeEthernetRoutedPolicyModel,
}

# TODO(4.2.1) interface-get-undocumented-ptp-field
# Read-only keys ND injects into GET responses that the template does not declare (`ptp` is absent from `intRoutedHostTemplate`). The
# models drop them on read, so they cannot live in `reverse_diff_defaults`; the default signature still has to recognize them at their
# injected value. An untouched Catalyst 9000v spine port carries the key too, and loses it after a reset PUT (lab-verified 2026-12-01).
_ND_INJECTED_READ_KEY_DEFAULTS: dict[str, dict[str, Any]] = {
    "routedHost": {"ptp": False},
    "iosXeRoutedHost": {"ptp": False},
}


def routed_default_signature(policy_type: str) -> dict[str, Any] | None:
    """
    # Summary

    Return the wire-form unconfigured-default signature for a routed host policy type (`routedHost`, `iosXeRoutedHost`): the policy
    model's `reverse_diff_defaults` table merged with the ND-injected read keys the model never declares, or `None` for any other
    policy type.

    ## Raises

    None
    """
    policy_cls = _ROUTED_POLICY_MODELS.get(policy_type)
    if policy_cls is None:
        return None
    return {**policy_cls.reverse_diff_defaults, **_ND_INJECTED_READ_KEY_DEFAULTS.get(policy_type, {})}


def is_default_routed_host_policy(policy: object) -> bool:
    """
    # Summary

    Return `True` if a wire `policy` dict is a defaults-only routed host policy: every key is `policyType` or matches the default
    signature for that policy type (`routed_default_signature`). Any other key (`ip`, `prefix`, `description`, `vrfInterface`, ...) or
    any non-default value means the interface is configured.

    ## Raises

    None
    """
    if not isinstance(policy, dict):
        return False
    policy_type = policy.get("policyType")
    if not isinstance(policy_type, str):
        return False
    defaults = routed_default_signature(policy_type)
    if defaults is None:
        return False
    for key, value in policy.items():
        if key == "policyType":
            continue
        if key == "ptp":
            # TODO(4.3.1) interface-get-field-normalization
            # ND 4.3.1 echoes the injected `ptp` key as the string "false" where 4.2.1 echoes the boolean (lab-verified 2026-12-01 on
            # every free border-gateway and spine port, NX-OS and Catalyst 9000v). Accept exactly those two forms; without the string
            # form no default port matches on 4.3.1 and `state: overridden` resets every one of them (issue #722).
            if value is False or (isinstance(value, str) and value == "false"):
                continue
            return False
        if key not in defaults or value != defaults[key]:
            return False
    return True
