# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Switch-role defaults for physical ethernet interfaces.

Nexus Dashboard gives a free ethernet port a default policy that depends on the role of its switch, and returns a port to that default
when it releases it. This module owns the role to reset-mode mapping the ethernet interface modules use for `state: deleted` (issue #723).
"""

from __future__ import annotations

from typing import Literal

ResetMode = Literal["trunk", "routed"]
ResetPlatform = Literal["nx-os", "ios-xe"]

# Roles with a lab-observed or team-decided default, keyed by the lower-cased `switchRole` value.
# Observed on ND 4.2.1.10 and ND 4.3.1.175 (2026-12-01): leaf and tor free ports are trunk hosts, spine and border gateway free ports are
# routed hosts, on NX-OS and on IOS-XE (Catalyst 9000v leaf and spine). Super spine and the router roles are decisions, not observations.
_ROLE_RESET_MODES: dict[str, ResetMode] = {
    "leaf": "trunk",
    "tor": "trunk",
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


def reset_mode_for_role(role: object) -> ResetMode:
    """
    # Summary

    Return the mode a physical ethernet interface is reset to on a switch with the given `switchRole`: `"routed"` for spine, super spine,
    router and every border role, `"trunk"` for leaf and tor. A role with no known default falls back to `"routed"` when its name starts
    with `border` and to `"trunk"` otherwise; a missing or non-string role is `"trunk"`. Matching ignores case and surrounding whitespace.

    ## Raises

    None
    """
    if not isinstance(role, str):
        return "trunk"
    normalized = role.strip().lower()
    known = _ROLE_RESET_MODES.get(normalized)
    if known is not None:
        return known
    return "routed" if normalized.startswith("border") else "trunk"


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
