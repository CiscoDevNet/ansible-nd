# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for interface_role_defaults.py.

Verifies the switch-role to ethernet reset-mode mapping and the reset policy type per platform (issue #723), and the trunk default's
edge-port value per switch role (issue #728).
"""

# pylint: disable=invalid-name

from __future__ import annotations

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import (
    known_reset_mode_for_role,
    reset_mode_for_role,
    reset_policy_type,
    trunk_edge_port_default,
)

ROUTED_ROLES = [
    "spine",
    "superSpine",
    "borderGateway",
    "border",
    "borderSpine",
    "borderSuperSpine",
    "borderGatewaySpine",
    "borderGatewaySuperSpine",
    "coreRouter",
    "edgeRouter",
    "BORDERGATEWAY",
    " spine ",
]
TRUNK_ROLES = ["leaf", "tor", "tier2Leaf", "access", "aggregation", "meta", "neighbor", "somethingNew", "", None, 7]


@pytest.mark.parametrize("role", ROUTED_ROLES)
def test_interface_role_defaults_00100(role) -> None:
    """
    # Summary

    Verify spine, super spine, router and every border role reset to routed mode, case- and whitespace-tolerant.

    ## Test

    - `reset_mode_for_role` is called with a routed-default role
    - `"routed"` is returned

    ## Classes and Methods

    - reset_mode_for_role
    """
    assert reset_mode_for_role(role) == "routed"


@pytest.mark.parametrize("role", TRUNK_ROLES)
def test_interface_role_defaults_00110(role) -> None:
    """
    # Summary

    Verify leaf-like roles, unknown roles and a missing or non-string role reset to trunk mode (the fallback).

    ## Test

    - `reset_mode_for_role` is called with a trunk-default, unknown, empty, `None` or non-string role
    - `"trunk"` is returned

    ## Classes and Methods

    - reset_mode_for_role
    """
    assert reset_mode_for_role(role) == "trunk"


@pytest.mark.parametrize("role", ["tier2Leaf", "meta", "neighbor", "somethingNew", "", "   ", None, 7])
def test_interface_role_defaults_00115(role) -> None:
    """
    # Summary

    Verify a missing, blank, non-string or unrecognized role has no known default, while `reset_mode_for_role` still falls back to
    trunk for it. The `overridden` sweep of unnamed ports acts only on a known default (PR #729 review).

    ## Test

    - `known_reset_mode_for_role` is called with a role that has no observed or decided default
    - `None` is returned, and `reset_mode_for_role` returns `"trunk"`

    ## Classes and Methods

    - known_reset_mode_for_role
    - reset_mode_for_role
    """
    assert known_reset_mode_for_role(role) is None
    assert reset_mode_for_role(role) == "trunk"


@pytest.mark.parametrize("role", ROUTED_ROLES + ["leaf", "tor", "access", "aggregation", " Leaf ", "AGGREGATION"])
def test_interface_role_defaults_00116(role) -> None:
    """
    # Summary

    Verify every role with an observed or decided default is known, and that the known default is the reset mode.

    ## Test

    - `known_reset_mode_for_role` is called with each routed-default and trunk-default role, case- and whitespace-tolerant
    - It returns the same mode as `reset_mode_for_role`

    ## Classes and Methods

    - known_reset_mode_for_role
    - reset_mode_for_role
    """
    assert known_reset_mode_for_role(role) is not None
    assert known_reset_mode_for_role(role) == reset_mode_for_role(role)


@pytest.mark.parametrize(
    ("mode", "platform", "expected"),
    (
        ("trunk", "nx-os", "trunkHost"),
        ("routed", "nx-os", "routedHost"),
        ("trunk", "ios-xe", "iosXeTrunkHost"),
        ("routed", "ios-xe", "iosXeRoutedHost"),
    ),
)
def test_interface_role_defaults_00120(mode, platform, expected) -> None:
    """
    # Summary

    Verify the reset policy type for each reset mode and platform.

    ## Test

    - `reset_policy_type` is called with each mode and platform combination
    - The platform's host policy type for that mode is returned

    ## Classes and Methods

    - reset_policy_type
    """
    assert reset_policy_type(mode, platform) == expected


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("aggregation", False),
        ("Aggregation", False),
        (" aggregation ", False),
        ("access", True),
        ("leaf", True),
        ("tor", True),
        ("spine", True),
        ("borderGateway", True),
        ("", True),
        (None, True),
        (7, True),
    ],
)
def test_interface_role_defaults_00010(role, expected) -> None:
    """
    # Summary

    Verify the trunk default's `portTypeEdgeTrunk` value per switch role: false on aggregation, true on every other role.

    ## Test

    - `trunk_edge_port_default` is called with a role
    - Aggregation returns `False`, case- and whitespace-tolerant
    - Every other role, an empty role and a non-string role return `True`

    ## Classes and Methods

    - trunk_edge_port_default
    """
    assert trunk_edge_port_default(role) is expected
