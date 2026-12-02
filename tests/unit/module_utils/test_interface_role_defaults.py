# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for interface_role_defaults.py.

Verifies the switch-role to ethernet reset-mode mapping and the reset policy type per platform (issue #723).
"""

# pylint: disable=invalid-name

from __future__ import annotations

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import reset_mode_for_role, reset_policy_type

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
