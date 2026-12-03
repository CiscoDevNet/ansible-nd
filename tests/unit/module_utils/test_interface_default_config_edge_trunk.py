# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the `port_type_edge_trunk` argument of the `InterfaceDefaultConfig` normalize and reset bodies (issue #728).
"""

# pylint: disable=invalid-name

from __future__ import annotations

from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.interface_default_config import InterfaceDefaultConfig

PAIRS = [("Ethernet1/1", "SN1")]


def _policy(payload: dict) -> dict:
    return payload["configData"]["networkOS"]["policy"]


def test_interface_default_config_edge_trunk_00100() -> None:
    """
    # Summary

    Verify the normalize body carries the requested `portTypeEdgeTrunk` and changes nothing else.

    ## Test

    - Without the argument the policy has `portTypeEdgeTrunk` true
    - With `port_type_edge_trunk=False` it is false
    - Every other key of the body is identical

    ## Classes and Methods

    - InterfaceDefaultConfig.to_normalize_payload
    """
    default = InterfaceDefaultConfig.to_normalize_payload(PAIRS)
    aggregation = InterfaceDefaultConfig.to_normalize_payload(PAIRS, port_type_edge_trunk=False)

    assert _policy(default)["portTypeEdgeTrunk"] is True
    assert _policy(aggregation)["portTypeEdgeTrunk"] is False
    _policy(aggregation)["portTypeEdgeTrunk"] = True
    assert aggregation == default


def test_interface_default_config_edge_trunk_00110() -> None:
    """
    # Summary

    Verify the per-interface reset body names `portTypeEdgeTrunk` only when the role default is false.

    ## Test

    - Without the argument the policy has no `portTypeEdgeTrunk` key (the body every other role already sends)
    - With `port_type_edge_trunk=False` the policy carries `portTypeEdgeTrunk` false and is otherwise identical
    - The retained auto-negotiation variant carries it too

    ## Classes and Methods

    - InterfaceDefaultConfig.to_reset_payload
    """
    default = InterfaceDefaultConfig.to_reset_payload("Ethernet1/1", "SN1")
    aggregation = InterfaceDefaultConfig.to_reset_payload("Ethernet1/1", "SN1", port_type_edge_trunk=False)

    assert "portTypeEdgeTrunk" not in _policy(default)
    assert _policy(aggregation).pop("portTypeEdgeTrunk") is False
    assert aggregation == default
    retained = InterfaceDefaultConfig.to_reset_payload("Ethernet1/1", "SN1", retain_auto_negotiation=True, port_type_edge_trunk=False)
    assert _policy(retained)["portTypeEdgeTrunk"] is False
