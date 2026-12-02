# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the role-aware ethernet reset-target check (issue #723).

The interface records below are the lab echoes captured on ND 4.2.1.10 and ND 4.3.1.175 on 2026-12-01: an untouched default
`routedHost` border-gateway port, the same port after a `trunkHost` reset PUT, and the Catalyst 9000v leaf and spine defaults.
"""

# pylint: disable=protected-access
# pylint: disable=invalid-name

from __future__ import annotations

from copy import deepcopy

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.interface_role_defaults import is_default_routed_host_policy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_access_interface import EthernetAccessInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import EthernetRoutedInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceOrchestrator

ORCHESTRATORS = [EthernetBaseOrchestrator, EthernetAccessInterfaceOrchestrator, EthernetTrunkHostInterfaceOrchestrator, EthernetRoutedInterfaceOrchestrator]


def _record(mode: str, network_os_type: str, policy: dict, name: str = "Ethernet1/60") -> dict:
    """Build an interface GET record around a policy."""
    return {
        "interfaceName": name,
        "interfaceType": "ethernet",
        "switchId": "SERIAL1",
        "configData": {"mode": mode, "networkOS": {"networkOSType": network_os_type, "policy": deepcopy(policy)}},
    }


NX_ROUTED_421 = {
    "adminState": True,
    "fec": "auto",
    "ipRedirects": False,
    "mtu": 9216,
    "netflow": False,
    "pfc": False,
    "pimDrPriority": 1,
    "pimSparse": False,
    "policyType": "routedHost",
    "ptp": False,
    "qos": False,
    "speed": "auto",
}
NX_ROUTED_431 = {key: value for key, value in NX_ROUTED_421.items() if key != "pimDrPriority"} | {"ptp": "false"}
NX_TRUNK_421 = {
    "adminState": True,
    "allowedVlans": "none",
    "bpduFilter": "default",
    "bpduGuard": "default",
    "cdp": True,
    "debounceTimer": 100,
    "duplexMode": "auto",
    "errorDetectionAcl": True,
    "fec": "auto",
    "linkType": "auto",
    "monitor": False,
    "mtu": "jumbo",
    "negotiateAuto": True,
    "netflow": False,
    "orphanPort": False,
    "pfc": False,
    "policyType": "trunkHost",
    "portTypeEdgeTrunk": True,
    "ptp": False,
    "qos": False,
    "speed": "auto",
    "stormControl": False,
    "stormControlAction": "default",
    "vlanMapping": False,
}
NX_TRUNK_431 = {key: value for key, value in NX_TRUNK_421.items() if key != "debounceTimer"} | {"ptp": "false"}
XE_TRUNK = {"adminState": True, "allowedVlans": "none", "bpduGuard": "default", "mtu": 1500, "policyType": "iosXeTrunkHost", "speed": "auto"}
XE_ROUTED_AFTER_RESET = {"adminState": True, "mtu": 1500, "policyType": "iosXeRoutedHost", "speed": "auto"}
XE_ROUTED_421 = XE_ROUTED_AFTER_RESET | {"ptp": False}
XE_ROUTED_431 = XE_ROUTED_AFTER_RESET | {"ptp": "false"}

CASES = [
    ("nx routed 4.2.1", _record("routed", "nx-os", NX_ROUTED_421), "routed"),
    ("nx routed 4.3.1", _record("routed", "nx-os", NX_ROUTED_431), "routed"),
    ("nx trunk 4.2.1", _record("trunk", "nx-os", NX_TRUNK_421), "trunk"),
    ("nx trunk 4.3.1", _record("trunk", "nx-os", NX_TRUNK_431), "trunk"),
    ("xe trunk", _record("trunk", "ios-xe", XE_TRUNK, "GigabitEthernet1/0/22"), "trunk"),
    ("xe routed after reset", _record("routed", "ios-xe", XE_ROUTED_AFTER_RESET, "GigabitEthernet1/0/22"), "routed"),
    ("xe routed 4.2.1", _record("routed", "ios-xe", XE_ROUTED_421, "GigabitEthernet1/0/22"), "routed"),
    ("xe routed 4.3.1", _record("routed", "ios-xe", XE_ROUTED_431, "GigabitEthernet1/0/22"), "routed"),
]


@pytest.mark.parametrize("orchestrator_class", ORCHESTRATORS)
@pytest.mark.parametrize(("label", "record", "own_mode"), CASES, ids=[case[0] for case in CASES])
def test_ethernet_role_reset_target_00100(orchestrator_class, label, record, own_mode) -> None:
    """
    # Summary

    Verify a defaults-only record is "already reset" only for the reset mode it belongs to, identically in every ethernet module.

    ## Test

    - Each lab default echo is checked against its own mode and against the other mode
    - The own mode is `True`; the other mode is `False` (a default `trunkHost` on a routed-default role is not reset, and vice versa)

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    """
    other_mode = "trunk" if own_mode == "routed" else "routed"
    assert orchestrator_class._is_absent_delete_reset_target(deepcopy(record), own_mode) is True
    assert orchestrator_class._is_absent_delete_reset_target(deepcopy(record), other_mode) is False


@pytest.mark.parametrize(
    "extra",
    [
        {"ip": "10.99.99.1", "prefix": 30},
        {"description": "probe723"},
        {"somethingNew": 1},
        {"ptp": "true"},
        {"ptp": True},
        {"mtu": 1500},
        {"adminState": False},
    ],
)
@pytest.mark.parametrize("base", [NX_ROUTED_421, NX_ROUTED_431], ids=["4.2.1", "4.3.1"])
def test_ethernet_role_reset_target_00110(base, extra) -> None:
    """
    # Summary

    Verify a `routedHost` record carrying configuration, an unknown key or a non-default value is not the routed reset target.

    ## Test

    - A default routed echo is given an address, a description, an unknown key, an enabled `ptp`, a non-default `mtu` or admin-down
    - The check fails closed for the routed mode

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    - is_default_routed_host_policy
    """
    record = _record("routed", "nx-os", base | extra)
    assert EthernetBaseOrchestrator._is_absent_delete_reset_target(record, "routed") is False
    assert is_default_routed_host_policy(record["configData"]["networkOS"]["policy"]) is False


def test_ethernet_role_reset_target_00120() -> None:
    """
    # Summary

    Verify the routed reset target requires `mode: routed` and an ethernet record, not only a default policy.

    ## Test

    - A default `routedHost` policy under `mode: trunk` is rejected
    - A default `routedHost` policy on a non-ethernet record is rejected
    - A record with an unknown `configData` key is rejected

    ## Classes and Methods

    - EthernetBaseOrchestrator._is_absent_delete_reset_target
    """
    wrong_mode = _record("trunk", "nx-os", NX_ROUTED_421)
    not_ethernet = _record("routed", "nx-os", NX_ROUTED_421) | {"interfaceType": "portChannel"}
    unknown_key = _record("routed", "nx-os", NX_ROUTED_421)
    unknown_key["configData"]["surprise"] = True
    for record in (wrong_mode, not_ethernet, unknown_key):
        assert EthernetBaseOrchestrator._is_absent_delete_reset_target(record, "routed") is False


@pytest.mark.parametrize("policy", [NX_ROUTED_421, NX_ROUTED_431, XE_ROUTED_AFTER_RESET, XE_ROUTED_421, XE_ROUTED_431])
def test_ethernet_role_reset_target_00130(policy) -> None:
    """
    # Summary

    Verify the shared routed default signature and the routed module's scope filter agree on every lab default echo.

    ## Test

    - `is_default_routed_host_policy` accepts each default routed policy
    - `EthernetRoutedInterfaceOrchestrator._is_unconfigured_default` accepts the same record

    ## Classes and Methods

    - is_default_routed_host_policy
    - EthernetRoutedInterfaceOrchestrator._is_unconfigured_default
    """
    assert is_default_routed_host_policy(deepcopy(policy)) is True
    assert EthernetRoutedInterfaceOrchestrator._is_unconfigured_default(_record("routed", "nx-os", policy)) is True
