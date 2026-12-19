# -*- coding: utf-8 -*-
# Copyright: (c) 2026, Jeet Ram (@jeeram) <jeeram@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Shared constants for manage_fabric models.

Constants
---------
FABRIC_SUPPORTED_POOLS
    Maps each FabricTypeEnum to the frozenset of standard (exact-match) pool
    names supported by that fabric type.

FABRIC_DYNAMIC_POOL_PATTERNS
    Maps each FabricTypeEnum to a tuple of compiled regex patterns that match
    dynamically-named pools (e.g. user-supplied IPv4/IPv6 CIDR pool names).
    Data Center and AI Data Center VXLAN use CIDR-named pools for numbered links.

FABRIC_TYPE_STRING_MAP
    Maps string fabric type values ("vxlanIbgp", "vxlanEbgp", etc.) to their
    corresponding FabricTypeEnum.

Usage
-----
To check whether *pool_name* is supported for *fabric_type* (enum or string)::

    # Option 1: Using enum directly
    fabric_type = FabricTypeEnum.VXLAN_EBGP
    exact   = pool_name in FABRIC_SUPPORTED_POOLS.get(fabric_type, frozenset())
    dynamic = any(p.match(pool_name) for p in FABRIC_DYNAMIC_POOL_PATTERNS.get(fabric_type, ()))
    is_supported = exact or dynamic

    # Option 2: Using string value (auto-converts to enum)
    fabric_type_str = "vxlanEbgp"
    ft_enum = FABRIC_TYPE_STRING_MAP.get(fabric_type_str)
    if ft_enum:
        exact   = pool_name in FABRIC_SUPPORTED_POOLS.get(ft_enum, frozenset())
        dynamic = any(p.match(pool_name) for p in FABRIC_DYNAMIC_POOL_PATTERNS.get(ft_enum, ()))
        is_supported = exact or dynamic

    # Option 3: Using helper functions (most convenient)
    is_supported = is_pool_supported("vxlanEbgp", pool_name)
"""

import logging
import re
from ipaddress import ip_network
from typing import Union

from .enums import FabricTypeEnum

LOGGER = logging.getLogger(__name__)

__all__ = [
    "FABRIC_SUPPORTED_POOLS",
    "FABRIC_DYNAMIC_POOL_PATTERNS",
    "FABRIC_TYPE_STRING_MAP",
    "is_pool_supported",
    "get_supported_pools",
    "get_dynamic_patterns",
]

# =============================================================================
# FABRIC_SUPPORTED_POOLS
# Maps each FabricTypeEnum to the frozenset of standard named pools supported
# by that fabric type. Pool names that are raw IP/CIDR notation (user-defined
# dynamic pools) are intentionally excluded here; use FABRIC_DYNAMIC_POOL_PATTERNS
# for those.
# =============================================================================
_AI_VXLAN_UNDERLAY_POOLS = frozenset({"ANYCAST_RP_IP_POOL", "LOOPBACK0_IP_POOL", "LOOPBACK1_IP_POOL", "SUBNET"})

FABRIC_SUPPORTED_POOLS: dict[FabricTypeEnum, frozenset[str]] = {
    FabricTypeEnum.VXLAN_IBGP: frozenset(
        {
            "ANYCAST_RP_IP_POOL",
            "BGP_ASN_ID",
            "DCI subnet pool",
            "HYPERSHIELD_HA_PEER_LINK_SUBNET_POOL",
            "HYPERSHIELD_HA_SOURCE_IP_POOL",
            "IPv6 DCI subnet pool",
            "L2_VNI",
            "L3_VNI",
            "LOOPBACK0_IP_POOL",
            "LOOPBACK1_IP_POOL",
            "MCAST_IP_POOL",
            "MPLS_LOOPBACK_IP_POOL",
            "OBJECT_TRACKING_NUMBER_POOL",
            "ROUTE_MAP_SEQUENCE_NUMBER_POOL",
            "SLA_ID",
            "SUBNET",
            "VPC_DOMAIN_ID",
            "fexId",
            "loopbackId",
            "networkVlan",
            "portChannelId",
            "serviceNetworkVlan",
            "topDownL3Dot1q",
            "vpcId",
            "vpcPeerLinkVlan",
            "vrfVlan",
        }
    ),
    FabricTypeEnum.VXLAN_EBGP: frozenset(
        {
            "ANYCAST_RP_IP_POOL",
            "DCI subnet pool",
            "DEVICE_BGP_ASN",
            "HYPERSHIELD_HA_PEER_LINK_SUBNET_POOL",
            "HYPERSHIELD_HA_SOURCE_IP_POOL",
            "IPv6 DCI subnet pool",
            "L2_VNI",
            "L3_VNI",
            "LOOPBACK0_IP_POOL",
            "LOOPBACK1_IP_POOL",
            "MCAST_IP_POOL",
            "ROUTER_ID_POOL",
            "ROUTE_MAP_SEQUENCE_NUMBER_POOL",
            "SUBNET",
            "VPC_DOMAIN_ID",
            "fexId",
            "loopbackId",
            "networkVlan",
            "portChannelId",
            "topDownL3Dot1q",
            "vpcId",
            "vpcPeerLinkVlan",
            "vrfVlan",
        }
    ),
    FabricTypeEnum.AIML_VXLAN_IBGP: _AI_VXLAN_UNDERLAY_POOLS,
    FabricTypeEnum.AIML_VXLAN_EBGP: _AI_VXLAN_UNDERLAY_POOLS,
    FabricTypeEnum.EXTERNAL_CONNECTIVITY: frozenset(
        {
            "DCI subnet pool",
            "HYPERSHIELD_HA_PEER_LINK_SUBNET_POOL",
            "HYPERSHIELD_HA_SOURCE_IP_POOL",
            "INSTANCE_ID",
            "IPv6 DCI subnet pool",
            "L2_VNI",
            "L3_VNI",
            "LOOPBACK0_IP_POOL",
            "LOOPBACK_IPV6_POOL",
            "ROUTE_MAP_SEQUENCE_NUMBER_POOL",
            "TUNNEL_ID_IOS_XE",
            "VPC_DOMAIN_ID",
            "fexId",
            "loopbackId",
            "networkVlan",
            "portChannelId",
            "topDownL3Dot1q",
            "vpcId",
        }
    ),
}

# =============================================================================
# FABRIC_DYNAMIC_POOL_PATTERNS
# Maps each FabricTypeEnum to a tuple of compiled regex patterns matching
# dynamically-named (user-supplied) pool names such as bare IPv4/IPv6 CIDR
# blocks. Resource Manager puts a numbered link's endpoint allocations in a
# pool named for the link subnet.
#
# Patterns:
#   _IPV4_CIDR_RE  - Matches IPv4 CIDR notation, e.g. "10.4.0.0/30"
#   _IPV6_CIDR_RE  - Matches IPv6 / link-local CIDR notation, e.g. "fe:80:505::5/64"
# =============================================================================
_IPV4_CIDR_RE: re.Pattern[str] = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$")
_IPV6_CIDR_RE: re.Pattern[str] = re.compile(r"^([0-9a-fA-F]*:)+[0-9a-fA-F]*\/\d{1,3}$")

_CIDR_POOL_PATTERNS = (_IPV4_CIDR_RE, _IPV6_CIDR_RE)

FABRIC_DYNAMIC_POOL_PATTERNS: dict[FabricTypeEnum, tuple[re.Pattern[str], ...]] = {
    FabricTypeEnum.VXLAN_IBGP: _CIDR_POOL_PATTERNS,
    FabricTypeEnum.VXLAN_EBGP: _CIDR_POOL_PATTERNS,
    FabricTypeEnum.AIML_VXLAN_IBGP: _CIDR_POOL_PATTERNS,
    FabricTypeEnum.AIML_VXLAN_EBGP: _CIDR_POOL_PATTERNS,
    FabricTypeEnum.EXTERNAL_CONNECTIVITY: (),
}

# =============================================================================
# FABRIC_TYPE_STRING_MAP
# Maps string fabric type values to their corresponding FabricTypeEnum.
# Supports string representations used by NDFC fabric management responses.
# =============================================================================
FABRIC_TYPE_STRING_MAP: dict[str, FabricTypeEnum] = {
    "vxlanIbgp": FabricTypeEnum.VXLAN_IBGP,
    "vxlanEbgp": FabricTypeEnum.VXLAN_EBGP,
    "aimlVxlanIbgp": FabricTypeEnum.AIML_VXLAN_IBGP,
    "aimlVxlanEbgp": FabricTypeEnum.AIML_VXLAN_EBGP,
    "externalConnectivity": FabricTypeEnum.EXTERNAL_CONNECTIVITY,
}


# =============================================================================
# Helper Functions
# =============================================================================
def get_supported_pools(
    fabric_type: Union[FabricTypeEnum, str],
) -> frozenset[str]:
    """
    Get the frozenset of standard (exact-match) pool names for a fabric type.

    Args:
        fabric_type: FabricTypeEnum or string value ("vxlanIbgp", "vxlanEbgp",
            "externalConnectivity").

    Returns:
        frozenset of pool names, or empty frozenset if fabric_type not recognized.
    """
    LOGGER.debug("get_supported_pools: input fabric_type=%s", fabric_type)
    if isinstance(fabric_type, str):
        fabric_type = FABRIC_TYPE_STRING_MAP.get(fabric_type)
        if fabric_type is None:
            LOGGER.debug("get_supported_pools: unknown fabric_type string, returning empty set")
            return frozenset()

    pools = FABRIC_SUPPORTED_POOLS.get(fabric_type, frozenset())
    LOGGER.debug("get_supported_pools: resolved fabric_type=%s, pool_count=%s", fabric_type, len(pools))
    return pools


def get_dynamic_patterns(
    fabric_type: Union[FabricTypeEnum, str],
) -> tuple[re.Pattern[str], ...]:
    """
    Get the tuple of regex patterns for dynamic pool names in a fabric type.

    Args:
        fabric_type: FabricTypeEnum or string value ("vxlanIbgp", "vxlanEbgp",
            "externalConnectivity").

    Returns:
        tuple of compiled regex patterns, or empty tuple if fabric_type not
        recognized or has no dynamic patterns.
    """
    LOGGER.debug("get_dynamic_patterns: input fabric_type=%s", fabric_type)
    if isinstance(fabric_type, str):
        fabric_type = FABRIC_TYPE_STRING_MAP.get(fabric_type)
        if fabric_type is None:
            LOGGER.debug("get_dynamic_patterns: unknown fabric_type string, returning empty tuple")
            return ()

    patterns = FABRIC_DYNAMIC_POOL_PATTERNS.get(fabric_type, ())
    LOGGER.debug("get_dynamic_patterns: resolved fabric_type=%s, pattern_count=%s", fabric_type, len(patterns))
    return patterns


def is_pool_supported(
    fabric_type: Union[FabricTypeEnum, str],
    pool_name: str,
) -> bool:
    """
    Check whether a pool name is supported for a given fabric type.

    Supports standard named pools and dynamic pools with valid CIDR names for
    the given fabric type. Validation preserves the pool name sent to ND.

    Args:
        fabric_type: FabricTypeEnum or string value ("vxlanIbgp", "vxlanEbgp",
            "externalConnectivity").
        pool_name: The pool name to check.

    Returns:
        True if pool_name is supported (exact or dynamic match), False otherwise.
    """
    LOGGER.debug("is_pool_supported: checking pool_name=%s for fabric_type=%s", pool_name, fabric_type)
    exact = pool_name in get_supported_pools(fabric_type)
    if exact:
        LOGGER.debug("is_pool_supported: exact match found for pool_name=%s", pool_name)
        return True

    patterns = get_dynamic_patterns(fabric_type)
    if not any(pattern.fullmatch(pool_name) for pattern in patterns):
        return False
    try:
        ip_network(pool_name, strict=False)
    except ValueError:
        return False
    return True
