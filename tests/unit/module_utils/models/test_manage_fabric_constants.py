# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Jeet Ram (@jeeram) <jeeram@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for manage_fabric constants module.

Verifies that fabric type -> supported pool name mappings work correctly,
including exact-match pools and dynamic regex pattern matching for IP/IPv6
CIDR pool names. Tests both enum and string-based lookups.
"""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type  # pylint: disable=invalid-name

import unittest

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.constants import (
    FABRIC_DYNAMIC_POOL_PATTERNS,
    FABRIC_SUPPORTED_POOLS,
    FABRIC_TYPE_STRING_MAP,
    get_dynamic_patterns,
    get_supported_pools,
    is_pool_supported,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.enums import (
    FabricTypeEnum,
)


class TestFabricTypeStringMap(unittest.TestCase):
    """Tests for FABRIC_TYPE_STRING_MAP constant."""

    def test_fabric_type_string_map_vxlan_ibgp(self):
        """Test FABRIC_TYPE_STRING_MAP maps 'vxlanIbgp' to VXLAN_IBGP enum."""
        assert FABRIC_TYPE_STRING_MAP["vxlanIbgp"] == FabricTypeEnum.VXLAN_IBGP

    def test_fabric_type_string_map_vxlan_ebgp_old(self):
        """Test FABRIC_TYPE_STRING_MAP maps 'vxlanEbgp' (old) to VXLAN_EBGP enum."""
        assert FABRIC_TYPE_STRING_MAP["vxlanEbgp"] == FabricTypeEnum.VXLAN_EBGP

    def test_fabric_type_string_map_external(self):
        """Test FABRIC_TYPE_STRING_MAP maps 'externalConnectivity' to EXTERNAL_CONNECTIVITY enum."""
        assert FABRIC_TYPE_STRING_MAP["externalConnectivity"] == FabricTypeEnum.EXTERNAL_CONNECTIVITY

    def test_fabric_type_string_map_ai_vxlan(self):
        """The controller's two AI VXLAN types map to separate fabric enums."""
        assert FABRIC_TYPE_STRING_MAP["aimlVxlanIbgp"] == FabricTypeEnum.AIML_VXLAN_IBGP
        assert FABRIC_TYPE_STRING_MAP["aimlVxlanEbgp"] == FabricTypeEnum.AIML_VXLAN_EBGP


class TestFabricSupportedPools(unittest.TestCase):
    """Tests for FABRIC_SUPPORTED_POOLS constant."""

    def test_vxlan_ibgp_pool_count(self):
        """Test VXLAN_IBGP has 26 supported pools."""
        assert len(FABRIC_SUPPORTED_POOLS[FabricTypeEnum.VXLAN_IBGP]) == 26

    def test_vxlan_ebgp_pool_count(self):
        """Test VXLAN_EBGP has 23 supported pools."""
        assert len(FABRIC_SUPPORTED_POOLS[FabricTypeEnum.VXLAN_EBGP]) == 23

    def test_external_connectivity_pool_count(self):
        """Test EXTERNAL_CONNECTIVITY has 18 supported pools."""
        assert len(FABRIC_SUPPORTED_POOLS[FabricTypeEnum.EXTERNAL_CONNECTIVITY]) == 18

    def test_vxlan_ibgp_contains_expected_pools(self):
        """Test VXLAN_IBGP contains expected pool names."""
        pools = FABRIC_SUPPORTED_POOLS[FabricTypeEnum.VXLAN_IBGP]
        expected = {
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
        assert pools == expected

    def test_vxlan_ebgp_contains_expected_pools(self):
        """Test VXLAN_EBGP contains expected pool names."""
        pools = FABRIC_SUPPORTED_POOLS[FabricTypeEnum.VXLAN_EBGP]
        expected = {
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
        assert pools == expected

    def test_external_connectivity_contains_expected_pools(self):
        """Test EXTERNAL_CONNECTIVITY contains expected pool names."""
        pools = FABRIC_SUPPORTED_POOLS[FabricTypeEnum.EXTERNAL_CONNECTIVITY]
        expected = {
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
        assert pools == expected

    def test_supported_pools_are_frozensets(self):
        """Test all supported pools are immutable frozensets."""
        for fabric_type, pools in FABRIC_SUPPORTED_POOLS.items():
            assert isinstance(pools, frozenset), f"{fabric_type} pools not frozenset"


class TestFabricDynamicPoolPatterns(unittest.TestCase):
    """Tests for FABRIC_DYNAMIC_POOL_PATTERNS constant."""

    def test_vxlan_ibgp_has_cidr_patterns(self):
        """iBGP uses CIDR-named pools for numbered link endpoints."""
        assert len(FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_IBGP]) == 2

    def test_vxlan_ebgp_has_two_patterns(self):
        """Test VXLAN_EBGP has 2 dynamic pool patterns (IPv4 and IPv6)."""
        assert len(FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_EBGP]) == 2

    def test_external_connectivity_has_no_dynamic_patterns(self):
        """Test EXTERNAL_CONNECTIVITY has no dynamic pool patterns."""
        assert FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.EXTERNAL_CONNECTIVITY] == ()

    def test_vxlan_ebgp_ipv4_cidr_pattern_matches(self):
        """Test VXLAN_EBGP IPv4 CIDR pattern matches valid IPv4 CIDR."""
        patterns = FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_EBGP]
        ipv4_pattern = patterns[0]
        assert ipv4_pattern.match("10.4.0.0/30")
        assert ipv4_pattern.match("192.168.1.0/24")
        assert ipv4_pattern.match("0.0.0.0/0")

    def test_vxlan_ebgp_ipv4_cidr_pattern_rejects_invalid(self):
        """Test VXLAN_EBGP IPv4 CIDR pattern rejects non-CIDR strings."""
        patterns = FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_EBGP]
        ipv4_pattern = patterns[0]
        assert not ipv4_pattern.match("LOOPBACK_ID")
        assert not ipv4_pattern.match("DCI subnet pool")
        assert not ipv4_pattern.match("10.4.0.0")
        assert not ipv4_pattern.match("10.4.0.0/")

    def test_vxlan_ebgp_ipv6_cidr_pattern_matches(self):
        """Test VXLAN_EBGP IPv6 CIDR pattern matches valid IPv6 CIDR."""
        patterns = FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_EBGP]
        ipv6_pattern = patterns[1]
        assert ipv6_pattern.match("fe:80:505::5/64")
        assert ipv6_pattern.match("2001:db8::/32")
        assert ipv6_pattern.match("::1/128")

    def test_vxlan_ebgp_ipv6_cidr_pattern_rejects_invalid(self):
        """Test VXLAN_EBGP IPv6 CIDR pattern rejects non-IPv6 CIDR strings."""
        patterns = FABRIC_DYNAMIC_POOL_PATTERNS[FabricTypeEnum.VXLAN_EBGP]
        ipv6_pattern = patterns[1]
        assert not ipv6_pattern.match("LOOPBACK_ID")
        assert not ipv6_pattern.match("DCI subnet pool")
        assert not ipv6_pattern.match("IPv6 DCI subnet pool")


class TestGetSupportedPoolsFunction(unittest.TestCase):
    """Tests for get_supported_pools() helper function."""

    def test_get_supported_pools_with_enum_vxlan_ibgp(self):
        """Test get_supported_pools with FabricTypeEnum.VXLAN_IBGP."""
        pools = get_supported_pools(FabricTypeEnum.VXLAN_IBGP)
        assert len(pools) == 26
        assert "loopbackId" in pools

    def test_get_supported_pools_with_enum_vxlan_ebgp(self):
        """Test get_supported_pools with FabricTypeEnum.VXLAN_EBGP."""
        pools = get_supported_pools(FabricTypeEnum.VXLAN_EBGP)
        assert len(pools) == 23
        assert "ROUTER_ID_POOL" in pools

    def test_get_supported_pools_with_enum_external(self):
        """Test get_supported_pools with FabricTypeEnum.EXTERNAL_CONNECTIVITY."""
        pools = get_supported_pools(FabricTypeEnum.EXTERNAL_CONNECTIVITY)
        assert len(pools) == 18
        assert "TUNNEL_ID_IOS_XE" in pools

    def test_get_supported_pools_with_string_vxlan_ibgp(self):
        """Test get_supported_pools with 'vxlanIbgp' string."""
        pools = get_supported_pools("vxlanIbgp")
        assert len(pools) == 26
        assert "loopbackId" in pools

    def test_get_supported_pools_with_string_vxlan_ebgp_old(self):
        """Test get_supported_pools with 'vxlanEbgp' (old) string."""
        pools = get_supported_pools("vxlanEbgp")
        assert len(pools) == 23
        assert "ROUTER_ID_POOL" in pools

    def test_get_supported_pools_with_string_external(self):
        """Test get_supported_pools with 'externalConnectivity' string."""
        pools = get_supported_pools("externalConnectivity")
        assert len(pools) == 18
        assert "TUNNEL_ID_IOS_XE" in pools

    def test_get_supported_pools_with_invalid_string(self):
        """Test get_supported_pools with invalid string returns empty frozenset."""
        pools = get_supported_pools("invalid_fabric_type")
        assert pools == frozenset()

    def test_get_supported_pools_returns_frozenset(self):
        """Test get_supported_pools always returns frozenset."""
        pools = get_supported_pools(FabricTypeEnum.VXLAN_IBGP)
        assert isinstance(pools, frozenset)


class TestGetDynamicPatternsFunction(unittest.TestCase):
    """Tests for get_dynamic_patterns() helper function."""

    def test_get_dynamic_patterns_with_enum_vxlan_ibgp(self):
        """Test get_dynamic_patterns with FabricTypeEnum.VXLAN_IBGP."""
        patterns = get_dynamic_patterns(FabricTypeEnum.VXLAN_IBGP)
        assert len(patterns) == 2

    def test_get_dynamic_patterns_with_enum_vxlan_ebgp(self):
        """Test get_dynamic_patterns with FabricTypeEnum.VXLAN_EBGP."""
        patterns = get_dynamic_patterns(FabricTypeEnum.VXLAN_EBGP)
        assert len(patterns) == 2

    def test_get_dynamic_patterns_with_enum_external(self):
        """Test get_dynamic_patterns with FabricTypeEnum.EXTERNAL_CONNECTIVITY."""
        patterns = get_dynamic_patterns(FabricTypeEnum.EXTERNAL_CONNECTIVITY)
        assert patterns == ()

    def test_get_dynamic_patterns_with_string_vxlan_ebgp_old(self):
        """Test get_dynamic_patterns with 'vxlanEbgp' string."""
        patterns = get_dynamic_patterns("vxlanEbgp")
        assert len(patterns) == 2

    def test_get_dynamic_patterns_with_invalid_string(self):
        """Test get_dynamic_patterns with invalid string returns empty tuple."""
        patterns = get_dynamic_patterns("invalid_fabric_type")
        assert patterns == ()

    def test_get_dynamic_patterns_returns_tuple(self):
        """Test get_dynamic_patterns always returns tuple."""
        patterns = get_dynamic_patterns(FabricTypeEnum.VXLAN_EBGP)
        assert isinstance(patterns, tuple)


class TestIsPoolSupportedFunction(unittest.TestCase):
    """Tests for is_pool_supported() helper function."""

    # ========================================================================
    # Exact-match tests (standard named pools)
    # ========================================================================

    def test_is_pool_supported_exact_vxlan_ibgp_enum(self):
        """Test is_pool_supported with exact-match VXLAN_IBGP pool (enum)."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_IBGP, "loopbackId")
        assert is_pool_supported(FabricTypeEnum.VXLAN_IBGP, "L2_VNI")
        assert is_pool_supported(FabricTypeEnum.VXLAN_IBGP, "MCAST_IP_POOL")

    def test_is_pool_supported_exact_vxlan_ibgp_string(self):
        """Test is_pool_supported with exact-match VXLAN_IBGP pool (string)."""
        assert is_pool_supported("vxlanIbgp", "loopbackId")
        assert is_pool_supported("vxlanIbgp", "L2_VNI")

    def test_is_pool_supported_exact_vxlan_ebgp_enum(self):
        """Test is_pool_supported with exact-match VXLAN_EBGP pool (enum)."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "loopbackId")
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "ROUTER_ID_POOL")

    def test_is_pool_supported_exact_vxlan_ebgp_old_string(self):
        """Test is_pool_supported with exact-match VXLAN_EBGP pool ('vxlanEbgp')."""
        assert is_pool_supported("vxlanEbgp", "loopbackId")
        assert is_pool_supported("vxlanEbgp", "ROUTER_ID_POOL")

    def test_is_pool_supported_exact_external_enum(self):
        """Test is_pool_supported with exact-match EXTERNAL_CONNECTIVITY pool (enum)."""
        assert is_pool_supported(FabricTypeEnum.EXTERNAL_CONNECTIVITY, "TUNNEL_ID_IOS_XE")
        assert is_pool_supported(FabricTypeEnum.EXTERNAL_CONNECTIVITY, "INSTANCE_ID")

    def test_is_pool_supported_exact_external_string(self):
        """Test is_pool_supported with exact-match EXTERNAL_CONNECTIVITY pool (string)."""
        assert is_pool_supported("externalConnectivity", "TUNNEL_ID_IOS_XE")
        assert is_pool_supported("externalConnectivity", "INSTANCE_ID")

    def test_is_pool_supported_subnet_not_for_external_connectivity_enum(self):
        """Test EXTERNAL_CONNECTIVITY does NOT support SUBNET pool (enum)."""
        assert not is_pool_supported(FabricTypeEnum.EXTERNAL_CONNECTIVITY, "SUBNET")

    def test_is_pool_supported_subnet_not_for_external_connectivity_string(self):
        """Test EXTERNAL_CONNECTIVITY does NOT support SUBNET pool (string)."""
        assert not is_pool_supported("externalConnectivity", "SUBNET")

    def test_is_pool_supported_subnet_supported_for_ibgp(self):
        """Test VXLAN_IBGP DOES support SUBNET pool."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_IBGP, "SUBNET")
        assert is_pool_supported("vxlanIbgp", "SUBNET")

    def test_is_pool_supported_subnet_supported_for_ebgp(self):
        """Test VXLAN_EBGP DOES support SUBNET pool."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "SUBNET")
        assert is_pool_supported("vxlanEbgp", "SUBNET")

    def test_ai_vxlan_named_pools_are_limited_to_manual_underlay(self):
        """Both AI fabric types recognize the named pools used by manual underlay."""
        expected = {"ANYCAST_RP_IP_POOL", "LOOPBACK0_IP_POOL", "LOOPBACK1_IP_POOL", "SUBNET"}
        for fabric_type in ("aimlVxlanIbgp", "aimlVxlanEbgp"):
            with self.subTest(fabric_type=fabric_type):
                assert get_supported_pools(fabric_type) == expected

    def test_is_pool_supported_exact_not_supported(self):
        """Test is_pool_supported returns False for unsupported exact-match pool."""
        assert not is_pool_supported(FabricTypeEnum.VXLAN_IBGP, "INVALID_POOL")
        assert not is_pool_supported("vxlanEbgp", "INVALID_POOL")

    # ========================================================================
    # Dynamic pattern tests (IP/IPv6 CIDR pools)
    # ========================================================================

    def test_is_pool_supported_dynamic_ipv4_vxlan_ebgp_enum(self):
        """Test is_pool_supported with dynamic IPv4 CIDR for VXLAN_EBGP (enum)."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "10.4.0.0/30")
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "192.168.1.0/24")

    def test_is_pool_supported_dynamic_ipv4_vxlan_ebgp_old_string(self):
        """Test is_pool_supported with dynamic IPv4 CIDR for 'vxlanEbgp'."""
        assert is_pool_supported("vxlanEbgp", "10.4.0.0/30")
        assert is_pool_supported("vxlanEbgp", "192.168.1.0/24")

    def test_is_pool_supported_dynamic_ipv6_vxlan_ebgp_enum(self):
        """Test is_pool_supported with dynamic IPv6 CIDR for VXLAN_EBGP (enum)."""
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "fe:80:505::5/64")
        assert is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "2001:db8::/32")

    def test_is_pool_supported_dynamic_ipv6_vxlan_ebgp_old_string(self):
        """Test is_pool_supported with dynamic IPv6 CIDR for 'vxlanEbgp'."""
        assert is_pool_supported("vxlanEbgp", "fe:80:505::5/64")
        assert is_pool_supported("vxlanEbgp", "2001:db8::/32")

    def test_is_pool_supported_dynamic_vxlan_numbered_links(self):
        """The other VXLAN types accept valid numbered-link subnet names."""
        for fabric_type in ("vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"):
            with self.subTest(fabric_type=fabric_type):
                assert is_pool_supported(fabric_type, "10.4.0.8/30")
                assert is_pool_supported(fabric_type, "2001:db8::/126")

    def test_is_pool_supported_rejects_invalid_cidr_names(self):
        """Address and prefix bounds are checked in addition to CIDR syntax."""
        for pool_name in ("10.4.300.0/30", "10.4.0.8/33", "2001:db8::/129", "2001:::8/64", "10.4.0.8/30\n"):
            with self.subTest(pool_name=pool_name):
                assert not is_pool_supported("vxlanIbgp", pool_name)

    def test_is_pool_supported_dynamic_not_for_external(self):
        """External remains restricted to named pools."""
        assert not is_pool_supported(FabricTypeEnum.EXTERNAL_CONNECTIVITY, "10.4.0.0/30")
        assert not is_pool_supported("externalConnectivity", "fe:80:505::5/64")

    # ========================================================================
    # Combination tests (exact + dynamic)
    # ========================================================================

    def test_is_pool_supported_combination_vxlan_ebgp(self):
        """Test is_pool_supported with mix of exact and dynamic pools for VXLAN_EBGP."""
        # Exact matches
        assert is_pool_supported("vxlanEbgp", "loopbackId")
        assert is_pool_supported("vxlanEbgp", "DCI subnet pool")
        # Dynamic matches
        assert is_pool_supported("vxlanEbgp", "10.4.0.0/30")
        assert is_pool_supported("vxlanEbgp", "fe:80:505::5/64")
        # Unsupported
        assert not is_pool_supported("vxlanEbgp", "INVALID_POOL")
        assert not is_pool_supported("vxlanEbgp", "invalid_ip_range")

    def test_is_pool_supported_case_sensitive(self):
        """Test is_pool_supported is case-sensitive for pool names."""
        assert is_pool_supported("vxlanEbgp", "loopbackId")
        assert not is_pool_supported("vxlanEbgp", "LOOPBACK_ID")
        assert not is_pool_supported("vxlanEbgp", "loopback_id")
        assert not is_pool_supported("vxlanEbgp", "LoopbackId")

    def test_is_pool_supported_invalid_fabric_type(self):
        """Test is_pool_supported returns False for invalid fabric type."""
        assert not is_pool_supported("invalid_type", "loopbackId")
        assert not is_pool_supported("invalid_type", "10.4.0.0/30")

    def test_is_pool_supported_empty_pool_name(self):
        """Test is_pool_supported with empty pool name."""
        assert not is_pool_supported("vxlanEbgp", "")
        assert not is_pool_supported(FabricTypeEnum.VXLAN_EBGP, "")


class TestIntegration(unittest.TestCase):
    """Integration tests combining multiple functions."""

    def test_all_fabrics_have_supported_pools(self):
        """Test all mapped fabric types have supported pools defined."""
        for fabric_type in FABRIC_SUPPORTED_POOLS:
            pools = get_supported_pools(fabric_type)
            assert len(pools) > 0, f"{fabric_type} has no supported pools"

    def test_no_ip_address_pools_in_exact_matches(self):
        """Test exact-match pools don't contain raw IP/CIDR addresses."""
        # For VXLAN_EBGP, verify IP-address-style names are not in exact pools
        # (they're only matched via regex)
        ebgp_pools = get_supported_pools("vxlanEbgp")
        for pool in ebgp_pools:
            # Should not match IPv4 CIDR pattern
            patterns = get_dynamic_patterns("vxlanEbgp")
            assert not patterns[0].match(pool), f"IPv4 CIDR pool '{pool}' found in exact matches"
            # Should not match IPv6 CIDR pattern
            assert not patterns[1].match(pool), f"IPv6 CIDR pool '{pool}' found in exact matches"
