#!/usr/bin/python

# Copyright: (c) 2026, Matt Tarkington (@mtarking)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_manage_fabric_ai_ebgp_vxlan
version_added: "2.0.0"
short_description: Manage AI/ML eBGP VXLAN fabrics on Cisco Nexus Dashboard
description:
- Manage AI/ML eBGP VXLAN fabrics on Cisco Nexus Dashboard (ND).
- It supports creating, updating, replacing, deleting and gathering AI/ML eBGP VXLAN fabrics.
- AI/ML eBGP VXLAN fabrics are optimized for AI and machine learning workloads using eBGP underlay with VXLAN overlay.
- The AI/ML eBGP VXLAN fabric type (C(aimlVxlanEbgp)) shares the same management properties as the standard eBGP VXLAN
  fabric type (C(vxlanEbgp)), but is specifically designated for AI/ML workloads.
author:
- Matt Tarkington (@mtarking)
options:
  config:
    description:
    - The list of AI/ML eBGP VXLAN fabrics to configure.
    - For O(state=gathered), O(config) may be omitted to return all AI/ML eBGP VXLAN fabrics.
    - When O(config) is provided with O(state=gathered), every supplied supported property acts as a filter criterion.
      Criteria within one list item use AND semantics, while multiple list items use OR semantics.
    - Omitted properties are not used as gathered filter criteria, even when those properties have documented defaults.
    - "Supported gathered filter properties: O(config.fabric_name), O(config.license_tier),
      O(config.security_domain), and O(config.telemetry_collection)."
    - Other properties, including properties under O(config.management), are not supported as gathered filter criteria.
    type: list
    elements: dict
    required: false
    suboptions:
      fabric_name:
        description:
        - The name of the fabric.
        - Only letters, numbers, underscores, and hyphens are allowed.
        - The O(config.fabric_name) must be defined when creating, updating or deleting a fabric.
        - Optional filter for O(state=gathered).
        type: str
        required: false
      location:
        description:
        - The geographic location of the fabric.
        - Supply both O(config.location.latitude) and O(config.location.longitude) when setting a location.
        type: dict
        suboptions:
          latitude:
            description:
            - Latitude coordinate of the fabric location (-90 to 90).
            - Requires O(config.location.longitude) in the same location object.
            type: float
            required: true
          longitude:
            description:
            - Longitude coordinate of the fabric location (-180 to 180).
            - Requires O(config.location.latitude) in the same location object.
            type: float
            required: true
      license_tier:
        description:
        - The License Tier for fabric.
        - Optional filter for O(state=gathered).
        type: str
        default: essentials
        choices: [ essentials, advantage, premier ]
      telemetry_collection:
        description:
        - Enable telemetry collection.
        - O(config.telemetry_collection_type), O(config.telemetry_streaming_protocol), and telemetry source settings
          control collection when this option is enabled.
        - Optional filter for O(state=gathered).
        type: bool
        default: false
      telemetry_collection_type:
        description:
        - The telemetry collection method.
        - Applies when O(config.telemetry_collection) is enabled; in-band collection uses the telemetry source settings.
        type: str
        default: outOfBand
        choices: [ inBand, outOfBand ]
      telemetry_streaming_protocol:
        description:
        - The Telemetry Streaming Protocol.
        - Applies when O(config.telemetry_collection) is enabled.
        type: str
        default: ipv4
        choices: [ ipv4, ipv6 ]
      telemetry_source_interface:
        description:
        - The telemetry source interface.
        - Applies when O(config.telemetry_collection) is enabled and O(config.telemetry_collection_type=inBand).
        type: str
        default: loopback0
      telemetry_source_vrf:
        description:
        - VRF over which telemetry is streamed, valid only if Telemetry Collection is set to inBand.
        - Applies when O(config.telemetry_collection) is enabled and O(config.telemetry_collection_type=inBand).
        type: str
        default: default
      security_domain:
        description:
        - The Security Domain associated with the fabric.
        - Optional filter for O(state=gathered).
        type: str
        default: all
      management:
        description:
        - The AI/ML eBGP VXLAN management configuration for the fabric.
        - AI QoS (aimlQos) is always enabled for AI/ML fabrics and is not user-configurable in this module.
        - Properties are grouped by template section for readability in the module documentation source.
        type: dict
        suboptions:
          # General
          bgp_asn:
            description:
            - The BGP Autonomous System Number for the fabric.
            - Must be a numeric value between 1 and 4294967295, or dotted notation (1-65535.0-65535).
            - Required when creating a fabric and when using O(state=replaced) or O(state=overridden).
            - May be omitted from a partial O(state=merged) update to an existing fabric.
            type: str
          bgp_asn_auto_allocation:
            description:
            - Enable automatic BGP ASN allocation from the O(config.management.bgp_asn_range) pool.
            - Applies to O(config.management.bgp_as_mode=multiAS).
            type: bool
            default: true
          bgp_asn_range:
            description:
            - The BGP ASN range to use for automatic ASN allocation (e.g. C(65000-65535)).
            - Used when O(config.management.bgp_asn_auto_allocation) is C(true). Omit to let Nexus Dashboard
              allocate a range dynamically, or supply a range to choose the pool.
            - The allocation feature applies to O(config.management.bgp_as_mode=multiAS).
            - When O(state=replaced) or O(state=overridden) targets an existing fabric, omitting this option preserves
              the range allocated by Nexus Dashboard.
            type: str
          bgp_as_mode:
            description:
            - The BGP AS mode for the fabric.
            - C(multiAS) assigns a unique AS number per leaf/border/border gateway (borders and border gateways may share ASN).
            - C(sameTierAS) assigns the same AS number within a tier (leafs share one ASN, borders/border gateways share one ASN).
            - O(config.management.bgp_asn_auto_allocation) and O(config.management.allow_leaf_same_as) apply to C(multiAS).
            type: str
            default: multiAS
            choices: [ multiAS, sameTierAS ]
          bgp_allow_as_in_num:
            description:
            - The number of occurrences of the local AS number allowed in the BGP AS-path.
            - On ND 4.3.1, applies when the controller-side BGP allow-as-in setting is enabled; that toggle is not
              exposed by this module.
            type: int
            default: 1

          # Protocols
          bgp_allow_as_in:
            description:
            - Accept an AS path containing this border switch ASN.
            - Available in ND 4.3.1 or later.
            type: bool
            default: true
          bgp_max_path:
            description:
            - The maximum number of BGP equal-cost paths.
            type: int
            default: 64
          bgp_underlay_failure_protect:
            description:
            - Enable BGP underlay failure protection.
            type: bool
            default: false
          auto_configure_ebgp_evpn_peering:
            description:
            - Automatically configure eBGP EVPN overlay peering between leaf and spine switches.
            type: bool
            default: true
          allow_leaf_same_as:
            description:
            - Allow leaf switches to have the same BGP ASN even when AS mode is Multi-AS.
            - Applies to O(config.management.bgp_as_mode=multiAS).
            type: bool
            default: false
          assign_ipv4_to_loopback0:
            description:
            - In an IPv6 routed fabric or VXLAN EVPN fabric with IPv6 underlay, assign IPv4 address
              used for BGP Router ID to the routing loopback interface.
            - Relevant when O(config.management.underlay_ipv6) is enabled.
            type: bool
            default: true
          route_map_tag:
            description:
            - Tag for Route Map FABRIC-RMAP-REDIST-SUBNET. (Min 0, Max 4294967295).
            - Used when O(config.management.disable_route_map_tag) is C(false).
            type: int
            default: 12345
          disable_route_map_tag:
            description:
            - Disable match tag for Route Map FABRIC-RMAP-REDIST-SUBNET.
            - When enabled, O(config.management.route_map_tag) is not matched by that route map.
            type: bool
            default: false
          leaf_bgp_as:
            description:
            - The BGP AS number for leaf switches.
            - Autonomous system number 1-4294967295 or dotted notation 1-65535.0-65535.
            - Relevant when assigning leaf ASNs explicitly instead of using O(config.management.bgp_asn_auto_allocation).
            type: str
          border_bgp_as:
            description:
            - The BGP AS number for border switches.
            - Autonomous system number 1-4294967295 or dotted notation 1-65535.0-65535.
            - Relevant when assigning border ASNs explicitly instead of using O(config.management.bgp_asn_auto_allocation).
            type: str
          super_spine_bgp_as:
            description:
            - The BGP AS number for super-spine switches.
            - Autonomous system number 1-4294967295 or dotted notation 1-65535.0-65535.
            - Relevant when assigning super-spine ASNs explicitly instead of using O(config.management.bgp_asn_auto_allocation).
            - Super-spine roles are not supported when O(config.management.underlay_ipv6) is enabled.
            type: str
          site_id:
            description:
            - The site identifier for EVPN Multi-Site support.
            - Accepts a non-zero decimal without leading zeros or dotted ASN notation (1-65535.0-65535).
            - Decimal values up to C(4294967295) are supported on ND 4.2.1 and later.
            - Decimal values from C(4294967296) through C(281474976710655) require ND 4.3.1 or later.
            - On creation and with O(state=replaced) or O(state=overridden), an omitted value defaults to O(config.management.bgp_asn).
            - On an existing fabric with O(state=merged), omission preserves its site ID even when O(config.management.bgp_asn) is supplied.
            type: str
          bgp_loopback_id:
            description:
            - The underlay routing loopback interface ID (0-1023).
            type: int
            default: 0
          bgp_loopback_ip_range:
            description:
            - Typically Loopback0 IP address range.
            type: str
            default: "10.2.0.0/22"
          bgp_loopback_ipv6_range:
            description:
            - Typically Loopback0 IPv6 address range.
            - Applies to IPv6 routing when O(config.management.underlay_ipv6) is enabled.
            type: str
            default: "fd00::a02:0/119"
          nve_loopback_id:
            description:
            - The underlay VTEP loopback ID associated with the NVE interface (0-1023).
            type: int
            default: 1
          nve_loopback_ip_range:
            description:
            - Typically Loopback1 IP address range.
            type: str
            default: "10.3.0.0/22"
          nve_loopback_ipv6_range:
            description:
            - Typically Loopback1 and Anycast Loopback IPv6 address range.
            - Applies when O(config.management.underlay_ipv6) is enabled.
            type: str
            default: "fd00::a03:0/118"
          anycast_loopback_id:
            description:
            - Underlay anycast loopback ID. Used for vPC peering in VXLANv6 fabrics.
            - Applies when O(config.management.underlay_ipv6) is enabled and vPC peering is configured.
            type: int
            default: 10
          anycast_rendezvous_point_ip_range:
            description:
            - Anycast or Phantom RP IP address range.
            - Relevant when underlay multicast is used, including O(config.management.replication_mode=multicast).
            type: str
            default: "10.254.254.0/24"
          ipv6_anycast_rendezvous_point_ip_range:
            description:
            - Anycast RP IPv6 address range.
            - Applies to IPv6 multicast underlay when O(config.management.underlay_ipv6) is enabled.
            type: str
            default: "fd00::254:254:0/118"
          intra_fabric_subnet_range:
            description:
            - Address range to assign numbered and peer link SVI IPs.
            type: str
            default: "10.4.0.0/16"
          l2_vni_range:
            description:
            - Overlay network identifier range (minimum 1, maximum 16777214).
            type: str
            default: "30000-49000"
          l3_vni_range:
            description:
            - Overlay VRF identifier range (minimum 1, maximum 16777214).
            type: str
            default: "50000-59000"
          network_vlan_range:
            description:
            - Per switch overlay network VLAN range (minimum 2, maximum 4094).
            type: str
            default: "2300-2999"
          vrf_vlan_range:
            description:
            - Per switch overlay VRF VLAN range (minimum 2, maximum 4094).
            type: str
            default: "2000-2299"
          overlay_mode:
            description:
            - Overlay mode. VRF/Network configuration using config-profile or CLI.
            type: str
            default: cli
            choices: [ cli, config-profile ]
          replication_mode:
            description:
            - Replication mode for BUM traffic.
            - When C(multicast), the IPv4 or IPv6 multicast subnet matching O(config.management.underlay_ipv6)
              supplies BUM group addresses. Tenant routed multicast also uses multicast replication.
            type: str
            default: multicast
            choices: [ multicast, ingress ]
          multicast_group_subnet:
            description:
            - IPv4 multicast pool in CIDR notation with a prefix length from C(8) through C(30).
            - A multicast group IPv4 address from this pool is used for BUM traffic for each overlay network.
            - Applies when O(config.management.underlay_ipv6=false) and
              O(config.management.replication_mode=multicast); it is not used for ingress replication.
            type: str
            default: "239.1.1.0/25"
          auto_generate_multicast_group_address:
            description:
            - Generate a new multicast group address from the multicast pool using a round-robin approach.
            - Applies when O(config.management.replication_mode=multicast); uses
              O(config.management.multicast_group_subnet) for IPv4 underlay or
              O(config.management.ipv6_multicast_group_subnet) when O(config.management.underlay_ipv6) is enabled.
            type: bool
            default: false
          underlay_multicast_group_address_limit:
            description:
            - The maximum supported value is 128 for NX-OS version 10.2(1) or earlier
              and 512 for versions above 10.2(1).
            - Relevant when underlay multicast is used, including O(config.management.replication_mode=multicast).
            type: int
            default: 128
            choices: [ 128, 512 ]
          tenant_routed_multicast:
            description:
            - Enable overlay IPv4 multicast support in VXLAN fabrics.
            - Select O(config.management.replication_mode=multicast) for tenant routed multicast.
            type: bool
            default: false
          tenant_routed_multicast_ipv6:
            description:
            - Enable overlay IPv6 multicast support in VXLAN fabrics.
            - Select O(config.management.replication_mode=multicast) for tenant routed multicast.
            - Relevant to IPv6 multicast configuration; O(config.management.l3_vni_ipv6_multicast_group) and
              O(config.management.ipv6_multicast_group_subnet) supply its multicast addresses.
            type: bool
            default: false
          first_hop_redundancy_protocol:
            description:
            - First hop redundancy protocol, HSRP or VRRP.
            - Nexus Dashboard applies this setting only to routed fabrics without EVPN VXLAN overlay. This module
              fixes the EVPN overlay on, so this option does not affect deployed VXLAN overlay configuration.
            type: str
            default: hsrp
            choices: [ hsrp, vrrp ]
          rendezvous_point_count:
            description:
            - Number of spines acting as Rendezvous-Points (RPs).
            - Relevant when underlay multicast is used, including O(config.management.replication_mode=multicast).
            type: int
            default: 2
            choices: [ 2, 4 ]
          rendezvous_point_loopback_id:
            description:
            - The rendezvous point loopback interface ID.
            - Relevant when underlay multicast is used, including O(config.management.replication_mode=multicast).
            type: int
            default: 254
          rendezvous_point_mode:
            description:
            - Multicast rendezvous point mode. For IPv6 underlay, use C(asm) only.
            - Relevant when O(config.management.replication_mode=multicast).
            - The phantom rendezvous point loopback IDs apply when this option is C(bidir).
            type: str
            default: asm
            choices: [ asm, bidir ]
          phantom_rendezvous_point_loopback_id1:
            description:
            - Underlay phantom rendezvous point loopback primary ID for PIM Bi-dir deployments.
            - Applies when O(config.management.rendezvous_point_mode=bidir).
            type: int
            default: 2
          phantom_rendezvous_point_loopback_id2:
            description:
            - Underlay phantom rendezvous point loopback secondary ID for PIM Bi-dir deployments.
            - Applies when O(config.management.rendezvous_point_mode=bidir).
            type: int
            default: 3
          phantom_rendezvous_point_loopback_id3:
            description:
            - Underlay phantom rendezvous point loopback tertiary ID for PIM Bi-dir deployments.
            - Applies when O(config.management.rendezvous_point_mode=bidir) and
              O(config.management.rendezvous_point_count=4).
            type: int
            default: 4
          phantom_rendezvous_point_loopback_id4:
            description:
            - Underlay phantom rendezvous point loopback quaternary ID for PIM Bi-dir deployments.
            - Applies when O(config.management.rendezvous_point_mode=bidir) and
              O(config.management.rendezvous_point_count=4).
            type: int
            default: 5
          l3vni_multicast_group:
            description:
            - Default underlay multicast group IPv4 address assigned for every overlay VRF.
            - Relevant when O(config.management.tenant_routed_multicast) is enabled.
            - Choose an address within O(config.management.multicast_group_subnet).
            type: str
            default: "239.1.1.0"
          l3_vni_ipv6_multicast_group:
            description:
            - Default underlay multicast group IPv6 address assigned for every overlay VRF.
            - Relevant when O(config.management.tenant_routed_multicast_ipv6) is enabled.
            - Choose an address within O(config.management.ipv6_multicast_group_subnet).
            type: str
            default: "ff1e::"
          ipv6_multicast_group_subnet:
            description:
            - IPv6 multicast address with prefix 112 to 128.
            - Applies when O(config.management.underlay_ipv6=true) and
              O(config.management.replication_mode=multicast); also supplies the default MDT group for TRMv6.
            type: str
            default: "ff1e::/121"
          mvpn_vrf_route_import_id:
            description:
            - Enable MVPN VRI ID generation for tenant routed multicast with IPv4 underlay.
            - Relevant when O(config.management.underlay_ipv6=false), tenant routed multicast is enabled, and a VRF
              uses Layer 3 VNI without VLAN (whose fabric default is O(config.management.l3_vni_no_vlan_default_option)).
              With IPv6 underlay, ND generates the ID for tenant routed multicast regardless of this option.
            type: bool
            default: true
          mvpn_vrf_route_import_id_range:
            description:
            - MVPN VRI ID range (minimum 1, maximum 65535) for vPC, applicable when TRM is enabled
              with IPv6 underlay, or O(config.management.mvpn_vrf_route_import_id) is enabled with IPv4 underlay.
            - O(config.management.vrf_route_import_id_reallocation) uses this range.
            - When omitted during a full replacement, the module preserves the current range returned by ND.
            type: str
          vrf_route_import_id_reallocation:
            description:
            - One time VRI ID re-allocation based on MVPN VRI ID Range.
            - Uses O(config.management.mvpn_vrf_route_import_id_range); relevant when that range is configured.
            type: bool
            default: false
          target_subnet_mask:
            description:
            - Mask for underlay subnet IP range (30-31).
            - Used when allocating subnets from O(config.management.intra_fabric_subnet_range).
            type: int
            default: 30
          anycast_gateway_mac:
            description:
            - Shared anycast gateway MAC address for all VTEPs in xxxx.xxxx.xxxx format.
            type: str
            default: 2020.0000.00aa
          fabric_mtu:
            description:
            - Intra fabric interface MTU. Must be an even number (1500-9216).
            type: int
            default: 9216
          l2_host_interface_mtu:
            description:
            - Layer 2 host interface MTU. Must be an even number (1500-9216).
            type: int
            default: 9216
          l3_vni_no_vlan_default_option:
            description:
            - L3 VNI configuration without VLAN configuration. This value is propagated on VRF
              creation as the default value of Enable L3VNI w/o VLAN in VRF.
            - For tenant routed multicast on IPv4 underlay, it affects
              O(config.management.mvpn_vrf_route_import_id) generation.
            type: bool
            default: false
          underlay_ipv6:
            description:
            - Enable IPv6 underlay. If not enabled, IPv4 underlay is used.
            - IPv6 underlay address pools and O(config.management.rendezvous_point_mode=asm) apply when enabled;
              O(config.management.bfd) and O(config.management.pim_hello_authentication) are IPv4-underlay features.
            type: bool
            default: false
          static_underlay_ip_allocation:
            description:
            - Disable dynamic underlay IP address allocation.
            type: bool
            default: false
          anycast_border_gateway_advertise_physical_ip:
            description:
            - Advertise Anycast Border Gateway PIP as VTEP.
              Effective on MSD fabric Recalculate Config.
            type: bool
            default: false
          sub_interface_dot1q_range:
            description:
            - Per aggregation dot1q range for VRF-Lite connectivity (minimum 2, maximum 4093).
            - Relevant when VRF Lite connections are configured through O(config.management.vrf_lite_auto_config).
            type: str
            default: "2-511"
          vrf_lite_auto_config:
            description:
            - VRF Lite Inter-Fabric Connection Deployment Options.
            - If C(back2BackAndToExternal) is selected, VRF Lite IFCs are auto created between
              border devices of two Easy Fabrics, and between border devices in Easy Fabric and
              edge routers in External Fabric.
            - Auto-created connections draw addresses from O(config.management.vrf_lite_subnet_range) using
              O(config.management.vrf_lite_subnet_target_mask).
            type: str
            default: manual
            choices: [ manual, back2BackAndToExternal ]
          vrf_lite_subnet_range:
            description:
            - IPv4 address range in CIDR notation used to assign point-to-point inter-fabric connections.
            - Used by auto-created connections when O(config.management.vrf_lite_auto_config=back2BackAndToExternal).
            type: str
            default: "10.33.0.0/16"
          vrf_lite_subnet_target_mask:
            description:
            - VRF Lite subnet mask.
            - Applied to addresses from O(config.management.vrf_lite_subnet_range) for VRF Lite connections.
            type: int
            default: 30
          vrf_lite_ipv6_subnet_range:
            description:
            - IPv6 address range in CIDR notation for VRF Lite point-to-point connections.
            - When omitted during a full replacement, the module preserves the current range returned by ND.
            type: str
          vrf_lite_ipv6_subnet_target_mask:
            description:
            - IPv6 VRF Lite subnet mask length from 112 through 127.
            - When omitted during a full replacement, the module preserves the current mask returned by ND.
            type: int
          auto_unique_vrf_lite_ip_prefix:
            description:
            - When enabled, IP prefix allocated to the VRF LITE IFC is not reused on VRF extension
              over VRF LITE IFC. Instead, a unique IP subnet is allocated for each VRF extension.
            - Relevant when VRF Lite connections use O(config.management.vrf_lite_subnet_range).
            type: bool
            default: false
          vpc_domain_id_range:
            description:
            - vPC domain ID range (minimum 1, maximum 1000) to use for new pairings.
            type: str
            default: "1-1000"
          vpc_peer_link_vlan:
            description:
            - VLAN range (minimum 2, maximum 4094) for vPC Peer Link SVI.
            type: str
            default: "3600"
          vpc_peer_link_enable_native_vlan:
            description:
            - Enable vPC peer link for native VLAN.
            type: bool
            default: false
          vpc_peer_keep_alive_option:
            description:
            - Use vPC peer keep alive with loopback or management.
            type: str
            default: management
            choices: [ loopback, management ]
          vpc_auto_recovery_timer:
            description:
            - vPC auto recovery timer in seconds (240-3600).
            type: int
            default: 360
          vpc_delay_restore_timer:
            description:
            - vPC delay restore timer in seconds (1-3600).
            type: int
            default: 150
          vpc_peer_link_port_channel_id:
            description:
            - vPC peer link port channel ID (minimum 1, maximum 4096).
            type: str
            default: "500"
          vpc_ipv6_neighbor_discovery_sync:
            description:
            - Enable IPv6 ND synchronization between vPC peers.
            type: bool
            default: true
          vpc_layer3_peer_router:
            description:
            - Enable layer-3 peer-router on all leaf switches.
            type: bool
            default: true
          vpc_tor_delay_restore_timer:
            description:
            - vPC delay restore timer for ToR switches in seconds.
            type: int
            default: 30
          fabric_vpc_domain_id:
            description:
            - Enable the same vPC domain ID for all vPC pairs. Not recommended.
            type: bool
            default: false
          shared_vpc_domain_id:
            description:
            - vPC domain ID to be used on all vPC pairs.
            - Applies when O(config.management.fabric_vpc_domain_id) is enabled.
            type: int
            default: 1
          fabric_vpc_qos:
            description:
            - QoS on spines for guaranteed delivery of vPC Fabric Peering communication.
            type: bool
            default: false
          fabric_vpc_qos_policy_name:
            description:
            - QoS policy name. Should be the same on all spines.
            - Applies when O(config.management.fabric_vpc_qos) is enabled.
            type: str
            default: spine_qos_for_fabric_vpc_peering
          enable_peer_switch:
            description:
            - Enable the vPC peer-switch feature on ToR switches.
            type: bool
            default: false
          per_vrf_loopback_auto_provision:
            description:
            - Auto provision an IPv4 loopback on a VTEP on VRF attachment.
            - Enabling this option auto-provisions loopback on existing VRF attachments and also
              when Edit, QuickAttach, or Multiattach actions are performed.
            type: bool
            default: false
          per_vrf_loopback_ip_range:
            description:
            - Prefix pool to assign IPv4 addresses to loopbacks on VTEPs on a per VRF basis.
            - Used when O(config.management.per_vrf_loopback_auto_provision) is enabled.
            type: str
            default: "10.5.0.0/22"
          per_vrf_loopback_auto_provision_ipv6:
            description:
            - Auto provision an IPv6 loopback on a VTEP on VRF attachment.
            type: bool
            default: false
          per_vrf_loopback_ipv6_range:
            description:
            - Prefix pool to assign IPv6 addresses to loopbacks on VTEPs on a per VRF basis.
            - Used when O(config.management.per_vrf_loopback_auto_provision_ipv6) is enabled.
            type: str
            default: "fd00::a05:0/112"

          # Advanced
          ai_load_sharing_opcode:
            description:
            - Use the RoCEv2 opcode for AI load-sharing hashing.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          ai_load_sharing_packet_sequence_number:
            description:
            - Use the RoCEv2 packet sequence number for AI load-sharing hashing.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          ai_load_sharing_queuepair:
            description:
            - Use the RoCEv2 queue pair for AI load-sharing hashing.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          dlb_all_interfaces:
            description:
            - Apply DLB to all supported interfaces.
            - Available in ND 4.3.1 or later.
            type: bool
            default: true
          per_vrf_unique_loopback_auto_provision:
            description:
            - Auto-provision a unique IPv4 loopback per VRF.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          per_vrf_unique_loopback_auto_provision_v6:
            description:
            - Auto-provision a unique IPv6 loopback per VRF.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          per_vrf_unique_loopback_ip_range:
            description:
            - IPv4 prefix pool for per-VRF unique loopbacks.
            - Available in ND 4.3.1 or later.
            type: str
            default: '10.6.0.0/22'
          per_vrf_unique_loopback_ipv6_range:
            description:
            - IPv6 prefix pool for per-VRF unique loopbacks.
            - Available in ND 4.3.1 or later.
            - An explicit prefix length is required when a value is supplied, for example C(fd00::a06:0/112).
            type: str
            default: 'fd00::a06:0/112'
          vrf_template:
            description:
            - Default overlay VRF template for leafs.
            type: str
            default: Default_VRF_Universal
          network_template:
            description:
            - Default overlay network template for leafs.
            type: str
            default: Default_Network_Universal
          vrf_extension_template:
            description:
            - Default overlay VRF template for borders.
            type: str
            default: Default_VRF_Extension_Universal
          network_extension_template:
            description:
            - Default overlay network template for borders.
            type: str
            default: Default_Network_Extension_Universal
          performance_monitoring:
            description:
            - If enabled, switch metrics are collected through periodic SNMP polling.
              Alternative to real-time telemetry.
            type: bool
            default: false
          tenant_dhcp:
            description:
            - Enable tenant DHCP.
            - Controls tenant DHCP separately from POAP O(config.management.local_dhcp_server).
            type: bool
            default: true
          advertise_physical_ip:
            description:
            - For primary VTEP IP advertisement as next-hop of prefix routes.
            type: bool
            default: false
          advertise_physical_ip_on_border:
            description:
            - Enable advertise-pip on vPC borders and border gateways only.
              Applicable only when vPC advertise-pip is not enabled.
            - O(config.management.advertise_physical_ip) controls fabric-wide advertise-pip behavior.
            type: bool
            default: true
          bgp_authentication:
            description:
            - Enable BGP authentication.
            - Not supported when O(config.management.underlay_ipv6) is enabled.
            type: bool
            default: false
          bgp_authentication_key_type:
            description:
            - BGP key encryption type. 3 - 3DES, 6 - Cisco type 6, 7 - Cisco type 7.
            - Applies when O(config.management.bgp_authentication) is enabled and a BGP key is configured.
            type: str
            default: 3des
            choices: [ 3des, type6, type7 ]
          bgp_authentication_key:
            description:
            - Encrypted BGP authentication key based on type.
            - Applies when O(config.management.bgp_authentication) is enabled; interpret it using
              O(config.management.bgp_authentication_key_type).
            type: str
          bfd:
            description:
            - Enable BFD. Valid for IPv4 underlay only.
            type: bool
            default: false
          bfd_ibgp:
            description:
            - Enable BFD for iBGP.
            type: bool
            default: false
          bfd_authentication:
            description:
            - Enable BFD authentication. Valid for P2P interfaces only.
            - Applies when O(config.management.bfd) is enabled.
            type: bool
            default: false
          bfd_authentication_key_id:
            description:
            - BFD authentication key ID.
            - Applies when O(config.management.bfd_authentication) is enabled.
            type: int
            default: 100
          bfd_authentication_key:
            description:
            - Encrypted SHA1 secret value.
            - Applies when O(config.management.bfd_authentication) is enabled.
            type: str

          bfd_min_rx_interval:
            description:
            - BFD minimum receive interval in milliseconds (10 to 999).
            - Available in ND 4.3.1 or later.
            type: int
            default: 50
          bfd_multiplier:
            description:
            - BFD detection multiplier (1 to 50).
            - Available in ND 4.3.1 or later.
            type: int
            default: 3
          bfd_pim:
            description:
            - Enable BFD for PIM.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          bfd_tx_interval:
            description:
            - BFD transmit interval in milliseconds (10 to 999).
            - Available in ND 4.3.1 or later.
            type: int
            default: 50
          pim_hello_authentication:
            description:
            - Enable PIM hello authentication. Valid for IPv4 underlay only.
            type: bool
            default: false
          pim_hello_authentication_key:
            description:
            - PIM hello authentication key. 3DES encrypted.
            - Applies when O(config.management.pim_hello_authentication) is enabled.
            type: str

          # Authentication
          ntp_auth_algorithm:
            description:
            - "NTP authentication algorithm: aes128cmac or md5."
            - Available in ND 4.3.1 or later.
            type: str
            default: 'aes128cmac'
            choices: [ aes128cmac, md5 ]
          ntp_auth_enable:
            description:
            - Enable NTP authentication.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          ntp_auth_key:
            description:
            - Secret NTP authentication key.
            - The input must contain 1 to 32 characters for O(config.management.ntp_auth_key_type=7),
              or 1 to 128 characters for O(config.management.ntp_auth_key_type=6), with no whitespace.
            - Available in ND 4.3.1 or later.
            type: str
          ntp_auth_key_id:
            description:
            - NTP authentication key identifier (1 to 65535).
            - Available in ND 4.3.1 or later.
            type: int
            default: 1
          ntp_auth_key_type:
            description:
            - "NTP authentication key type: 6 or 7."
            - Available in ND 4.3.1 or later.
            type: str
            default: '7'
            choices: [ "6", "7" ]
          pim_auth_keychain_name:
            description:
            - PIM authentication keychain name.
            - Available in ND 4.3.1 or later.
            type: str
          pim_auth_use_keychain:
            description:
            - Use a PIM authentication keychain.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          pim_keys:
            description:
            - PIM keychain entries.
            - Available in ND 4.3.1 or later.
            type: list
            elements: dict
            suboptions:
              key_id:
                description:
                - Key identifier (0 to 65535).
                - Available in ND 4.3.1 or later.
                type: int
                required: true
              key_type:
                description:
                - "Key type: 6 or 7."
                - Available in ND 4.3.1 or later.
                type: str
                default: "7"
                choices: [ "6", "7" ]
              key_string:
                description:
                - Secret key material.
                - Available in ND 4.3.1 or later.
                - Must be 1 to 255 non-whitespace characters.
                type: str
                required: true
              crypto_algorithm:
                description:
                - Cryptographic algorithm.
                - Available in ND 4.3.1 or later.
                type: str
                choices: [ 3des, aes, hmac-sha-1, hmac-sha-256, hmac-sha-384, hmac-sha-512, md5 ]
              accept_lifetime_start:
                description:
                - Accept lifetime start time in HH:MM:SS format.
                - Available in ND 4.3.1 or later.
                type: str
              accept_lifetime_start_date:
                description:
                - Accept lifetime start date in MMM DD YYYY format.
                - Available in ND 4.3.1 or later.
                type: str
              accept_lifetime_end_mode:
                description:
                - Accept lifetime end mode.
                - Available in ND 4.3.1 or later.
                type: str
                choices: [ duration, infinite, endTime ]
              accept_lifetime_duration:
                description:
                - Accept lifetime duration in seconds (1 to 2147483646).
                - Available in ND 4.3.1 or later.
                type: int
              accept_lifetime_end:
                description:
                - Accept lifetime end time in HH:MM:SS format.
                - Available in ND 4.3.1 or later.
                type: str
              accept_lifetime_end_date:
                description:
                - Accept lifetime end date in MMM DD YYYY format.
                - Available in ND 4.3.1 or later.
                type: str
              accept_lifetime_local:
                description:
                - Interpret accept lifetime in local time.
                - Available in ND 4.3.1 or later.
                type: bool
                default: false
              send_lifetime_start:
                description:
                - Send lifetime start time in HH:MM:SS format.
                - Available in ND 4.3.1 or later.
                type: str
              send_lifetime_start_date:
                description:
                - Send lifetime start date in MMM DD YYYY format.
                - Available in ND 4.3.1 or later.
                type: str
              send_lifetime_end_mode:
                description:
                - Send lifetime end mode.
                - Available in ND 4.3.1 or later.
                type: str
                choices: [ duration, infinite, endTime ]
              send_lifetime_duration:
                description:
                - Send lifetime duration in seconds (1 to 2147483646).
                - Available in ND 4.3.1 or later.
                type: int
              send_lifetime_end:
                description:
                - Send lifetime end time in HH:MM:SS format.
                - Available in ND 4.3.1 or later.
                type: str
              send_lifetime_end_date:
                description:
                - Send lifetime end date in MMM DD YYYY format.
                - Available in ND 4.3.1 or later.
                type: str
              send_lifetime_local:
                description:
                - Interpret send lifetime in local time.
                - Available in ND 4.3.1 or later.
                type: bool
                default: false
          nxapi:
            description:
            - Enable NX-API over HTTPS.
            type: bool
            default: true
          nxapi_http:
            description:
            - Enable NX-API over HTTP.
            type: bool
            default: true
          nxapi_https_port:
            description:
            - HTTPS port for NX-API (1-65535).
            - Applies when O(config.management.nxapi) is enabled.
            type: int
            default: 443
          nxapi_http_port:
            description:
            - HTTP port for NX-API (1-65535).
            - Applies when O(config.management.nxapi_http) is enabled.
            type: int
            default: 80
          day0_bootstrap:
            description:
            - Automatic IP assignment for POAP.
            - Enables use of O(config.management.local_dhcp_server) and bootstrap subnet settings.
            type: bool
            default: false
          bootstrap_subnet_collection:
            description:
            - List of IPv4 or IPv6 subnets to be used for bootstrap.
            - Applies when O(config.management.day0_bootstrap) and O(config.management.local_dhcp_server) are enabled.
            - Within each entry, C(start_ip), C(end_ip), and C(default_gateway) must be valid addresses from the same IP family.
            - When O(state=merged), omitting this option preserves the existing collection.
            - When O(state=merged), providing this option replaces the entire collection with the supplied list.
            - Under O(state=merged), entries in this list are not merged item-by-item.
            - Under O(state=merged), removing one entry from the playbook removes it from the fabric, and setting an empty list clears the collection.
            - When O(state=replaced), this option is also treated as the exact desired collection.
            - When O(state=replaced), omitting this option resets the collection to its default empty value.
            type: list
            elements: dict
            default: []
            suboptions:
              start_ip:
                description:
                - Starting IP address of the bootstrap range.
                type: str
                required: true
              end_ip:
                description:
                - Ending IP address of the bootstrap range.
                type: str
                required: true
              default_gateway:
                description:
                - Default gateway for the bootstrap subnet.
                type: str
                required: true
              subnet_prefix:
                description:
                - Prefix length. Use C(8)-C(30) for IPv4 or C(64)-C(126) for IPv6.
                type: int
                required: true
          local_dhcp_server:
            description:
            - Automatic IP assignment for POAP from local DHCP server.
            - Applies only when O(config.management.day0_bootstrap) is enabled; its protocol is selected by
              O(config.management.dhcp_protocol_version).
            type: bool
            default: false
          dhcp_protocol_version:
            description:
            - IP protocol version for local DHCP server.
            - Applies when O(config.management.day0_bootstrap) and O(config.management.local_dhcp_server) are enabled.
            type: str
            default: dhcpv4
            choices: [ dhcpv4, dhcpv6 ]
          dhcp_start_address:
            description:
            - DHCP scope start address for switch POAP.
            - Applies to a local DHCP scope when O(config.management.day0_bootstrap) and
              O(config.management.local_dhcp_server) are enabled.
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - Use O(config.management.dhcp_protocol_version=dhcpv4) for IPv4 or O(config.management.dhcp_protocol_version=dhcpv6) for IPv6.
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          dhcp_end_address:
            description:
            - DHCP scope end address for switch POAP.
            - Applies to a local DHCP scope when O(config.management.day0_bootstrap) and
              O(config.management.local_dhcp_server) are enabled.
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - Use O(config.management.dhcp_protocol_version=dhcpv4) for IPv4 or O(config.management.dhcp_protocol_version=dhcpv6) for IPv6.
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          management_gateway:
            description:
            - Default gateway for management VRF on the switch.
            - Applies when O(config.management.day0_bootstrap) is enabled with a local or external DHCP server;
              keep the gateway and DHCP scope in the same subnet.
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - With local DHCP and an IPv6 gateway, select O(config.management.dhcp_protocol_version=dhcpv6).
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          management_ipv4_prefix:
            description:
            - Switch management IP subnet prefix for IPv4.
            - Applies when O(config.management.day0_bootstrap) uses local or external IPv4 DHCP; with a local server,
              select O(config.management.dhcp_protocol_version=dhcpv4).
            type: int
            default: 24
          management_ipv6_prefix:
            description:
            - Switch management IP subnet prefix for IPv6.
            - Applies when O(config.management.day0_bootstrap) uses IPv6 DHCP; with a local server,
              select O(config.management.dhcp_protocol_version=dhcpv6).
            type: int
            default: 64
          netflow_settings:
            description:
            - Netflow configuration settings.
            - Collection entries are effective when O(config.management.netflow_settings.netflow) is enabled.
            type: dict
            suboptions:
              netflow:
                description:
                - Enable netflow collection.
                - Exporters, records, and monitors in O(config.management.netflow_settings) configure collection
                  when this option is enabled.
                type: bool
                default: false
              netflow_exporter_collection:
                description:
                - List of netflow exporters.
                - Effective when O(config.management.netflow_settings.netflow) is enabled; monitors refer to exporter names.
                type: list
                elements: dict
                default: []
                suboptions:
                  exporter_name:
                    description:
                    - Name of the netflow exporter.
                    type: str
                    required: true
                  exporter_ip:
                    description:
                    - IP address of the netflow collector.
                    type: str
                    required: true
                  vrf:
                    description:
                    - VRF name for the exporter.
                    type: str
                    default: management
                  source_interface_name:
                    description:
                    - Source interface name.
                    type: str
                    required: true
                  udp_port:
                    description:
                    - UDP port for netflow export (1-65535).
                    type: int
              netflow_record_collection:
                description:
                - List of netflow records.
                - Effective when O(config.management.netflow_settings.netflow) is enabled; monitors refer to record names.
                type: list
                elements: dict
                default: []
                suboptions:
                  record_name:
                    description:
                    - Name of the netflow record.
                    type: str
                    required: true
                  record_template:
                    description:
                    - In ND 4.2.1, one of `netflowIpv4Record` or `netflowLayer2Record`.
                    - In ND 4.3.1 or later, a string value is accepted.
                    type: str
                    required: true
                  layer2_record:
                    description:
                    - Enable layer 2 record fields.
                    type: bool
                    default: false
              netflow_monitor_collection:
                description:
                - List of netflow monitors.
                - Effective when O(config.management.netflow_settings.netflow) is enabled. Each monitor names a record
                  from O(config.management.netflow_settings.netflow_record_collection) and one or two exporters from
                  O(config.management.netflow_settings.netflow_exporter_collection).
                type: list
                elements: dict
                default: []
                suboptions:
                  monitor_name:
                    description:
                    - Name of the netflow monitor.
                    type: str
                    required: true
                  record_name:
                    description:
                    - Associated record name.
                    - Refers to a record in O(config.management.netflow_settings.netflow_record_collection).
                    type: str
                    required: true
                  exporter1_name:
                    description:
                    - Primary exporter name.
                    - Refers to an exporter in O(config.management.netflow_settings.netflow_exporter_collection).
                    type: str
                    required: true
                  exporter2_name:
                    description:
                    - Secondary exporter name.
                    - When set, refers to a second exporter in O(config.management.netflow_settings.netflow_exporter_collection).
                    type: str
                    default: ""
          real_time_backup:
            description:
            - Backup hourly only if there is any config deployment since last backup.
            type: bool
            default: false
          scheduled_backup:
            description:
            - Enable backup at the specified time daily.
            - Uses O(config.management.scheduled_backup_time) for the daily schedule.
            type: bool
            default: false
          scheduled_backup_time:
            description:
            - Time (UTC) in 24-hour C(HH:MM) format to take a daily backup if enabled (C(00:00) to C(23:59)).
            - Applies when O(config.management.scheduled_backup) is enabled.
            type: str
          leaf_tor_id_range:
            description:
            - Use specific vPC/Port-channel ID range for leaf-tor pairings.
            - When enabled, O(config.management.leaf_tor_vpc_port_channel_id_range) supplies the range.
            type: bool
            default: false
          leaf_tor_vpc_port_channel_id_range:
            description:
            - vPC/Port-channel ID range (minimum 1, maximum 4096), used for auto-allocating
              vPC/Port-Channel IDs for leaf-tor pairings.
            - Applies when O(config.management.leaf_tor_id_range) is enabled.
            type: str
            default: "1-499"
          allow_vlan_on_leaf_tor_pairing:
            description:
            - Set trunk allowed VLAN to none or all for leaf-tor pairing port-channels.
            type: str
            default: none
            choices: [ none, all ]
          ntp_server_collection:
            description:
            - List of NTP server IPv4/IPv6 addresses and/or hostnames.
            type: list
            elements: str
            default: []
          ntp_server_vrf_collection:
            description:
            - NTP Server VRFs. One VRF for all NTP servers or a list of VRFs, one per NTP server.
            - Corresponds to O(config.management.ntp_server_collection).
            type: list
            elements: str
            default: []
          dns_collection:
            description:
            - List of IPv4 and IPv6 DNS addresses.
            type: list
            elements: str
            default: []
          dns_vrf_collection:
            description:
            - DNS Server VRFs. One VRF for all DNS servers or a list of VRFs, one per DNS server.
            - Corresponds to O(config.management.dns_collection).
            type: list
            elements: str
            default: []
          syslog_server_collection:
            description:
            - List of syslog server IPv4/IPv6 addresses and/or hostnames.
            type: list
            elements: str
            default: []
          syslog_server_vrf_collection:
            description:
            - Syslog Server VRFs. One VRF for all syslog servers or a list of VRFs, one per syslog server.
            - Corresponds to O(config.management.syslog_server_collection).
            type: list
            elements: str
            default: []
          syslog_severity_collection:
            description:
            - List of syslog severity values, one per syslog server.
            - Corresponds to O(config.management.syslog_server_collection).
            type: list
            elements: int
            default: []
          banner:
            description:
            - Message of the Day (motd) banner. Delimiter char (very first char is delimiter char)
              followed by message ending with delimiter.
            type: str
            default: ""
          extra_config_leaf:
            description:
            - Additional CLIs added after interface configurations for all switches with a VTEP
              unless they have some spine role.
            type: str
            default: ""
          extra_config_spine:
            description:
            - Additional CLIs added after interface configurations for all switches with some spine role.
            type: str
            default: ""
          extra_config_tor:
            description:
            - Additional CLIs added after interface configurations for all ToRs.
            type: str
            default: ""
          extra_config_intra_fabric_links:
            description:
            - Additional CLIs for all intra-fabric links.
            type: str
            default: ""
          extra_config_aaa:
            description:
            - AAA configurations.
            type: str
            default: ""
          extra_config_nxos_bootstrap:
            description:
            - Additional CLIs required during device bootup/login e.g. AAA/Radius.
            - Applied to device startup configuration when O(config.management.day0_bootstrap) is enabled.
            type: str
            default: ""
          aaa:
            description:
            - Include AAA configs from Manageability tab during device bootup.
            - Applies to startup configuration when O(config.management.day0_bootstrap) is enabled.
            type: bool
            default: false
          pre_interface_config_leaf:
            description:
            - Additional CLIs added before interface configurations for all switches with a VTEP
              unless they have some spine role.
            type: str
            default: ""
          pre_interface_config_spine:
            description:
            - Additional CLIs added before interface configurations for all switches with some spine role.
            type: str
            default: ""
          pre_interface_config_tor:
            description:
            - Additional CLIs added before interface configurations for all ToRs.
            type: str
            default: ""
          greenfield_debug_flag:
            description:
            - Allow switch configuration to be cleared without a reload when preserveConfig is set to false.
            type: str
            default: disable
            choices: [ enable, disable ]
          interface_statistics_load_interval:
            description:
            - Interface statistics load interval in seconds.
            - Relevant when O(config.management.real_time_interface_statistics_collection) is enabled.
            type: int
            default: 10
          nve_hold_down_timer:
            description:
            - NVE source interface hold-down time in seconds.
            type: int
            default: 180
          next_generation_oam:
            description:
            - Enable the Next Generation (NG) OAM feature for all switches in the fabric
              to aid in troubleshooting VXLAN EVPN fabrics.
            - Not supported when O(config.management.underlay_ipv6) is enabled.
            type: bool
            default: true
          ngoam_south_bound_loop_detect:
            description:
            - Enable the Next Generation (NG) OAM southbound loop detection.
            - Applies when O(config.management.next_generation_oam) is enabled.
            type: bool
            default: false
          ngoam_south_bound_loop_detect_probe_interval:
            description:
            - Next Generation (NG) OAM southbound loop detection probe interval in seconds.
            - Applies when O(config.management.ngoam_south_bound_loop_detect) is enabled.
            type: int
            default: 300
          ngoam_south_bound_loop_detect_recovery_interval:
            description:
            - Next Generation (NG) OAM southbound loop detection recovery interval in seconds.
            - Applies when O(config.management.ngoam_south_bound_loop_detect) is enabled.
            type: int
            default: 600
          strict_config_compliance_mode:
            description:
            - Enable bi-directional compliance checks to flag additional configs in the running
              config that are not in the intent/expected config.
            type: bool
            default: false
          advanced_ssh_option:
            description:
            - Enable AAA IP Authorization. Enable only when IP Authorization is enabled
              in the AAA Server.
            type: bool
            default: false
          copp_policy:
            description:
            - Fabric wide CoPP policy. Customized CoPP policy should be provided when C(manual) is selected.
            type: str
            default: strict
            choices: [ dense, lenient, moderate, strict, manual ]
          power_redundancy_mode:
            description:
            - Default power supply mode for NX-OS switches.
            type: str
            default: redundant
            choices: [ redundant, combined, inputSrcRedundant ]
          heartbeat_interval:
            description:
            - XConnect heartbeat interval for periodic link status checks.
            type: int
            default: 190
          snmp_trap:
            description:
            - Configure ND as a receiver for SNMP traps.
            type: bool
            default: true
          cdp:
            description:
            - Enable CDP on management interface.
            type: bool
            default: false
          real_time_interface_statistics_collection:
            description:
            - Enable real time interface statistics collection. Valid for NX-OS only.
            type: bool
            default: false
          tcam_allocation:
            description:
            - TCAM commands are automatically generated for VxLAN and vPC Fabric Peering when enabled.
            type: bool
            default: true
          allow_smart_switch_onboarding:
            description:
            - Enable onboarding of smart switches to Hypershield for firewall service.
            type: bool
            default: false
          default_queuing_policy:
            description:
            - Enable default queuing policies.
            type: bool
            default: false
          default_queuing_policy_cloudscale:
            description:
            - Queuing policy for all 92xx, -EX, -FX, -FX2, -FX3, -GX series switches in the fabric.
            - Applies when O(config.management.default_queuing_policy) is enabled.
            type: str
            default: queuing_policy_default_8q_cloudscale
          default_queuing_policy_r_series:
            description:
            - Queueing policy for all Nexus R-series switches.
            - Applies when O(config.management.default_queuing_policy) is enabled.
            type: str
            default: queuing_policy_default_r_series
          default_queuing_policy_other:
            description:
            - Queuing policy for all other switches in the fabric.
            - Applies when O(config.management.default_queuing_policy) is enabled.
            type: str
            default: queuing_policy_default_other
          aiml_qos_policy:
            description:
            - Queuing policy based on predominant fabric link speed.
              C(User-defined) allows for custom configuration.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: str
            default: 400G
            choices: [ 800G, 400G, 100G, 25G, User-defined ]
          roce_v2:
            description:
            - DSCP for RDMA traffic. Numeric (0-63) with ranges/comma, or named values
              (af11, af12, af13, af21, af22, af23, af31, af32, af33, af41, af42, af43,
              cs1, cs2, cs3, cs4, cs5, cs6, cs7, default, ef).
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: str
          cnp:
            description:
            - DSCP value for Congestion Notification. Numeric (0-63) with ranges/comma, or named values
              (af11, af12, af13, af21, af22, af23, af31, af32, af33, af41, af42, af43,
              cs1, cs2, cs3, cs4, cs5, cs6, cs7, default, ef).
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: str
            default: "48"
          wred_min:
            description:
            - WRED minimum threshold in kbytes.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: int
            default: 950
          wred_max:
            description:
            - WRED maximum threshold in kbytes.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: int
            default: 3000
          wred_drop_probability:
            description:
            - WRED drop probability percentage.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: int
            default: 7
          wred_weight:
            description:
            - Influences how quickly WRED reacts to queue depth changes.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: int
            default: 0
          bandwidth_remaining:
            description:
            - Percentage of remaining bandwidth allocated to AI traffic queues.
            - Relevant to AI QoS, which is always enabled for this fabric type.
            type: int
            default: 50
          dlb:
            description:
            - Enables fabric-level Dynamic Load Balancing (DLB) configuration.
              Inter-Switch-Links (ISL) will be configured as DLB interfaces.
            type: bool
            default: false
          dlb_mode:
            description:
            - Select system-wide flowlet, per-packet (packet spraying) or policy driven mixed mode.
              Mixed mode is supported on Silicon One (S1) platform only.
            - Applies when O(config.management.dlb) is enabled.
            type: str
            default: flowlet
            choices: [ flowlet, per-packet, policy-driven-flowlet, policy-driven-per-packet, policy-driven-mixed-mode ]
          dlb_mixed_mode_default:
            description:
            - Default load balancing mode for policy driven mixed mode DLB.
            - Applies when O(config.management.dlb) is enabled and
              O(config.management.dlb_mode=policy-driven-mixed-mode).
            type: str
            default: ecmp
            choices: [ ecmp, flowlet, per-packet ]
          flowlet_aging:
            description:
            - Flowlet aging timer in microseconds. Valid range depends on platform.
              Cloud Scale (CS) 1-2000000 (default 500), Silicon One (S1) 1-1024 (default 256).
            - Relevant to flowlet DLB modes when O(config.management.dlb) is enabled.
            type: int
          flowlet_dscp:
            description:
            - DSCP values for flowlet load balancing. Numeric (0-63) with ranges/comma, or named values
              (af11, af12, af13, af21, af22, af23, af31, af32, af33, af41, af42, af43,
              cs1, cs2, cs3, cs4, cs5, cs6, cs7, default, ef).
            - Relevant to flowlet DLB modes when O(config.management.dlb) is enabled.
            type: str
            default: ""
          per_packet_dscp:
            description:
            - DSCP values for per-packet load balancing. Numeric (0-63) with ranges/comma, or named values
              (af11, af12, af13, af21, af22, af23, af31, af32, af33, af41, af42, af43,
              cs1, cs2, cs3, cs4, cs5, cs6, cs7, default, ef).
            - Relevant to per-packet DLB modes when O(config.management.dlb) is enabled.
            type: str
            default: ""
          ai_load_sharing:
            description:
            - Enable IP load sharing using source and destination address for AI workloads.
            type: bool
            default: false
          priority_flow_control_watch_interval:
            description:
            - Acceptable values from 101 to 1000 (milliseconds).
              Leave blank for system default (100ms).
            type: int
          ptp:
            description:
            - Enable Precision Time Protocol (PTP).
            type: bool
            default: false
          ptp_loopback_id:
            description:
            - Precision Time Protocol source loopback ID.
            - Applies when O(config.management.ptp) is enabled.
            type: int
            default: 0
          ptp_domain_id:
            description:
            - Multiple independent PTP clocking subdomains on a single network.
            - Applies when O(config.management.ptp) is enabled.
            type: int
            default: 0
          private_vlan:
            description:
            - Enable PVLAN on switches except spines and super spines.
            type: bool
            default: false
          default_private_vlan_secondary_network_template:
            description:
            - Default PVLAN secondary network template.
            - Applies when O(config.management.private_vlan) is enabled.
            type: str
            default: Pvlan_Secondary_Network
          macsec:
            description:
            - Enable MACsec in the fabric. MACsec fabric parameters are used for configuring
              MACsec on a fabric link if MACsec is enabled on the link.
            type: bool
            default: false
          macsec_cipher_suite:
            description:
            - Configure MACsec cipher suite.
            - Applies when O(config.management.macsec) is enabled.
            type: str
            default: GCM-AES-XPN-256
            choices: [ GCM-AES-128, GCM-AES-256, GCM-AES-XPN-128, GCM-AES-XPN-256 ]
          macsec_key_string:
            description:
            - MACsec primary key string. Cisco Type 7 encrypted octet string.
            - Applies when O(config.management.macsec) is enabled.
            type: str
          macsec_algorithm:
            description:
            - MACsec primary cryptographic algorithm. AES_128_CMAC or AES_256_CMAC.
            - Applies when O(config.management.macsec) is enabled.
            type: str
            default: AES_128_CMAC
            choices: [ AES_128_CMAC, AES_256_CMAC ]
          macsec_fallback_key_string:
            description:
            - MACsec fallback key string. Cisco Type 7 encrypted octet string.
            - Applies when O(config.management.macsec) is enabled; paired with
              O(config.management.macsec_fallback_algorithm).
            type: str
          macsec_fallback_algorithm:
            description:
            - MACsec fallback cryptographic algorithm. AES_128_CMAC or AES_256_CMAC.
            - Applies when O(config.management.macsec_fallback_key_string) is configured.
            type: str
            default: AES_128_CMAC
            choices: [ AES_128_CMAC, AES_256_CMAC ]
          macsec_report_timer:
            description:
            - MACsec operational status periodic report timer in minutes.
            - Applies when O(config.management.macsec) is enabled.
            type: int
            default: 5
          enable_dpu_pinning:
            description:
            - Enable pinning of VRFs and networks to specific DPUs on smart switches.
            type: bool
            default: false
          connectivity_domain_name:
            description:
            - Domain name to connect to Hypershield.
            - Relevant when O(config.management.allow_smart_switch_onboarding) is enabled.
            type: str
          hypershield_connectivity_source_intf:
            description:
            - Loopback interface on smart switch for communication with Hypershield.
            - Relevant when O(config.management.allow_smart_switch_onboarding) is enabled.
            type: str
          # Hypershield
          allow_smart_switch_ha:
            description:
            - Enable smart-switch high availability.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          auto_smart_switch_vpc_pair_ha:
            description:
            - Automatically configure HA for smart-switch vPC pairs.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          enable_secure_default_vrf:
            description:
            - Redirect default VRF traffic to a DPU for inspection.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          hypershield_ha_peer_link_subnet:
            description:
            - IPv4 subnet pool for HA peer-link connectivity.
            - Available in ND 4.3.1 or later.
            type: str
            default: '10.12.0.0/22'
          hypershield_ha_peer_link_subnet_granularity:
            description:
            - Subnet prefix size for HA peer-link allocations.
            - Available in ND 4.3.1 or later.
            type: str
            default: '/30'
            choices: [ "/30", "/31" ]
          hypershield_ha_source_intf:
            description:
            - Loopback interface used as the HA source (3 to 40 characters).
            - Available in ND 4.3.1 or later.
            type: str
            default: 'loopback1023'
          hypershield_ha_source_subnet:
            description:
            - IPv4 subnet pool for the HA source loopback.
            - Available in ND 4.3.1 or later.
            type: str
            default: '10.11.0.0/23'
          hypershield_ha_vlan:
            description:
            - VLAN used for smart-switch HA communication (2 to 4094).
            - Available in ND 4.3.1 or later.
            type: int
            default: 3601
          use_hypershield_source_loopback_for_ha:
            description:
            - Reuse the Hypershield source loopback for HA.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
      telemetry_settings:
        description:
        - Telemetry configuration settings.
        type: dict
        suboptions:

          flow_collection:
            description:
            - Flow collection settings.
            - Traffic analytics controls within this block apply when flow collection is active.
            type: dict
            suboptions:
              traffic_analytics:
                description:
                - Traffic analytics state.
                type: str
                choices:
                - compatibility
                - disabled
                - enabled
                default: disabled
              traffic_analytics_scope:
                description:
                - Traffic analytics scope.
                - Relevant when O(config.telemetry_settings.flow_collection.traffic_analytics) is not C(disabled).
                type: str
                choices:
                - interFabric
                - interFabricAndExternal
                - intraFabric
                default: intraFabric
              udp_categorization:
                description:
                - UDP categorization.
                - Relevant when O(config.telemetry_settings.flow_collection.traffic_analytics) is not C(disabled).
                type: str
                choices:
                - disabled
                - enabled
                default: disabled
          microburst:
            description:
            - Microburst detection settings.
            type: dict
            suboptions:
              microburst:
                description:
                - Enable microburst detection.
                type: bool
                default: false
              sensitivity:
                description:
                - Microburst sensitivity level.
                - Applies when O(config.telemetry_settings.microburst.microburst) is enabled.
                type: str
                choices:
                - high
                - low
                - medium
                default: low
          analysis_settings:
            description:
            - Telemetry analysis settings.
            type: dict
            suboptions:
              is_enabled:
                description:
                - Enable telemetry analysis.
                type: bool
                default: false
          nas:
            description:
            - NAS telemetry configuration.
            type: dict
            suboptions:
              server:
                description:
                - Name of the configured NAS server for flow collection.
                type: str
                default: ""
              export_settings:
                description:
                - NAS export settings.
                - Used when O(config.telemetry_settings.nas.server) names a configured NAS server.
                type: dict
                suboptions:
                  export_type:
                    description:
                    - Export type.
                    - Applies when O(config.telemetry_settings.nas.server) is configured.
                    type: str
                    choices:
                    - base
                    - full
                    default: full
                  export_format:
                    description:
                    - Export format.
                    - Applies when O(config.telemetry_settings.nas.server) is configured.
                    type: str
                    choices:
                    - json
                    default: json
      external_streaming_settings:
        description:
        - External streaming settings.
        type: dict
        suboptions:
          email:
            description:
            - Email streaming configuration.
            type: list
            elements: dict
            default: []
          message_bus:
            description:
            - Message bus configuration.
            type: list
            elements: dict
            default: []
          syslog:
            description:
            - Syslog streaming configuration.
            type: dict
          webhooks:
            description:
            - Webhook configuration.
            type: list
            elements: dict
            default: []
  state:
    description:
    - The desired state of the fabric resources on the Cisco Nexus Dashboard.
    - Use O(state=merged) to create new fabrics and update existing ones as defined in the configuration.
      Resources on ND that are not specified in the configuration will be left unchanged.
    - Use O(state=replaced) to replace the supported configuration of each fabric specified in O(config).
      Omitted settings revert to their documented defaults except for dynamic or controller-owned settings identified
      by the module for preservation; those settings retain their existing values. Explicitly supplied values take precedence.
    - See O(config.management.bgp_asn_range) for option-specific preservation behavior.
    - Use O(state=overridden) to apply the same per-fabric replacement behavior and enforce O(config) as the complete
      inventory for this fabric type. Existing fabrics of this type that are absent from O(config) are deleted.
      Use with extra caution.
    - Use O(state=deleted) to remove the fabrics specified in the configuration from the Cisco Nexus Dashboard.
    - Use O(state=gathered) to read AI/ML eBGP VXLAN fabric configurations from Nexus Dashboard without making changes.
      Omit O(config) to gather all AI/ML eBGP VXLAN fabrics, or provide O(config) to return matching fabrics.
      The result is returned under C(gathered) in a format that can be reused as O(config).
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
  config_actions:
    description:
    - Controls save and deploy behavior after fabric configuration is updated.
    - Save writes pending configuration to the controller.
    - Deploy pushes the saved configuration to switches.
    - Omitting O(config_actions), or leaving both actions disabled, stages changes only; it does not save or deploy them.
    - Must not enable O(config_actions.save) or O(config_actions.deploy) when O(state=gathered).
    - Skipped automatically when O(state=deleted) or when no changes are made.
    type: dict
    suboptions:
      save:
        description:
        - Whether to save fabric configuration after changes.
        type: bool
        default: false
      deploy:
        description:
        - Whether to deploy fabric configuration to switches after saving.
        - Requires O(config_actions.save=true) when enabled.
        type: bool
        default: false
      type:
        description:
        - Scope of the deploy operation.
        - C(switch) deploys only to affected switches.
        - C(global) deploys to all switches in the fabric.
        type: str
        default: switch
        choices: [ switch, global ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.2.0 or higher.
- Only AI/ML eBGP VXLAN fabric type (C(aimlVxlanEbgp)) is supported by this module.
- After creating the fabric, use a separate O(state=merged) task with the same O(config.fabric_name)
  to apply O(config.telemetry_settings) and O(config.external_streaming_settings).
- Keep C(ansible_persistent_log_messages) disabled for these settings merges to protect credentials carried forward in the fabric update.
- With O(state=replaced) or O(state=overridden), omitted settings revert to their documented defaults except for identified
  dynamic or controller-owned values, which are preserved from an existing fabric.
- When O(config.management.bgp_asn) is supplied, O(config.management.site_id) defaults to that ASN if omitted.
- The default O(config.management.vpc_peer_keep_alive_option) for eBGP fabrics is C(management), unlike iBGP fabrics.
"""

EXAMPLES = r"""
# Omitting config_actions stages changes without saving or deploying them.
- name: Create an AI/ML eBGP VXLAN fabric using state merged (with auto ASN allocation)
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: merged
    config:
      - fabric_name: my_ai_ebgp_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65001"
          bgp_asn_auto_allocation: true
          bgp_asn_range: "65000-65535"
          bgp_as_mode: multiAS
          target_subnet_mask: 30
          anycast_gateway_mac: "2020.0000.00aa"
          performance_monitoring: false
          replication_mode: multicast
          multicast_group_subnet: "239.1.1.0/25"
          auto_generate_multicast_group_address: false
          underlay_multicast_group_address_limit: 128
          tenant_routed_multicast: false
          rendezvous_point_count: 2
          rendezvous_point_loopback_id: 254
          vpc_peer_link_vlan: "3600"
          vpc_peer_link_enable_native_vlan: false
          vpc_peer_keep_alive_option: management
          vpc_auto_recovery_timer: 360
          vpc_delay_restore_timer: 150
          vpc_peer_link_port_channel_id: "500"
          advertise_physical_ip: false
          vpc_domain_id_range: "1-1000"
          bgp_loopback_id: 0
          nve_loopback_id: 1
          vrf_template: Default_VRF_Universal
          network_template: Default_Network_Universal
          vrf_extension_template: Default_VRF_Extension_Universal
          network_extension_template: Default_Network_Extension_Universal
          l3_vni_no_vlan_default_option: false
          fabric_mtu: 9216
          l2_host_interface_mtu: 9216
          tenant_dhcp: true
          nxapi: false
          nxapi_https_port: 443
          nxapi_http: false
          nxapi_http_port: 80
          snmp_trap: true
          anycast_border_gateway_advertise_physical_ip: false
          greenfield_debug_flag: disable
          tcam_allocation: true
          real_time_interface_statistics_collection: false
          interface_statistics_load_interval: 10
          bgp_loopback_ip_range: "10.2.0.0/22"
          nve_loopback_ip_range: "10.3.0.0/22"
          anycast_rendezvous_point_ip_range: "10.254.254.0/24"
          intra_fabric_subnet_range: "10.4.0.0/16"
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          network_vlan_range: "2300-2999"
          vrf_vlan_range: "2000-2299"
          sub_interface_dot1q_range: "2-511"
          vrf_lite_auto_config: manual
          vrf_lite_subnet_range: "10.33.0.0/16"
          vrf_lite_subnet_target_mask: 30
          auto_unique_vrf_lite_ip_prefix: false
          per_vrf_loopback_auto_provision: true
          per_vrf_loopback_ip_range: "10.5.0.0/22"
          banner: ""
          day0_bootstrap: false
          local_dhcp_server: false
          dhcp_protocol_version: dhcpv4
          management_ipv4_prefix: 24
  register: result

- name: Create an AI/ML eBGP VXLAN fabric with a static BGP ASN
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: merged
    config:
      - fabric_name: my_ai_ebgp_fabric_static
        management:
          bgp_asn: "65001"
          bgp_asn_auto_allocation: false
          site_id: "65001"
          bgp_as_mode: multiAS
          target_subnet_mask: 30
          anycast_gateway_mac: "2020.0000.00aa"
          replication_mode: multicast
          multicast_group_subnet: "239.1.1.0/25"
          bgp_loopback_ip_range: "10.2.0.0/22"
          nve_loopback_ip_range: "10.3.0.0/22"
          anycast_rendezvous_point_ip_range: "10.254.254.0/24"
          intra_fabric_subnet_range: "10.4.0.0/16"
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          network_vlan_range: "2300-2999"
          vrf_vlan_range: "2000-2299"
  register: result

- name: Update specific fields on an existing AI/ML eBGP fabric using state merged (partial update)
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: merged
    config:
      - fabric_name: my_ai_ebgp_fabric
        management:
          bgp_asn_range: "65100-65199"
          anycast_gateway_mac: "2020.0000.00bb"
          performance_monitoring: true
  register: result

- name: Create or fully replace an AI/ML eBGP VXLAN fabric using state replaced
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: replaced
    config:
      - fabric_name: my_ai_ebgp_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65004"
          bgp_asn_auto_allocation: false
          site_id: "65004"
          bgp_as_mode: multiAS
          target_subnet_mask: 30
          anycast_gateway_mac: "2020.0000.00dd"
          performance_monitoring: true
          replication_mode: multicast
          multicast_group_subnet: "239.1.3.0/25"
          rendezvous_point_count: 4
          rendezvous_point_loopback_id: 253
          vpc_peer_link_vlan: "3700"
          vpc_peer_keep_alive_option: management
          vpc_auto_recovery_timer: 300
          vpc_delay_restore_timer: 120
          vpc_peer_link_port_channel_id: "600"
          advertise_physical_ip: true
          vpc_domain_id_range: "1-800"
          fabric_mtu: 9000
          l2_host_interface_mtu: 9000
          tenant_dhcp: false
          snmp_trap: false
          anycast_border_gateway_advertise_physical_ip: true
          greenfield_debug_flag: disable
          tcam_allocation: false
          real_time_interface_statistics_collection: true
          interface_statistics_load_interval: 30
          bgp_loopback_ip_range: "10.22.0.0/22"
          nve_loopback_ip_range: "10.23.0.0/22"
          anycast_rendezvous_point_ip_range: "10.254.252.0/24"
          intra_fabric_subnet_range: "10.24.0.0/16"
          l2_vni_range: "40000-59000"
          l3_vni_range: "60000-69000"
          network_vlan_range: "2400-3099"
          vrf_vlan_range: "2100-2399"
          banner: "^ Managed by Ansible ^"
  register: result

- name: Replace fabric with only required fields
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: replaced
    config:
      - fabric_name: my_ai_ebgp_fabric
        management:
          bgp_asn: "65004"
          bgp_asn_auto_allocation: false
          site_id: "65004"
          banner: "^ Managed by Ansible ^"
  register: result

- name: Enforce exact fabric inventory using state overridden (deletes unlisted fabrics)
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: overridden
    config:
      - fabric_name: fabric_east
        location:
          latitude: 40.7128
          longitude: -74.0060
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65010"
          bgp_asn_auto_allocation: false
          site_id: "65010"
          bgp_as_mode: multiAS
          target_subnet_mask: 30
          anycast_gateway_mac: "2020.0000.0010"
          replication_mode: multicast
          multicast_group_subnet: "239.1.10.0/25"
          bgp_loopback_ip_range: "10.10.0.0/22"
          nve_loopback_ip_range: "10.11.0.0/22"
          anycast_rendezvous_point_ip_range: "10.254.10.0/24"
          intra_fabric_subnet_range: "10.12.0.0/16"
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          network_vlan_range: "2300-2999"
          vrf_vlan_range: "2000-2299"
      - fabric_name: fabric_west
        location:
          latitude: 34.0522
          longitude: -118.2437
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65020"
          bgp_asn_auto_allocation: false
          site_id: "65020"
          bgp_as_mode: multiAS
          target_subnet_mask: 30
          anycast_gateway_mac: "2020.0000.0020"
          replication_mode: multicast
          multicast_group_subnet: "239.1.20.0/25"
          bgp_loopback_ip_range: "10.20.0.0/22"
          nve_loopback_ip_range: "10.21.0.0/22"
          anycast_rendezvous_point_ip_range: "10.254.20.0/24"
          intra_fabric_subnet_range: "10.22.0.0/16"
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          network_vlan_range: "2300-2999"
          vrf_vlan_range: "2000-2299"
  register: result

- name: Save and deploy AI/ML eBGP VXLAN fabric configuration after changes
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: merged
    config:
      - fabric_name: my_ai_ebgp_fabric
        management:
          bgp_asn: "65001"
          fabric_mtu: 9216
    config_actions:
      save: true
      deploy: true
      type: switch
  register: result

- name: Delete a specific AI/ML eBGP fabric using state deleted
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: deleted
    config:
      - fabric_name: my_ai_ebgp_fabric
  register: result

- name: Delete multiple AI/ML eBGP fabrics in a single task
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: deleted
    config:
      - fabric_name: fabric_east
      - fabric_name: fabric_west
      - fabric_name: fabric_old
  register: result

- name: Gather all AI/ML eBGP VXLAN fabrics
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: gathered
  register: result

- name: Gather selected AI/ML eBGP VXLAN fabrics
  cisco.nd.nd_manage_fabric_ai_ebgp_vxlan:
    state: gathered
    config:
      - fabric_name: ai_fabric_east
      - license_tier: premier
        security_domain: production
        telemetry_collection: true
  register: filtered_result
"""

RETURN = r"""
msg:
    description: A human-readable error message, present only when the module fails.
    type: str
    returned: on failure
    sample: "Module execution failed: fabric validation failed"
changed:
    description: Whether the module made any changes.
    type: bool
    returned: always
    sample: true
before:
    description:
    - Normalized, supported AI/ML eBGP VXLAN fabric configuration before changes.
    - Unsupported controller-only properties are omitted.
    type: list
    returned: always
    sample: [{"fabric_name": "ai_ebgp_fabric", "management": {"bgp_asn": "65001"}}]
after:
    description:
    - Normalized, supported AI/ML eBGP VXLAN fabric configuration after changes.
    - Unsupported controller-only properties are omitted.
    type: list
    returned: always
    sample: [{"fabric_name": "ai_ebgp_fabric", "management": {"bgp_asn": "65002"}}]
gathered:
    description:
    - AI/ML eBGP VXLAN fabric configurations matching the supplied O(config) filters.
    - Returned in reusable Ansible configuration format.
    type: list
    elements: dict
    returned: when O(state=gathered)
diff:
    description: Configuration differences between before and after states.
    type: list
    returned: when O(state) is not V(gathered)
    sample: [{"fabric_name": "ai_ebgp_fabric", "management": {"bgp_asn": "65002"}}]
proposed:
    description: Proposed configuration sent to the module.
    type: list
    returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
    sample: [{"fabric_name": "ai_ebgp_fabric", "management": {"bgp_asn": "65002"}}]
output_level:
    description: The output level set for the module.
    type: str
    returned: always
    sample: normal
logs:
    description: Debug log messages from module execution.
    type: list
    returned: debug output_level
    sample: ["Starting state machine for merged state"]
api_paths:
    description: API endpoint paths used during operations.
    type: list
    returned: verbosity >= 2 (-vv)
    sample: ["/api/v1/manage/fabrics/ai_ebgp_fabric"]
api_verbs:
    description: HTTP methods used during operations.
    type: list
    returned: verbosity >= 2 (-vv)
    sample: ["PUT"]
api_response:
    description: Full API responses from the controller.
    type: list
    returned: verbosity >= 3 (-vvv)
    sample: [{"RETURN_CODE": 200, "MESSAGE": "Success"}]
api_result:
    description: Operation results from the controller.
    type: list
    returned: verbosity >= 3 (-vvv)
    sample: [{"success": true, "changed": true}]
api_diff:
    description: API-level differences for each operation.
    type: list
    returned: verbosity >= 3 (-vvv)
api_metadata:
    description: Operation metadata with sequence and identifiers.
    type: list
    returned: verbosity >= 3 (-vvv)
api_payload:
    description: Request payloads sent to the API.
    type: list
    returned: verbosity >= 3 (-vvv)
"""

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.module_args import FabricAnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_ai_ebgp_vxlan import FabricAiEbgpVxlanModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_ai_ebgp_vxlan import ManageAiEbgpVxlanFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import FABRIC_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import get_raw_module_args


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(FabricAiEbgpVxlanModel.get_argument_spec(include_defaults=True))

    module = FabricAnsibleModule(
        argument_spec=argument_spec,
        sparse_config_spec=FabricAiEbgpVxlanModel.get_argument_spec()["config"],
        supports_check_mode=True,
        required_if=FabricAiEbgpVxlanModel.get_required_if(),
    )

    require_pydantic(module)

    # Parse and validate config_actions BEFORE any state mutation so invalid
    # input fails deterministically on every run, including idempotent no-drift
    # runs, and never mutates ND before failing.
    state = module.params.get("state", "merged")
    try:
        config_actions = parse_config_actions(
            params=module.params,
            raw_args=get_raw_module_args(),
            policy=FABRIC_CONFIG_ACTIONS,
            state=state,
        )
    except ValueError as e:
        module.fail_json(msg=str(e))

    nd_state_machine = None
    try:
        # Initialize StateMachine
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=ManageAiEbgpVxlanFabricOrchestrator,
        )

        # Manage state
        nd_state_machine.manage_state()

        # Execute config save/deploy actions via the shared controller (only on real changes)
        if state != "deleted" and len(nd_state_machine.sent) > 0:
            fabric_names = []
            for item in nd_state_machine.sent:
                name = item.get_identifier_value()
                if name and name not in fabric_names:
                    fabric_names.append(name)
            if fabric_names:
                nd_state_machine.model_orchestrator.run_config_actions(
                    actions=config_actions,
                    fabric_names=fabric_names,
                    state=state,
                    check_mode=module.check_mode,
                )

        verbosity = module._verbosity if hasattr(module, "_verbosity") else 0
        module.exit_json(**nd_state_machine.output.format_with_verbosity(verbosity, nd_state_machine.results))

    except NDStateMachineError as e:
        verbosity = module._verbosity if hasattr(module, "_verbosity") else 0
        output = nd_state_machine.output.format_with_verbosity(verbosity, nd_state_machine.results) if nd_state_machine else {}
        module.fail_json(msg=str(e), **output)
    except Exception as e:
        verbosity = module._verbosity if hasattr(module, "_verbosity") else 0
        output = nd_state_machine.output.format_with_verbosity(verbosity, nd_state_machine.results) if nd_state_machine else {}
        module.fail_json(msg=f"Module execution failed: {str(e)}", **output)


if __name__ == "__main__":
    main()
