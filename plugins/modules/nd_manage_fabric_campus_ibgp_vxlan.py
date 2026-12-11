#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Matt Tarkington (@mtarking)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_manage_fabric_campus_ibgp_vxlan
version_added: "2.0.0"
short_description: Manage Campus iBGP VXLAN fabrics on Cisco Nexus Dashboard
description:
- Manage Campus iBGP VXLAN fabrics on Cisco Nexus Dashboard (ND).
- This module manages the C(vxlanCampus) Manage API fabric type.
- It supports creating, updating, replacing, deleting, and gathering Campus iBGP VXLAN fabrics.
author:
- Matt Tarkington (@mtarking)
options:
  config:
    description:
    - The list of VXLAN Campus fabrics to configure.
    - Omit for O(state=gathered). This module supports gather-all only;
      gathered filtering is not supported.
    type: list
    elements: dict
    suboptions:
      fabric_name:
        description:
        - The name of the fabric.
        - Only letters, numbers, underscores, and hyphens are allowed.
        - The O(config.fabric_name) must be defined when creating, updating or deleting a fabric.
        type: str
        required: true
      location:
        description:
        - The geographic location of the fabric.
        type: dict
        suboptions:
          latitude:
            description:
            - Latitude coordinate of the fabric location (-90 to 90).
            type: float
            required: true
          longitude:
            description:
            - Longitude coordinate of the fabric location (-180 to 180).
            type: float
            required: true
      license_tier:
        description:
        - License Tier value of a fabric.
        type: str
        default: essentials
        choices: [ essentials, advantage, premier ]
      alert_suspend:
        description:
        - Alert Suspend state configured on the fabric.
        type: str
        default: disabled
        choices: [ enabled, disabled ]
      telemetry_collection:
        description:
        - Enable telemetry collection for the fabric.
        type: bool
        default: false
      telemetry_collection_type:
        description:
        - Telemetry collection method.
        - Applies when O(config.telemetry_collection=true).
        type: str
        default: inBand
        choices: [ inBand, outOfBand ]
      telemetry_streaming_protocol:
        description:
        - Telemetry Streaming Protocol.
        - Applies when O(config.telemetry_collection=true).
        type: str
        default: ipv4
        choices: [ ipv4, ipv6 ]
      telemetry_source_interface:
        description:
        - Telemetry Source Interface (VLAN id or Loopback id) only valid if Telemetry Collection is set to inBand.
        - Applies when O(config.telemetry_collection=true) and O(config.telemetry_collection_type=inBand).
        type: str
        default: loopback0
      telemetry_source_vrf:
        description:
        - VRF over which telemetry is streamed, valid only if telemetry collection is set to inband.
        - Applies when O(config.telemetry_collection=true) and O(config.telemetry_collection_type=inBand).
        type: str
        default: default
      security_domain:
        description:
        - Security Domain associated with the fabric.
        type: str
        default: all
      management:
        description:
        - The Campus iBGP VXLAN management configuration for the fabric.
        type: dict
        suboptions:
          bgp_asn:
            description:
            - Autonomous system number 1-4294967295 | 1-65535[.0-65535].
            - Required when creating a fabric and when using O(state=replaced) or O(state=overridden).
            - May be omitted from a partial O(state=merged) update to an existing fabric.
            type: str
          target_subnet_mask:
            description:
            - Mask for underlay subnet IP range.
            type: int
            default: 30
          anycast_gateway_mac:
            description:
            - Shared anycast gateway MAC address.
            type: str
            default: "2020.0000.00aa"
          performance_monitoring:
            description:
            - Enable switch metrics via periodic SNMP polling.
            type: bool
            default: false
          replication_mode:
            description:
            - Replication Mode for BUM Traffic.
            - Multicast pool and rendezvous-point settings below apply when C(multicast) is selected.
            - Although the OpenAPI schema also declares C(ingress), ND 4.2.1 rejects that value for Campus fabrics.
            type: str
            default: multicast
            choices: [ multicast, ingress ]
          multicast_group_subnet:
            description:
            - IPv4 multicast pool in CIDR notation with a prefix length from C(8) through C(30).
            - Applies when O(config.management.replication_mode=multicast).
            type: str
            default: "239.1.1.0/25"
          auto_generate_multicast_group_address:
            description:
            - Generate multicast group address from pool (round-robin).
            - Applies when O(config.management.replication_mode=multicast); addresses come from O(config.management.multicast_group_subnet).
            type: bool
            default: false
          underlay_multicast_group_address_limit:
            description:
            - Max supported multicast group address value.
            - Applies when O(config.management.replication_mode=multicast).
            type: int
            default: 128
            choices: [ 128, 512 ]
          tenant_routed_multicast:
            description:
            - Overlay IPv4 multicast support in VXLAN fabrics.
            type: bool
            default: false
          rendezvous_point_count:
            description:
            - Number of spines acting as Rendezvous-Points.
            - Applies when O(config.management.replication_mode=multicast).
            type: int
            default: 2
            choices: [ 2, 4 ]
          rendezvous_point_loopback_id:
            description:
            - Rendezvous point loopback Id (0-1023).
            - Applies when O(config.management.replication_mode=multicast).
            type: int
            default: 254
          vpc_peer_link_vlan:
            description:
            - VLAN range (2-4094) for vPC Peer Link SVI.
            type: str
            default: "3600"
          vpc_peer_link_enable_native_vlan:
            description:
            - Enable vPC Peer Link for Native VLAN.
            type: bool
            default: false
          vpc_peer_keep_alive_option:
            description:
            - vPC Peer Keep Alive with Loopback or Management.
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
            - vPC Peer Link Port Channel ID (1-4096).
            type: str
            default: "500"
          vpc_ipv6_neighbor_discovery_sync:
            description:
            - Enable IPv6 ND sync between vPC peers.
            type: bool
            default: true
          advertise_physical_ip:
            description:
            - Primary VTEP IP advertisement as next-hop of prefix routes.
            type: bool
            default: false
          vpc_domain_id_range:
            description:
            - vPC Domain Id range (1-1000).
            type: str
            default: "1-1000"
          bgp_loopback_id:
            description:
            - Underlay Routing Loopback Id (0-1023).
            type: int
            default: 0
          nve_loopback_id:
            description:
            - Underlay VTEP loopback Id (NVE interface) (0-1023).
            type: int
            default: 1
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
          l3_vni_no_vlan_default_option:
            description:
            - L3 VNI config without VLAN; propagated on VRF creation.
            type: bool
            default: false
          site_id:
            description:
            - Accepts a non-zero decimal without leading zeros or dotted ASN notation (1-65535.0-65535).
            - Decimal values up to C(4294967295) are supported on ND 4.2.1 and later.
            - Decimal values from C(4294967296) through C(281474976710655) require ND 4.3.1 or later.
            - On creation and with O(state=replaced) or O(state=overridden), an omitted value defaults to O(config.management.bgp_asn).
            - On an existing fabric with O(state=merged), omission preserves its site ID even when O(config.management.bgp_asn) is supplied.
            type: str
          fabric_mtu:
            description:
            - Intra Fabric Interface MTU (must be even, 576-9216).
            type: int
            default: 9216
          l2_host_interface_mtu:
            description:
            - Layer 2 host interface MTU (must be even, 1500-9216).
            type: int
            default: 9216
          tenant_dhcp:
            description:
            - Enable Tenant DHCP.
            type: bool
            default: true
          nxapi:
            description:
            - Enable NX-API over HTTPS.
            type: bool
            default: false
          nxapi_https_port:
            description:
            - HTTPS port for NX-API (1-65535).
            - Applies when O(config.management.nxapi=true).
            type: int
            default: 443
          nxapi_http:
            description:
            - Enable NX-API over HTTP.
            type: bool
            default: false
          nxapi_http_port:
            description:
            - HTTP port for NX-API (1-65535).
            - Applies when O(config.management.nxapi_http=true).
            type: int
            default: 80
          snmp_trap:
            description:
            - Configure Nexus Dashboard as a receiver for SNMP traps.
            type: bool
            default: true
          anycast_border_gateway_advertise_physical_ip:
            description:
            - Advertise Anycast Border Gateway PIP as VTEP.
            type: bool
            default: false
          greenfield_debug_flag:
            description:
            - Allow switch config to be cleared without reload.
            type: str
            default: disable
            choices: [ enable, disable ]
          tcam_allocation:
            description:
            - TCAM commands auto-generated for VxLAN and vPC Fabric Peering.
            type: bool
            default: true
          real_time_interface_statistics_collection:
            description:
            - Enable real-time interface statistics (NX-OS only).
            type: bool
            default: false
          interface_statistics_load_interval:
            description:
            - Interface Statistics Load Interval in seconds (5-300).
            - Applies when O(config.management.real_time_interface_statistics_collection=true).
            type: int
            default: 10
          bgp_loopback_ip_range:
            description:
            - Typically Loopback0 IP Address Range.
            type: str
            default: "10.2.0.0/22"
          nve_loopback_ip_range:
            description:
            - Typically Loopback1 IP Address Range.
            type: str
            default: "10.3.0.0/22"
          anycast_rendezvous_point_ip_range:
            description:
            - Anycast or Phantom RP IP Address Range.
            - Applies when O(config.management.replication_mode=multicast).
            type: str
            default: "10.254.254.0/24"
          intra_fabric_subnet_range:
            description:
            - Address range for numbered and peer link SVI IPs.
            type: str
            default: "10.4.0.0/16"
          l2_vni_range:
            description:
            - Overlay network identifier range (1-16777214).
            type: str
            default: "30000-49000"
          l3_vni_range:
            description:
            - Overlay VRF identifier range (1-16777214).
            type: str
            default: "50000-59000"
          network_vlan_range:
            description:
            - Per Switch Overlay Network VLAN Range (2-4094).
            type: str
            default: "2300-2999"
          vrf_vlan_range:
            description:
            - Per Switch Overlay VRF VLAN Range (2-4094).
            type: str
            default: "2000-2299"
          sub_interface_dot1q_range:
            description:
            - Per aggregation dot1q range for VRF-Lite (2-4093).
            type: str
            default: "2-511"
          vrf_lite_auto_config:
            description:
            - VRF Lite Inter-Fabric Connection Deployment Options.
            - C(back2BackAndToExternal) uses O(config.management.vrf_lite_subnet_range)
              and O(config.management.vrf_lite_subnet_target_mask) for automatically created links.
            type: str
            default: manual
            choices: [ manual, back2BackAndToExternal ]
          vrf_lite_subnet_range:
            description:
            - IPv4 address range in CIDR notation used to assign point-to-point inter-fabric connections.
            - Used for automatically created links when O(config.management.vrf_lite_auto_config=back2BackAndToExternal).
            type: str
            default: "10.33.0.0/16"
          vrf_lite_subnet_target_mask:
            description:
            - VRF Lite Subnet Mask (8-31).
            - Applies to addresses allocated from O(config.management.vrf_lite_subnet_range).
            type: int
            default: 30
          auto_unique_vrf_lite_ip_prefix:
            description:
            - Unique IP prefix per VRF extension over VRF LITE IFC.
            - Applies when VRF-Lite inter-fabric connections are created using O(config.management.vrf_lite_subnet_range).
            type: bool
            default: false
          per_vrf_loopback_auto_provision:
            description:
            - Auto provision IPv4 loopback on VTEP on VRF attachment.
            - Allocates addresses from O(config.management.per_vrf_loopback_ip_range) when enabled.
            type: bool
            default: false
          per_vrf_loopback_ip_range:
            description:
            - Prefix pool for IPv4 loopback addresses on VTEPs per VRF.
            - Applies when O(config.management.per_vrf_loopback_auto_provision=true).
            type: str
            default: "10.5.0.0/22"
          per_vrf_loopback_auto_provision_ipv6:
            description:
            - Auto provision IPv6 loopback on VTEP on VRF attachment.
            - Allocates addresses from O(config.management.per_vrf_loopback_ipv6_range) when enabled.
            type: bool
            default: false
          per_vrf_loopback_ipv6_range:
            description:
            - Prefix pool for IPv6 loopback addresses on VTEPs per VRF.
            - Applies when O(config.management.per_vrf_loopback_auto_provision_ipv6=true).
            type: str
            default: "fd00::a05:0/112"
          banner:
            description:
            - MOTD banner (delimiter char + message + delimiter).
            type: str
            default: ""
          day0_bootstrap:
            description:
            - Automatic IP Assignment For POAP.
            - Enables the POAP context for O(config.management.local_dhcp_server) and O(config.management.bootstrap_subnet_collection).
            type: bool
            default: false
          local_dhcp_server:
            description:
            - Automatic IP Assignment For POAP from Local DHCP Server.
            - Applies when O(config.management.day0_bootstrap=true); O(config.management.dhcp_protocol_version) selects the address family.
            type: bool
            default: false
          dhcp_protocol_version:
            description:
            - IP protocol version for Local DHCP Server.
            - Applies when O(config.management.day0_bootstrap=true) and O(config.management.local_dhcp_server=true).
            type: str
            default: dhcpv4
            choices: [ dhcpv4, dhcpv6 ]
          dhcp_start_address:
            description:
            - DHCP Scope Start Address.
            - Applies when O(config.management.day0_bootstrap=true),
              O(config.management.local_dhcp_server=true).
            - Use an IPv4 address without a prefix length with O(config.management.dhcp_protocol_version=dhcpv4) on ND 4.2 or later.
            - An IPv6 address without a prefix length requires ND 4.3.1 or later,
              O(config.management.dhcp_protocol_version=dhcpv6), and a V6 controller installation.
            - ND 4.3.1 alone does not establish V6 installation support; the controller may reject DHCPv6.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          dhcp_end_address:
            description:
            - DHCP Scope End Address.
            - Applies when O(config.management.day0_bootstrap=true),
              O(config.management.local_dhcp_server=true).
            - Use an IPv4 address without a prefix length with O(config.management.dhcp_protocol_version=dhcpv4) on ND 4.2 or later.
            - An IPv6 address without a prefix length requires ND 4.3.1 or later,
              O(config.management.dhcp_protocol_version=dhcpv6), and a V6 controller installation.
            - ND 4.3.1 alone does not establish V6 installation support; the controller may reject DHCPv6.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          management_gateway:
            description:
            - Default Gateway For Management VRF.
            - Applies to management addressing when O(config.management.day0_bootstrap=true).
            - Use an IPv4 address without a prefix length on ND 4.2 or later.
            - An IPv6 address without a prefix length is accepted as module config on ND 4.3.1 or later.
            - With local DHCP, O(config.management.dhcp_protocol_version=dhcpv6) requires a V6 controller installation.
            - With external DHCP, controller acceptance of an IPv6 gateway alone has not been verified.
            - ND 4.3.1 alone does not establish V6 installation support; the controller may reject local DHCPv6.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          management_ipv4_prefix:
            description:
            - Switch management IPv4 subnet prefix length from C(8) through C(30).
            - Prefix length C(31) is intentionally unsupported because the live Nexus Dashboard 4.3.1 Campus endpoint rejects it.
            type: int
            default: 24
          management_ipv6_prefix:
            description:
            - Switch Mgmt IP Subnet Prefix (IPv6, 64-126).
            type: int
            default: 64
          bootstrap_subnet_collection:
            description:
            - List of IPv4/IPv6 subnets for bootstrap.
            - Used for switch bootstrap when O(config.management.day0_bootstrap=true).
            - Within each entry, C(start_ip), C(end_ip), and C(default_gateway) must be valid addresses from the same IP family.
            - When O(state=merged), omitting this option preserves the existing collection.
            - When O(state=merged), providing this option replaces the entire collection with the supplied list.
            - Under O(state=merged), entries in this list are not merged item-by-item.
            - Under O(state=merged), removing one entry from the playbook removes it from the fabric, and setting an empty list clears the collection.
            - When O(state=replaced), this option is also treated as the exact desired collection.
            - When O(state=replaced), omitting this option resets the collection to its default empty value.
            type: list
            elements: dict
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
                - Default gateway for bootstrap subnet.
                type: str
                required: true
              subnet_prefix:
                description:
                - Prefix length. Use C(8)-C(30) for IPv4 or C(64)-C(126) for IPv6.
                type: int
                required: true
          real_time_backup:
            description:
            - Backup hourly only if config deployed since last backup.
            type: bool
          scheduled_backup:
            description:
            - Enable daily backup at scheduled time.
            type: bool
          scheduled_backup_time:
            description:
            - Backup time (UTC) in 24-hour C(HH:MM) format (C(00:00) to C(23:59)).
            - Applies when O(config.management.scheduled_backup=true).
            type: str
          link_state_routing_protocol:
            description:
            - "Link-State Routing Protocol. Supported: OSPF."
            type: str
            default: ospf
          route_reflector_count:
            description:
            - Number of spines acting as Route-Reflectors.
            type: int
            default: 2
            choices: [ 2, 4 ]
          bgp_ipv4_unicast_peering:
            description:
            - Enable BGP IPv4 unicast session between RR and RR client.
            type: bool
            default: false
          auto_bgp_neighbor_description:
            description:
            - Generate BGP EVPN Neighbor Description.
            type: bool
            default: true
          bgp_fast_convergence:
            description:
            - Enable fast convergence for BGP sessions and next-hop updates.
            - This option requires Nexus Dashboard 4.3.1 or later.
            type: bool
          ospf_process_id:
            description:
            - OSPF Process Id (for Nexus - OSPF Process Tag, 1-65535).
            - Applies when O(config.management.link_state_routing_protocol=ospf).
            type: int
            default: 1
          ospf_area_id:
            description:
            - OSPF area ID as a valid IPv4 address.
            - Applies when O(config.management.link_state_routing_protocol=ospf).
            type: str
            default: "0.0.0.0"
          system_mtu:
            description:
            - IOS XE System MTU (1500-9198).
            type: int
            default: 1500
          vlan_trunking_protocol_mode:
            description:
            - VLAN Trunking Protocol Mode.
            type: str
            default: "off"
            choices: [ "off", transparent ]
          overlay_conversion:
            description:
            - One-time conversion of existing VRFs/networks from IOS_XE templates to Universal templates.
            type: bool
            default: false
          ssh_bulk_mode:
            description:
            - Enable optimizations for bulk data transfer (IOS XE only).
            type: bool
            default: false
          ssh_window_size:
            description:
            - SSH window size (IOS XE only).
            type: int
            default: 131072
          ios_xe_banner:
            description:
            - MOTD banner for IOS XE (delimiter + message + delimiter).
            type: str
            default: ""
          ios_xe_leaf_freeform:
            description:
            - Additional CLIs for all leafs (from show run).
            type: str
          extra_config_xe_spine:
            description:
            - Additional CLIs for all spines (from show run).
            type: str
            default: ""
          extra_config_xe_intra_fabric_links:
            description:
            - Additional CLIs for all intra-fabric links.
            type: str
            default: ""
          auto_symmetric_vrf_lite:
            description:
            - Auto-generate VRF LITE sub-interface and BGP peering on managed neighbor devices.
            - Applies to links automatically created with O(config.management.vrf_lite_auto_config=back2BackAndToExternal).
            type: bool
            default: false
          auto_vrf_lite_default_vrf:
            description:
            - Auto-generate Default VRF interface and BGP peering on VRF LITE IFC auto deployment.
            - Applies to links automatically created with O(config.management.vrf_lite_auto_config=back2BackAndToExternal).
            type: bool
            default: false
          auto_symmetric_default_vrf:
            description:
            - Auto-generate Default VRF interface and BGP peering on managed neighbor devices.
            - Applies to links automatically created with O(config.management.vrf_lite_auto_config=back2BackAndToExternal).
            type: bool
            default: false
          default_vrf_redistribution_bgp_route_map:
            description:
            - Route Map for redistributing BGP routes to IGP in default VRF.
            - Applies to default-VRF peering generated by O(config.management.auto_vrf_lite_default_vrf) or O(config.management.auto_symmetric_default_vrf).
            type: str
            default: "extcon-rmap-filter"
          domain_name:
            description:
            - Domain name for DHCP server PnP block.
            type: str
            default: ""
          inband_management:
            description:
            - Manage switches with only Inband connectivity.
            type: bool
            default: false
          seed_switch_core_interfaces:
            description:
            - Core-facing interface list on seed switch (N9K border gateway spine).
            - Each entry must be an Ethernet or port-channel interface name, optionally with a numeric range suffix
              (for example C(Ethernet1/1), C(Eth1/1-4), C(Port-Channel10), or C(Po10-12)).
            type: list
            elements: str
            default: []
          extra_config_xe_bootstrap:
            description:
            - Additional CLIs during device bootup/login (IOS-XE, e.g. AAA/Radius).
            type: str
            default: ""
          extra_config_bootstrap_nxos_border_gateway:
            description:
            - Additional CLIs during device bootup/login for NX-OS border gateways.
            type: str
            default: ""
          extra_config_nxos_border_gateway:
            description:
            - Additional CLIs for all Border Gateways (from show run).
            type: str
            default: ""
          extra_config_nxos_intra_fabric_links:
            description:
            - Additional CLIs for all NX-OS intra-fabric links.
            type: str
            default: ""
          netflow_settings:
            description:
            - Settings associated with netflow.
            type: dict
            suboptions:
              netflow:
                description:
                - Enable netflow collection.
                - Enables use of the exporter, record, and monitor collections in O(config.management.netflow_settings).
                type: bool
                default: false
              netflow_exporter_collection:
                description:
                - List of netflow exporters.
                - Used when O(config.management.netflow_settings.netflow=true); monitors reference exporters by name.
                type: list
                elements: dict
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
                - Used when O(config.management.netflow_settings.netflow=true); monitors reference records by name.
                type: list
                elements: dict
                suboptions:
                  record_name:
                    description:
                    - Name of the netflow record.
                    type: str
                    required: true
                  record_template:
                    description:
                    - Template type for the record.
                    type: str
                    required: true
                  layer2_record:
                    description:
                    - Enable layer 2 record fields.
                    - Applies when O(config.management.netflow_settings.netflow_record_collection.record_template=netflowLayer2Record).
                    type: bool
                    default: false
              netflow_monitor_collection:
                description:
                - List of netflow monitors.
                - Used when O(config.management.netflow_settings.netflow=true); each monitor names a record and at least one exporter.
                type: list
                elements: dict
                suboptions:
                  monitor_name:
                    description:
                    - Name of the netflow monitor.
                    type: str
                    required: true
                  record_name:
                    description:
                    - Associated record name.
                    - Matches an entry in O(config.management.netflow_settings.netflow_record_collection).
                    type: str
                    required: true
                  exporter1_name:
                    description:
                    - Primary exporter name.
                    - Matches an entry in O(config.management.netflow_settings.netflow_exporter_collection).
                    type: str
                    required: true
                  exporter2_name:
                    description:
                    - Secondary exporter name.
                    - When set, matches another entry in O(config.management.netflow_settings.netflow_exporter_collection).
                    type: str
                    default: ""
      telemetry_settings:
        description:
        - Telemetry configuration for the fabric.
        type: dict
        suboptions:
          flow_collection:
            description:
            - Flow collection settings.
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
                default: enabled
              traffic_analytics_scope:
                description:
                - Traffic analytics scope.
                - Applies when O(config.telemetry_settings.flow_collection.traffic_analytics) is C(enabled) or C(compatibility).
                type: str
                choices:
                - interFabric
                - interFabricAndExternal
                - intraFabric
                default: intraFabric
              udp_categorization:
                description:
                - UDP categorization.
                - Applies when O(config.telemetry_settings.flow_collection.traffic_analytics) is C(enabled) or C(compatibility).
                type: str
                choices:
                - disabled
                - enabled
                default: enabled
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
                - Applies when O(config.telemetry_settings.microburst.microburst=true).
                type: str
                choices:
                - high
                - low
                - medium
                default: low
          analysis_settings:
            description:
            - Analysis settings.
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
                - NAS server address.
                type: str
                default: ""
              export_settings:
                description:
                - NAS export settings.
                - Applies when O(config.telemetry_settings.nas.server) names a configured NAS server.
                type: dict
                suboptions:
                  export_type:
                    description:
                    - Export type.
                    - Applies when O(config.telemetry_settings.nas.server) names a configured NAS server.
                    type: str
                    choices:
                    - base
                    - full
                    default: full
                  export_format:
                    description:
                    - Export format.
                    - Applies when O(config.telemetry_settings.nas.server) names a configured NAS server.
                    type: str
                    choices:
                    - json
                    default: json
          energy_management:
            description:
            - Energy management settings.
            type: dict
            suboptions:
              cost:
                description:
                - Energy cost per unit.
                type: float
                default: 1.2
      external_streaming_settings:
        description:
        - External streaming settings for the fabric.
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
    - Use O(state=overridden) to apply the same per-fabric replacement behavior and enforce O(config) as the complete
      inventory for this fabric type. Existing fabrics of this type that are absent from O(config) are deleted.
      Use with extra caution.
    - Use O(state=deleted) to remove the fabrics specified in the configuration from the Cisco Nexus Dashboard.
    - Use O(state=gathered) to retrieve all Campus iBGP VXLAN fabric configurations from Cisco Nexus Dashboard without making changes.
      O(config) must be omitted or empty with O(state=gathered), because gathered filtering is not supported.
    type: str
    default: merged
    choices: [ merged, replaced, deleted, overridden, gathered ]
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
        - Applies when O(config_actions.deploy=true).
        type: str
        default: switch
        choices: [ switch, global ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.2.0 or higher.
- Only Campus iBGP VXLAN fabric type (C(vxlanCampus)) is supported by this module.
- With O(state=replaced) or O(state=overridden), omitted settings revert to their documented defaults except for identified
  dynamic or controller-owned values, which are preserved from an existing fabric.
- The O(config.management.bgp_asn) field is required when creating a fabric.
- O(config.management.site_id) defaults to the value of O(config.management.bgp_asn) if not provided.
"""

EXAMPLES = r"""
# Omitting config_actions stages changes without saving or deploying them.
- name: Create a VXLAN Campus fabric using state merged
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: merged
    config:
      - fabric_name: my_campus_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        alert_suspend: disabled
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65001"
          replication_mode: multicast
          anycast_gateway_mac: "2020.0000.00aa"
          link_state_routing_protocol: ospf
          ospf_process_id: 1
          ospf_area_id: "0.0.0.0"
          system_mtu: 1500
          vlan_trunking_protocol_mode: "off"
          route_reflector_count: 2
          bgp_ipv4_unicast_peering: false
          auto_bgp_neighbor_description: true
          snmp_trap: true
          nxapi: false
          nxapi_http: false
          nxapi_https_port: 443
          nxapi_http_port: 80
          performance_monitoring: false
          real_time_interface_statistics_collection: false
          interface_statistics_load_interval: 10
          sub_interface_dot1q_range: "2-511"
          day0_bootstrap: false
          local_dhcp_server: false
          dhcp_protocol_version: dhcpv4
          management_ipv4_prefix: 24
  register: result

- name: Update specific fields on an existing fabric using state merged (partial update)
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: merged
    config:
      - fabric_name: my_campus_fabric
        management:
          bgp_asn: "65002"
          performance_monitoring: true
          snmp_trap: false
          ospf_process_id: 2
          system_mtu: 9198
  register: result

- name: Create or fully replace a VXLAN Campus fabric using state replaced
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: replaced
    config:
      - fabric_name: my_campus_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        alert_suspend: disabled
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65004"
          replication_mode: multicast
          link_state_routing_protocol: ospf
          ospf_process_id: 3
          ospf_area_id: "0.0.0.1"
          system_mtu: 9198
          vlan_trunking_protocol_mode: transparent
          route_reflector_count: 4
          bgp_ipv4_unicast_peering: true
          snmp_trap: false
          nxapi: true
          nxapi_http: true
          nxapi_https_port: 443
          nxapi_http_port: 80
          performance_monitoring: true
          real_time_interface_statistics_collection: true
          interface_statistics_load_interval: 30
          sub_interface_dot1q_range: "2-511"
          day0_bootstrap: false
          local_dhcp_server: false
          dhcp_protocol_version: dhcpv4
          management_ipv4_prefix: 24
          management_ipv6_prefix: 64
  register: result

- name: Replace fabric with only required fields
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: replaced
    config:
      - fabric_name: my_campus_fabric
        management:
          bgp_asn: "65004"
  register: result

- name: Save and deploy Campus iBGP VXLAN fabric configuration after changes
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: merged
    config:
      - fabric_name: my_campus_fabric
        management:
          bgp_asn: "65004"
          system_mtu: 9198
    config_actions:
      save: true
      deploy: true
      type: switch
  register: result

- name: Delete a specific fabric using state deleted
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: deleted
    config:
      - fabric_name: my_campus_fabric
  register: result

- name: Delete multiple fabrics in a single task
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: deleted
    config:
      - fabric_name: campus_fabric_east
      - fabric_name: campus_fabric_west
  register: result

- name: Gather all Campus iBGP VXLAN fabrics
  cisco.nd.nd_manage_fabric_campus_ibgp_vxlan:
    state: gathered
  register: gathered_campus_fabrics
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
    - Campus iBGP VXLAN fabric configuration before changes.
    - Queried from the controller and may contain read-only properties.
    type: list
    returned: always
    sample: [{"fabric_name": "campus_east", "management": {"bgp_asn": "65001"}}]
after:
    description:
    - Campus iBGP VXLAN fabric configuration after changes.
    - Refreshed from the controller after write operations.
    type: list
    returned: always
    sample: [{"fabric_name": "campus_east", "management": {"bgp_asn": "65002"}}]
gathered:
    description:
    - All Campus iBGP VXLAN fabric configurations.
    - Returned in reusable Ansible configuration format.
    type: list
    elements: dict
    returned: when O(state=gathered)
diff:
    description: Configuration differences between before and after states.
    type: list
    returned: when O(state) is not V(gathered)
    sample: [{"fabric_name": "campus_east", "management": {"bgp_asn": "65002"}}]
proposed:
    description: Proposed configuration sent to the module.
    type: list
    returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
    sample: [{"fabric_name": "campus_east", "management": {"bgp_asn": "65002"}}]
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
    sample: ["/api/v1/manage/fabrics/campus_east"]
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

from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_campus_ibgp_vxlan import FabricCampusIbgpVxlanModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_campus_ibgp_vxlan import ManageCampusIbgpVxlanFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import FABRIC_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import get_raw_module_args


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(FabricCampusIbgpVxlanModel.get_argument_spec())

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=FabricCampusIbgpVxlanModel.get_required_if(),
    )

    require_pydantic(module)

    # Validate gathered input before constructing the state machine so invalid
    # input cannot trigger a controller request.
    state = module.params.get("state", "merged")
    config_items = module.params.get("config") or []
    if state == "gathered" and config_items:
        module.fail_json(
            msg=("config is not supported when state is gathered because this " "module currently supports gather-all only; omit config or use an empty list.")
        )

    # Parse and validate config_actions BEFORE any state mutation so invalid
    # input fails deterministically on every run, including idempotent no-drift
    # runs, and never mutates ND before failing.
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
            model_orchestrator=ManageCampusIbgpVxlanFabricOrchestrator,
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
