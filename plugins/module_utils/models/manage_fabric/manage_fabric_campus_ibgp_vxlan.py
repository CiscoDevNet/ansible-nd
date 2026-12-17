# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Matt Tarkington (@mtarking)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from enum import Enum
from ipaddress import IPv4Interface
from typing import Annotated, Any, ClassVar, Literal

from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.release_metadata import NDMinimumVersion

from ansible_collections.cisco.nd.plugins.module_utils.models.nested import NDNestedModel
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.enums import (
    DhcpProtocolVersionEnum,
    FabricTypeEnum,
    GreenfieldDebugFlagEnum,
    RendezvousPointCountEnum,
    RouteReflectorCountEnum,
    TelemetryCollectionTypeEnum,
    UnderlayMulticastGroupAddressLimitEnum,
    VpcPeerKeepAliveOptionEnum,
    VrfLiteAutoConfigEnum,
    VlanTrunkingProtocolModeEnum,
)


from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_common import (
    BootstrapSubnetModel,
    FabricDhcpGatewayAddress,
    FabricIPv4Address,
    FabricIPv4CIDR,
    FabricInterfaceName,
    RequiredFabricIPv4CIDR,
    ScheduledBackupTime,
    TelemetrySettingsModel,
    default_site_id_from_bgp_asn,
    normalize_anycast_gateway_mac,
    validate_bgp_asn_template_value,
    validate_bounded_integer_range,
    validate_secret_string_constraints,
    validate_site_id_value,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_base import FabricBaseModel

FabricCliText = Annotated[str, StringConstraints(strip_whitespace=False)]


class CampusReplicationModeEnum(str, Enum):
    """Only replication mode offered by the Campus native template."""

    MULTICAST = "multicast"


class CampusRoutingProtocolEnum(str, Enum):
    """Only link-state protocol offered by the Campus native template."""

    OSPF = "ospf"


"""
# Comprehensive Pydantic models for VXLAN Campus fabric management via Nexus Dashboard

This module provides comprehensive Pydantic models for creating, updating, and deleting
VXLAN Campus fabrics through the Nexus Dashboard Fabric Controller (NDFC) API.

## Models Overview

- `CampusIbgpVxlanManagementModel` - Campus iBGP VXLAN specific management settings
- `FabricCampusIbgpVxlanModel` - Complete campus iBGP VXLAN fabric creation model

## Usage

```python
# Create a new VXLAN Campus fabric
fabric_data = {
    "fabric_name": "MyCampusFabric",
    "management": {
        "bgp_asn": "65001",
    }
}
fabric = FabricCampusIbgpVxlanModel.from_config(fabric_data)
```
"""


class CampusIbgpVxlanManagementModel(NDNestedModel):
    """
    # Summary

    Comprehensive VXLAN Campus fabric management configuration.

    This model contains all settings specific to VXLAN Campus fabric types including
    VXLAN properties (shared) and campus-specific properties.

    ## Raises

    - `ValueError` - If BGP ASN or IP ranges are invalid
    - `TypeError` - If required string fields are not provided
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
        hide_input_in_errors=True,
    )

    _argspec_exclude_fields: ClassVar[set[str]] = {"name"}
    ipv6_management_minimum_nd_version: ClassVar[str | None] = None

    # NetFlow is API-declared but absent from this family's native template.
    # The two native hidden IPv6 controls are excluded by explicit scope policy.
    # Preserve their writable response state without exposing public input.
    _opaque_replacement_fields: ClassVar[set[str]] = {
        "netflowSettings",
        "perVrfLoopbackAutoProvisionIpv6",
        "perVrfLoopbackIpv6Range",
    }
    replacement_preserve_fields: ClassVar[set[str]] = _opaque_replacement_fields
    config_exclude_fields: ClassVar[set[str]] = _opaque_replacement_fields

    empty_string_means_unset: ClassVar[bool] = True

    # ND 4.3.1 echoes this release-specific schema default even when omitted.
    # Normalizing it on the reverse diff keeps replaced/overridden idempotent
    # while allowing the field to remain absent from ordinary ND 4.2.1 payloads.
    reverse_diff_defaults: ClassVar[dict[str, object]] = {"bgpFastConvergence": False}

    # Fabric Type (required for discriminated union)
    type: Literal[FabricTypeEnum.CAMPUS_IBGP_VXLAN] = Field(
        description="Fabric management type",
        default=FabricTypeEnum.CAMPUS_IBGP_VXLAN,
    )

    # Core Configuration (from vxlanProperties)
    bgp_asn: str | None = Field(
        alias="bgpAsn",
        description="Autonomous system number: 1-65535 on ND 4.2.1; decimal 1-4294967295 or unsigned asdot on ND 4.3.1+.",
        min_length=1,
        max_length=11,
        default=None,
        json_schema_extra={
            "nd_release_constraints": [
                {
                    "maximum_exclusive_version": "4.3.1",
                    "min_length": 1,
                    "max_length": 5,
                    "pattern": r"^(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$",
                }
            ]
        },
    )

    # Internal wire field propagated from FabricCampusIbgpVxlanModel.fabric_name.
    name: str | None = Field(description="Fabric name", min_length=1, max_length=64, default=None)

    # --- vxlanProperties (shared VXLAN fields) ---

    # Underlay
    target_subnet_mask: int = Field(
        alias="targetSubnetMask",
        description="Mask for underlay subnet IP range",
        ge=30,
        le=31,
        default=30,
    )
    anycast_gateway_mac: str = Field(
        alias="anycastGatewayMac",
        description="Shared anycast gateway MAC address",
        default="2020.0000.00aa",
    )
    performance_monitoring: bool = Field(
        alias="performanceMonitoring",
        description="Enable switch metrics via periodic SNMP polling",
        default=False,
    )

    # Multicast / Replication
    replication_mode: CampusReplicationModeEnum = Field(
        alias="replicationMode",
        description="Campus replication mode for BUM traffic; the native template fixes this to multicast.",
        default=CampusReplicationModeEnum.MULTICAST,
    )
    multicast_group_subnet: FabricIPv4CIDR = Field(
        alias="multicastGroupSubnet",
        description="Multicast pool prefix (16-30), CIDR v4 format",
        default="239.1.1.0/25",
    )
    auto_generate_multicast_group_address: bool = Field(
        alias="autoGenerateMulticastGroupAddress",
        description="Generate multicast group address from pool (round-robin)",
        default=False,
    )
    underlay_multicast_group_address_limit: UnderlayMulticastGroupAddressLimitEnum = Field(
        alias="underlayMulticastGroupAddressLimit",
        description="Max supported multicast group address value",
        default=UnderlayMulticastGroupAddressLimitEnum.V_128,
    )
    tenant_routed_multicast: bool = Field(
        alias="tenantRoutedMulticast",
        description="Overlay IPv4 multicast support in VXLAN fabrics",
        default=False,
    )
    rendezvous_point_count: RendezvousPointCountEnum = Field(
        alias="rendezvousPointCount",
        description="Number of spines acting as Rendezvous-Points",
        default=RendezvousPointCountEnum.TWO,
    )
    rendezvous_point_loopback_id: int = Field(
        alias="rendezvousPointLoopbackId",
        description="Rendezvous point loopback Id",
        ge=0,
        le=1023,
        default=254,
    )

    # vPC Settings
    vpc_peer_link_vlan: str = Field(
        alias="vpcPeerLinkVlan",
        description="VLAN range (2-4094) for vPC Peer Link SVI",
        default="3600",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    vpc_peer_link_enable_native_vlan: bool = Field(
        alias="vpcPeerLinkEnableNativeVlan",
        description="Enable vPC Peer Link for Native VLAN",
        default=False,
    )
    vpc_peer_keep_alive_option: VpcPeerKeepAliveOptionEnum = Field(
        alias="vpcPeerKeepAliveOption",
        description="vPC Peer Keep Alive with Loopback or Management",
        default=VpcPeerKeepAliveOptionEnum.MANAGEMENT,
    )
    vpc_auto_recovery_timer: int = Field(
        alias="vpcAutoRecoveryTimer",
        description="vPC auto recovery timer in seconds",
        ge=240,
        le=3600,
        default=360,
    )
    vpc_delay_restore_timer: int = Field(
        alias="vpcDelayRestoreTimer",
        description="vPC delay restore timer in seconds",
        ge=1,
        le=3600,
        default=150,
    )
    vpc_peer_link_port_channel_id: str = Field(
        alias="vpcPeerLinkPortChannelId",
        description="vPC Peer Link Port Channel ID (1-4096)",
        default="500",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 4096}},
    )
    vpc_ipv6_neighbor_discovery_sync: bool = Field(
        alias="vpcIpv6NeighborDiscoverySync",
        description="Enable IPv6 ND sync between vPC peers",
        default=True,
    )
    advertise_physical_ip: bool = Field(
        alias="advertisePhysicalIp",
        description="Primary VTEP IP advertisement as next-hop of prefix routes",
        default=False,
    )
    vpc_domain_id_range: str = Field(
        alias="vpcDomainIdRange",
        description="vPC Domain Id range (1-1000)",
        default="1-1000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 1000}},
    )

    # Loopback IDs
    bgp_loopback_id: int = Field(
        alias="bgpLoopbackId",
        description="Underlay Routing Loopback Id",
        ge=0,
        le=1023,
        default=0,
    )
    nve_loopback_id: int = Field(
        alias="nveLoopbackId",
        description="Underlay VTEP loopback Id (NVE interface)",
        ge=0,
        le=1023,
        default=1,
    )

    # Templates
    vrf_template: str = Field(
        alias="vrfTemplate",
        description="Default overlay VRF template for leafs",
        default="Default_VRF_Universal",
    )
    network_template: str = Field(
        alias="networkTemplate",
        description="Default overlay network template for leafs",
        default="Default_Network_Universal",
    )
    vrf_extension_template: str = Field(
        alias="vrfExtensionTemplate",
        description="Default overlay VRF template for borders",
        default="Default_VRF_Extension_Universal",
    )
    network_extension_template: str = Field(
        alias="networkExtensionTemplate",
        description="Default overlay network template for borders",
        default="Default_Network_Extension_Universal",
    )
    l3_vni_no_vlan_default_option: bool = Field(
        alias="l3VniNoVlanDefaultOption",
        description="L3 VNI config without VLAN; propagated on VRF creation",
        default=False,
    )

    # Site / MTU
    site_id: str | None = Field(
        alias="siteId",
        description="EVPN Multi-Site ID. Defaults from BGP ASN for creation/exact state; omitted merged update preserves existing ID.",
        default=None,
    )
    fabric_mtu: int = Field(
        alias="fabricMtu",
        description="Intra Fabric Interface MTU",
        ge=1500,
        le=9216,
        default=9198,
    )
    l2_host_interface_mtu: int = Field(
        alias="l2HostInterfaceMtu",
        description="Layer 2 host interface MTU",
        ge=1500,
        le=9216,
        default=9198,
    )

    # Tenant / NX-API / SNMP
    tenant_dhcp: bool = Field(
        alias="tenantDhcp",
        description="Enable Tenant DHCP",
        default=True,
    )
    nxapi: bool = Field(description="Enable NX-API over HTTPS", default=True)
    nxapi_https_port: int = Field(
        alias="nxapiHttpsPort",
        description="HTTPS port for NX-API",
        ge=1,
        le=65535,
        default=443,
    )
    nxapi_http: bool = Field(alias="nxapiHttp", description="Enable NX-API over HTTP", default=True)
    nxapi_http_port: int = Field(
        alias="nxapiHttpPort",
        description="HTTP port for NX-API",
        ge=1,
        le=65535,
        default=80,
    )
    snmp_trap: bool = Field(
        alias="snmpTrap",
        description="Configure Nexus Dashboard as a receiver for SNMP traps",
        default=True,
    )
    anycast_border_gateway_advertise_physical_ip: bool = Field(
        alias="anycastBorderGatewayAdvertisePhysicalIp",
        description="Advertise Anycast Border Gateway PIP as VTEP",
        default=False,
    )

    # Debug / TCAM / Statistics
    greenfield_debug_flag: GreenfieldDebugFlagEnum = Field(
        alias="greenfieldDebugFlag",
        description="Allow switch config to be cleared without reload",
        default=GreenfieldDebugFlagEnum.DISABLE,
    )
    tcam_allocation: bool = Field(
        alias="tcamAllocation",
        description="TCAM commands auto-generated for VxLAN and vPC Fabric Peering",
        default=True,
    )
    real_time_interface_statistics_collection: bool = Field(
        alias="realTimeInterfaceStatisticsCollection",
        description="Enable real-time interface statistics (NX-OS only)",
        default=False,
    )
    interface_statistics_load_interval: int = Field(
        alias="interfaceStatisticsLoadInterval",
        description="Interface Statistics Load Interval in seconds",
        ge=5,
        le=300,
        default=10,
    )

    # IP Ranges
    bgp_loopback_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="bgpLoopbackIpRange",
        description="Typically Loopback0 IP Address Range",
        default="10.2.0.0/22",
    )
    nve_loopback_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="nveLoopbackIpRange",
        description="Typically Loopback1 IP Address Range",
        default="10.3.0.0/22",
    )
    anycast_rendezvous_point_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="anycastRendezvousPointIpRange",
        description="Anycast or Phantom RP IP Address Range",
        default="10.254.254.0/24",
    )
    intra_fabric_subnet_range: RequiredFabricIPv4CIDR = Field(
        alias="intraFabricSubnetRange",
        description="Address range for numbered and peer link SVI IPs",
        default="10.4.0.0/16",
    )

    # VNI / VLAN Ranges
    l2_vni_range: str = Field(
        alias="l2VniRange",
        description="Overlay network identifier range (1-16777214)",
        default="30000-49000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 16777214}},
    )
    l3_vni_range: str = Field(
        alias="l3VniRange",
        description="Overlay VRF identifier range (1-16777214)",
        default="50000-59000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 16777214}},
    )
    network_vlan_range: str = Field(
        alias="networkVlanRange",
        description="Per Switch Overlay Network VLAN Range (2-4094)",
        default="2300-2999",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    vrf_vlan_range: str = Field(
        alias="vrfVlanRange",
        description="Per Switch Overlay VRF VLAN Range (2-4094)",
        default="2000-2299",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )

    # VRF Lite
    sub_interface_dot1q_range: str = Field(
        alias="subInterfaceDot1qRange",
        description="Per aggregation dot1q range for VRF-Lite (2-4094)",
        default="2-511",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    vrf_lite_auto_config: VrfLiteAutoConfigEnum = Field(
        alias="vrfLiteAutoConfig",
        description="VRF Lite Inter-Fabric Connection Deployment Options",
        default=VrfLiteAutoConfigEnum.MANUAL,
    )
    vrf_lite_subnet_range: FabricIPv4CIDR = Field(
        alias="vrfLiteSubnetRange",
        description="P2P Interfabric Connection address range (CIDR v4)",
        default="10.33.0.0/16",
    )
    vrf_lite_subnet_target_mask: int = Field(
        alias="vrfLiteSubnetTargetMask",
        description="VRF Lite Subnet Mask",
        ge=8,
        le=31,
        default=30,
    )
    auto_unique_vrf_lite_ip_prefix: bool = Field(
        alias="autoUniqueVrfLiteIpPrefix",
        description="Unique IP prefix per VRF extension over VRF LITE IFC",
        default=False,
    )

    # Per-VRF Loopback
    per_vrf_loopback_auto_provision: bool = Field(
        alias="perVrfLoopbackAutoProvision",
        description="Auto provision IPv4 loopback on VTEP on VRF attachment",
        default=False,
    )
    per_vrf_loopback_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="perVrfLoopbackIpRange",
        description="Prefix pool for IPv4 loopback addresses on VTEPs per VRF",
        default="10.5.0.0/22",
    )
    # Banner
    banner: FabricCliText = Field(
        description="MOTD banner (delimiter char + message + delimiter)",
        default="",
    )

    # Bootstrap
    day0_bootstrap: bool = Field(
        alias="day0Bootstrap",
        description="Automatic IP Assignment For POAP",
        default=False,
    )
    local_dhcp_server: bool = Field(
        alias="localDhcpServer",
        description="Automatic IP Assignment For POAP from Local DHCP Server",
        default=False,
    )
    dhcp_protocol_version: DhcpProtocolVersionEnum = Field(
        alias="dhcpProtocolVersion",
        description="IP protocol version for Local DHCP Server",
        default=DhcpProtocolVersionEnum.DHCPV4,
    )
    dhcp_start_address: FabricDhcpGatewayAddress = Field(
        alias="dhcpStartAddress",
        description="DHCP Scope Start Address",
        default=None,
    )
    dhcp_end_address: FabricDhcpGatewayAddress = Field(
        alias="dhcpEndAddress",
        description="DHCP Scope End Address",
        default=None,
    )
    management_gateway: FabricDhcpGatewayAddress = Field(
        alias="managementGateway",
        description="Default Gateway For Management VRF",
        default=None,
    )
    management_ipv4_prefix: int = Field(
        alias="managementIpv4Prefix",
        description="Switch Mgmt IP Subnet Prefix (IPv4, 8-30)",
        ge=8,
        le=30,
        default=24,
    )
    management_ipv6_prefix: int = Field(
        alias="managementIpv6Prefix",
        description="Switch Mgmt IP Subnet Prefix (IPv6)",
        ge=64,
        le=126,
        default=64,
    )
    bootstrap_subnet_collection: list[BootstrapSubnetModel] = Field(
        alias="bootstrapSubnetCollection",
        description="List of IPv4/IPv6 subnets for bootstrap",
        default_factory=list,
    )

    # Backup
    real_time_backup: bool | None = Field(
        alias="realTimeBackup",
        description="Backup hourly only if config deployed since last backup",
        default=None,
    )
    scheduled_backup: bool | None = Field(
        alias="scheduledBackup",
        description="Enable daily backup at scheduled time",
        default=None,
    )
    scheduled_backup_time: ScheduledBackupTime = Field(
        alias="scheduledBackupTime",
        description="Backup time (UTC) in 24 hour format HH:MM",
        default=None,
    )

    # --- campusProperties (campus-specific fields) ---

    # Routing Protocol
    link_state_routing_protocol: CampusRoutingProtocolEnum = Field(
        alias="linkStateRoutingProtocol",
        description="Campus link-state routing protocol; the native template fixes this to OSPF.",
        default=CampusRoutingProtocolEnum.OSPF,
    )
    route_reflector_count: RouteReflectorCountEnum = Field(
        alias="routeReflectorCount",
        description="Number of spines acting as Route-Reflectors",
        default=RouteReflectorCountEnum.TWO,
    )
    bgp_ipv4_unicast_peering: bool = Field(
        alias="bgpIpv4UnicastPeering",
        description="Enable BGP IPv4 unicast session between RR and RR client",
        default=False,
    )
    bgp_fast_convergence: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="bgpFastConvergence",
        description="Enable immediate BGP failure detection and undampened next-hop updates (ND 4.3.1+)",
        default=False,
    )
    auto_bgp_neighbor_description: bool = Field(
        alias="autoBgpNeighborDescription",
        description="Generate BGP EVPN Neighbor Description",
        default=True,
    )

    # OSPF
    ospf_process_id: int = Field(
        alias="ospfProcessId",
        description="OSPF Process Id (for Nexus: OSPF Process Tag)",
        ge=1,
        le=65535,
        default=1,
    )
    ospf_area_id: FabricIPv4Address = Field(
        alias="ospfAreaId",
        description="OSPF Area Id in IP address format",
        min_length=1,
        max_length=15,
        default="0.0.0.0",
    )

    # IOS-XE Specific
    system_mtu: int = Field(
        alias="systemMtu",
        description="IOS XE System MTU",
        ge=1500,
        le=9198,
        default=1500,
    )
    vlan_trunking_protocol_mode: VlanTrunkingProtocolModeEnum = Field(
        alias="vlanTrunkingProtocolMode",
        description="VLAN Trunking Protocol Mode",
        default=VlanTrunkingProtocolModeEnum.OFF,
    )
    overlay_conversion: bool = Field(
        alias="overlayConversion",
        description="One-time conversion of existing VRFs/networks from IOS_XE templates to Universal templates",
        default=False,
    )
    ssh_bulk_mode: bool = Field(
        alias="sshBulkMode",
        description="Enable optimizations for bulk data transfer (IOS XE only)",
        default=False,
    )
    ssh_window_size: int = Field(
        alias="sshWindowSize",
        description="SSH window size (IOS XE only)",
        ge=131072,
        le=1073741824,
        default=131072,
    )
    ios_xe_banner: FabricCliText = Field(
        alias="iosXeBanner",
        description="MOTD banner for IOS XE (delimiter + message + delimiter)",
        default="",
    )

    # Extra Config (IOS-XE / NX-OS)
    ios_xe_leaf_freeform: FabricCliText | None = Field(
        alias="iosXeLeafFreeform",
        description="Additional CLIs for all leafs (from show run)",
        default=None,
    )
    extra_config_xe_spine: FabricCliText = Field(
        alias="extraConfigXeSpine",
        description="Additional CLIs for all spines (from show run)",
        default="",
    )
    extra_config_xe_intra_fabric_links: FabricCliText = Field(
        alias="extraConfigXeIntraFabricLinks",
        description="Additional CLIs for all intra-fabric links",
        default="",
    )

    # VRF Lite Auto
    auto_symmetric_vrf_lite: bool = Field(
        alias="autoSymmetricVrfLite",
        description="Auto-generate VRF LITE sub-interface and BGP peering on managed neighbor devices",
        default=False,
    )
    auto_vrf_lite_default_vrf: bool = Field(
        alias="autoVrfLiteDefaultVrf",
        description="Auto-generate Default VRF interface and BGP peering on VRF LITE IFC auto deployment",
        default=False,
    )
    auto_symmetric_default_vrf: bool = Field(
        alias="autoSymmetricDefaultVrf",
        description="Auto-generate Default VRF interface and BGP peering on managed neighbor devices",
        default=False,
    )
    default_vrf_redistribution_bgp_route_map: str = Field(
        alias="defaultVrfRedistributionBgpRouteMap",
        description="Route Map for redistributing BGP routes to IGP in default VRF",
        default="extcon-rmap-filter",
    )

    # Campus Misc
    domain_name: str = Field(
        alias="domainName",
        description="Domain name for DHCP server PnP block",
        default="",
        json_schema_extra={
            "nd_string_constraints": {
                "allow_empty": True,
                "pattern": r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,6}$",
            }
        },
    )
    inband_management: bool = Field(
        alias="inbandManagement",
        description="Manage switches with only Inband connectivity",
        default=False,
    )
    seed_switch_core_interfaces: list[FabricInterfaceName] = Field(
        alias="seedSwitchCoreInterfaces",
        description="Core-facing interface list on seed switch (N9K border gateway spine)",
        default_factory=list,
    )

    # Bootstrap Extra Config
    extra_config_xe_bootstrap: FabricCliText = Field(
        alias="extraConfigXeBootstrap",
        description="Additional CLIs during device bootup/login (IOS-XE, e.g. AAA/Radius)",
        default="",
    )
    extra_config_bootstrap_nxos_border_gateway: FabricCliText = Field(
        alias="extraConfigBootstrapNxosBorderGateway",
        description="Additional CLIs during device bootup/login for NX-OS border gateways",
        default="",
    )
    extra_config_nxos_border_gateway: FabricCliText = Field(
        alias="extraConfigNxosBorderGateway",
        description="Additional CLIs for all Border Gateways (from show run)",
        default="",
    )
    extra_config_nxos_intra_fabric_links: FabricCliText = Field(
        alias="extraConfigNxosIntraFabricLinks",
        description="Additional CLIs for all NX-OS intra-fabric links",
        default="",
    )

    @field_validator(
        "vpc_peer_link_vlan",
        "vpc_peer_link_port_channel_id",
        "vpc_domain_id_range",
        "l2_vni_range",
        "l3_vni_range",
        "network_vlan_range",
        "vrf_vlan_range",
        "sub_interface_dot1q_range",
    )
    @classmethod
    def validate_native_integer_ranges(cls, value: str, info: ValidationInfo) -> str:
        """Enforce exact Campus integer-range syntax and native bounds."""
        bounds = cls.model_fields[info.field_name].json_schema_extra["nd_integer_range"]
        return validate_bounded_integer_range(value, bounds["minimum"], bounds["maximum"], info.field_name)

    @field_validator("domain_name")
    @classmethod
    def validate_native_domain_name(cls, value: str, info: ValidationInfo) -> str:
        """Keep an empty domain clear while validating nonempty native names."""
        constraints = cls.model_fields[info.field_name].json_schema_extra["nd_string_constraints"]
        return validate_secret_string_constraints(value, info.field_name, constraints)

    @field_validator("multicast_group_subnet")
    @classmethod
    def validate_native_multicast_prefix(cls, value: str | None) -> str | None:
        """Enforce the Campus prefix bounds confirmed by both native controllers."""
        if value is not None and not 16 <= IPv4Interface(value).network.prefixlen <= 30:
            raise ValueError("Campus multicast group subnet prefix must be between 16 and 30")
        return value

    @model_validator(mode="wrap")
    @classmethod
    def reject_unsupported_public_management(cls, data: Any, handler: Any, info: ValidationInfo) -> Any:
        """Keep unsupported controller state opaque rather than writable public input."""
        if not isinstance(data, dict) or (info.context or {}).get("mode") == "response":
            return handler(data)
        excluded = cls._opaque_replacement_fields | {
            "netflow_settings",
            "per_vrf_loopback_auto_provision_ipv6",
            "per_vrf_loopback_ipv6_range",
        }
        supplied = {key for key in excluded.intersection(data) if data[key] is not None}
        if supplied:
            raise ValueError("Campus fields are not managed as public fabric parameters: " + ", ".join(sorted(supplied)))
        return handler(data)

    @field_validator("bgp_asn")
    @classmethod
    def validate_bgp_asn(cls, value: str | None) -> str | None:
        """
        # Summary

        Validate native decimal/asdot ASN syntax and normalize a decimal plus sign.

        ## Raises

        - `ValueError` - If the value does not match the expected ASN format
        """
        if value is not None and value.startswith("+") and not value[1:].isdigit():
            raise ValueError("A leading plus sign is only supported for decimal BGP ASNs")
        validate_bgp_asn_template_value(value)
        return value[1:] if value is not None and value.startswith("+") else value

    @field_validator("site_id")
    @classmethod
    def validate_site_id(cls, value: str | None) -> str | None:
        """Validate the Campus site ID accepted by the 4.2.1/4.3.1 schemas."""
        return validate_site_id_value(value)

    @field_validator("anycast_gateway_mac")
    @classmethod
    def validate_mac_address(cls, value: str) -> str:
        """Validate and normalize the anycast gateway MAC address."""
        return normalize_anycast_gateway_mac(value)


class CampusTelemetrySettingsModel(TelemetrySettingsModel):
    """Campus telemetry controls managed through fabric CRUD."""

    _argspec_exclude_fields: ClassVar[set[str]] = {"energy_management"}
    energy_management: ClassVar[None] = None

    @model_validator(mode="before")
    @classmethod
    def exclude_unmanaged_energy_settings(cls, data: Any, info: ValidationInfo) -> Any:
        """Discard dedicated-action response state and reject it as user configuration."""
        if not isinstance(data, dict):
            return data
        keys = {"energy_management", "energyManagement"}.intersection(data)
        if not keys:
            return data
        if (info.context or {}).get("mode") != "response":
            if any(data[key] is not None for key in keys):
                raise ValueError("energy_management is not managed by the Campus fabric module")
            return data
        return {key: value for key, value in data.items() if key not in keys}


class FabricCampusIbgpVxlanModel(FabricBaseModel):
    """
    # Summary

    Complete model for creating a new VXLAN Campus fabric.

    This model combines all necessary components for fabric creation including
    basic fabric properties, management settings, telemetry, and streaming configuration.

    ## Raises

    - `ValueError` - If required fields are missing or invalid
    - `TypeError` - If field types don't match expected types
    """

    _fabric_type: ClassVar[FabricTypeEnum] = FabricTypeEnum.CAMPUS_IBGP_VXLAN
    _argspec_exclude_fields: ClassVar[set[str]] = {"alert_suspend"}

    alert_suspend: ClassVar[None] = None
    telemetry_collection_type: TelemetryCollectionTypeEnum = Field(
        alias="telemetryCollectionType", description="Telemetry collection method.", default=TelemetryCollectionTypeEnum.IN_BAND
    )
    telemetry_settings: CampusTelemetrySettingsModel | None = Field(alias="telemetrySettings", description="Telemetry configuration", default=None)

    # Core Management Configuration
    management: CampusIbgpVxlanManagementModel | None = Field(description="Campus iBGP VXLAN management configuration", default=None)

    @model_validator(mode="before")
    @classmethod
    def exclude_unmanaged_alert_state(cls, data: Any, info: ValidationInfo) -> Any:
        """Keep dedicated alert actions outside public Campus fabric configuration."""
        if not isinstance(data, dict):
            return data
        keys = {"alert_suspend", "alertSuspend"}.intersection(data)
        if not keys:
            return data
        if (info.context or {}).get("mode") != "response":
            if any(data[key] is not None for key in keys):
                raise ValueError("alert_suspend is not managed by the Campus fabric module")
            return data
        return {key: value for key, value in data.items() if key not in keys}

    @field_validator("telemetry_settings", mode="before")
    @classmethod
    def use_campus_telemetry_settings(cls, value: Any, info: ValidationInfo) -> Any:
        """Narrow automatic shared settings without introducing an energy default."""
        if isinstance(value, dict) and value and set(value) <= {"energy_management", "energyManagement"} and (info.context or {}).get("mode") == "response":
            return None
        if isinstance(value, TelemetrySettingsModel) and not isinstance(value, CampusTelemetrySettingsModel):
            if "energy_management" in value.model_fields_set and (info.context or {}).get("mode") != "response":
                raise ValueError("energy_management is not managed by the Campus fabric module")
            return value.model_dump(exclude={"energy_management"}, exclude_unset=True)
        return value

    def get_diff(self, other: NDBaseModel, exclude_unset: bool = False) -> bool:
        """Ignore the inactive HTTP toggle only while effective NX-API is disabled."""
        if not isinstance(other, type(self)) or self.management is None or other.management is None:
            return super().get_diff(other, exclude_unset=exclude_unset)
        effective_nxapi = other.management.nxapi
        if exclude_unset and "nxapi" not in other.management.model_fields_set:
            effective_nxapi = self.management.nxapi
        if effective_nxapi is not False:
            return super().get_diff(other, exclude_unset=exclude_unset)

        comparison_existing = self.model_copy()
        comparison_proposed = other.model_copy()
        for comparison in (comparison_existing, comparison_proposed):
            management = comparison.management.model_copy()
            object.__setattr__(management, "nxapi_http", None)
            management.model_fields_set.discard("nxapi_http")
            object.__setattr__(comparison, "management", management)
        return super(FabricCampusIbgpVxlanModel, comparison_existing).get_diff(comparison_proposed, exclude_unset=exclude_unset)

    @classmethod
    def get_argument_spec(cls, *, include_defaults: bool = False) -> dict:
        """Expose gather-all without enabling gathered filtering."""
        argument_spec = super().get_argument_spec(include_defaults=include_defaults)
        argument_spec["state"]["choices"].append("gathered")
        return argument_spec

    def _post_validate_consistency(self) -> None:
        """Default the Campus site ID to the fabric BGP ASN."""
        super()._post_validate_consistency()
        default_site_id_from_bgp_asn(self.management)
