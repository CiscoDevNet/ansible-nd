# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Mike Wiebe (@mwiebe) <mwiebe@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from typing import Annotated, Any, ClassVar, Literal

from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.release_metadata import (
    NDMinimumVersion,
)

from ansible_collections.cisco.nd.plugins.module_utils.models.types import IPv6CIDR
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ConfigDict,
    Field,
    FieldSerializationInfo,
    SecretStr,
    StringConstraints,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.enums import (
    AimlQosPolicyEnum,
    AllowVlanOnLeafTorPairingEnum,
    BgpAuthenticationKeyTypeEnum,
    CoppPolicyEnum,
    DhcpProtocolVersionEnum,
    DlbMixedModeDefaultEnum,
    DlbModeEnum,
    FabricInterfaceTypeEnum,
    FabricTypeEnum,
    GreenfieldDebugFlagEnum,
    IsisLevelEnum,
    LinkStateRoutingProtocolEnum,
    MacsecAlgorithmEnum,
    MacsecCipherSuiteEnum,
    OverlayModeEnum,
    PowerRedundancyModeEnum,
    RendezvousPointCountEnum,
    RendezvousPointModeEnum,
    ReplicationModeEnum,
    RouteReflectorCountEnum,
    StpRootOptionEnum,
    TelemetryCollectionTypeEnum,
    TelemetryTrafficAnalyticsScopeEnum,
    UnderlayMulticastGroupAddressLimitEnum,
    VpcPeerKeepAliveOptionEnum,
    VrfLiteAutoConfigEnum,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_common import (
    BootstrapSubnetModel,
    FabricDhcpGatewayAddress,
    FabricIPv4Address,
    FabricIPv4CIDR,
    FabricManagementModel,
    FabricInterfaceName,
    KeychainKeyEntryModel,
    MulticastGroupSubnet,
    NetflowSettingsModel,
    normalize_anycast_gateway_mac,
    RequiredFabricBareIPv4Address,
    RequiredFabricIPv4Address,
    RequiredFabricIPv4CIDR,
    RequiredFabricIPv6Address,
    RequiredFabricIPv6CIDR,
    RequiredFabricIPv6MulticastGroupSubnet,
    RequiredFabricIPAddress,
    ScheduledBackupTime,
    TelemetryFlowCollectionModel,
    TelemetrySettingsModel,
    default_site_id_from_bgp_asn,
    validate_bgp_asn_value,
    validate_site_id_value,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_base import (
    FabricBaseModel,
    serialize_secret_value,
)

FabricCliText = Annotated[str, StringConstraints(strip_whitespace=False)]

"""
# Comprehensive Pydantic models for iBGP VXLAN fabric management via Nexus Dashboard

This module provides comprehensive Pydantic models for creating, updating, and deleting
iBGP VXLAN fabrics through the Nexus Dashboard (ND) API.

## Models Overview

- `FabricIbgpModel` - Complete fabric creation model
- `VxlanIbgpManagementModel` - iBGP VXLAN specific management settings

## Usage

```python
# Create a new iBGP VXLAN fabric
fabric_data = {
    "name": "MyFabric",
    "location": {"latitude": 37.7749, "longitude": -122.4194},
    "management": {
        "type": "vxlanIbgp",
        "bgp_asn": "65001",
    }
}
fabric = FabricIbgpModel(**fabric_data)
```
"""


class VxlanIbgpManagementModel(FabricManagementModel):
    """
    # Summary

    Comprehensive iBGP VXLAN fabric management configuration.

    This model contains all settings specific to iBGP VXLAN fabric types including
    overlay configuration, underlay routing, multicast settings, and advanced features.

    ## Raises

    - `ValueError` - If BGP ASN, VLAN ranges, or IP ranges are invalid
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
    # Both supported Easy_Fabric releases expose dual-stack management inputs.
    ipv6_management_minimum_nd_version: ClassVar[str | None] = None

    reverse_diff_defaults: ClassVar[dict[str, object]] = {
        "vrfLiteIpv6SubnetRange": "fd00::a33:0/112",
        "vrfLiteIpv6SubnetTargetMask": 126,
    }

    # Fabric Designer settings and hidden Hypershield proxy settings are not
    # public parameters. Preserve their writable response state on replacement.
    _opaque_replacement_fields: ClassVar[set[str]] = {
        "borderCount",
        "breakoutSpineInterfaces",
        "designerUseRobotPassword",
        "fabricDesignSettings",
        "fabricDesigner",
        "hypershieldConnectivityProxyServer",
        "hypershieldConnectivityProxyServerPort",
        "leafCount",
        "spineCount",
    }
    replacement_preserve_fields: ClassVar[set[str]] = _opaque_replacement_fields | {"mvpnVrfRouteImportIdRange"}
    replacement_preserve_secret_fields: ClassVar[set[str]] = set()
    config_exclude_fields: ClassVar[set[str]] = _opaque_replacement_fields

    empty_string_means_unset: ClassVar[bool] = True

    @model_validator(mode="before")
    @classmethod
    def strip_read_only_security_group_status(cls, data: Any, info: ValidationInfo) -> Any:
        """Discard ND's read-only security-group status on response parsing."""
        if not isinstance(data, dict) or (info.context or {}).get("mode") != "response":
            return data
        cleaned = dict(data)
        cleaned.pop("securityGroupStatus", None)
        cleaned.pop("security_group_status", None)
        return cleaned

    # Fabric Type (required for discriminated union)
    type: Literal[FabricTypeEnum.VXLAN_IBGP] = Field(description="Type of the fabric", default=FabricTypeEnum.VXLAN_IBGP)

    # Core iBGP Configuration
    bgp_asn: str | None = Field(
        alias="bgpAsn",
        description="Autonomous system number 1-4294967295 | 1-65535[.0-65535]",
        default=None,
    )
    site_id: str | None = Field(
        alias="siteId",
        description="EVPN Multi-Site ID. Defaults from BGP ASN for creation/exact state; omitted merged update preserves existing ID.",
        default=None,
    )

    # Name under management section is optional — propagated from FabricIbgpModel.fabric_name during validation
    name: str | None = Field(description="Fabric name", min_length=1, max_length=64, default=None)

    # Fabric Designer settings remain intentionally unsupported. VRF Lite IPv6
    # addressing is regular fabric configuration and is user-manageable.
    vrf_lite_ipv6_subnet_range: IPv6CIDR = Field(
        alias="vrfLiteIpv6SubnetRange",
        description="IPv6 address range for VRF Lite point-to-point connections",
        default=None,
    )
    vrf_lite_ipv6_subnet_target_mask: int | None = Field(
        alias="vrfLiteIpv6SubnetTargetMask",
        description="IPv6 VRF Lite subnet mask length",
        ge=112,
        le=127,
        default=None,
    )

    # Protocols and Resources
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
        description="Address range to assign numbered and peer link SVI IPs",
        default="10.4.0.0/16",
    )

    # VLAN and VNI Ranges
    l2_vni_range: str = Field(
        alias="l2VniRange",
        description="Overlay network identifier range (minimum: 1, maximum: 16777214)",
        default="30000-49000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 16777214}},
    )
    l3_vni_range: str = Field(
        alias="l3VniRange",
        description="Overlay VRF identifier range (minimum: 1, maximum: 16777214)",
        default="50000-59000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 16777214}},
    )
    network_vlan_range: str = Field(
        alias="networkVlanRange",
        description="Per Switch Overlay Network VLAN Range (minimum: 2, maximum: 4094)",
        default="2300-2999",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    vrf_vlan_range: str = Field(
        alias="vrfVlanRange",
        description="Per Switch Overlay VRF VLAN Range (minimum: 2, maximum: 4094)",
        default="2000-2299",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )

    # Overlay Configuration
    overlay_mode: OverlayModeEnum = Field(
        alias="overlayMode",
        description="Overlay Mode. VRF/Network configuration using config-profile or CLI",
        default=OverlayModeEnum.CLI,
        json_schema_extra={
            "wire_value_map": {
                OverlayModeEnum.CLI.value: "cli",
                OverlayModeEnum.CONFIG_PROFILE.value: "configProfile",
            }
        },
    )
    replication_mode: ReplicationModeEnum = Field(
        alias="replicationMode",
        description="Replication Mode for BUM Traffic",
        default=ReplicationModeEnum.MULTICAST,
    )
    multicast_group_subnet: MulticastGroupSubnet = Field(
        alias="multicastGroupSubnet",
        description=("Multicast pool prefix between 8 to 30. A multicast group ipv4 from this pool is used for BUM traffic for each overlay network."),
        default="239.1.1.0/25",
    )
    auto_generate_multicast_group_address: bool = Field(
        alias="autoGenerateMulticastGroupAddress",
        description="Generate a new multicast group address from the multicast pool using a round-robin approach",
        default=False,
    )
    underlay_multicast_group_address_limit: UnderlayMulticastGroupAddressLimitEnum = Field(
        alias="underlayMulticastGroupAddressLimit",
        description=("The maximum supported value is 128 for NX-OS version 10.2(1) or earlier and 512 for versions above 10.2(1)"),
        default=UnderlayMulticastGroupAddressLimitEnum.V_128,
    )
    tenant_routed_multicast: bool = Field(
        alias="tenantRoutedMulticast",
        description="For Overlay ipv4 Multicast Support In VXLAN Fabrics",
        default=False,
    )

    # Underlay Configuration
    link_state_routing_protocol: LinkStateRoutingProtocolEnum = Field(
        alias="linkStateRoutingProtocol",
        description="Underlay Routing Protocol.  Used for Spine-Leaf Connectivity",
        default=LinkStateRoutingProtocolEnum.OSPF,
        json_schema_extra={
            "wire_value_map": {
                LinkStateRoutingProtocolEnum.OSPF.value: "ospf",
                LinkStateRoutingProtocolEnum.ISIS.value: "is-is",
            }
        },
    )
    ospf_area_id: FabricIPv4Address = Field(
        alias="ospfAreaId",
        description="OSPF Area Id in IP address format",
        min_length=1,
        max_length=15,
        default="0.0.0.0",
    )
    fabric_interface_type: FabricInterfaceTypeEnum = Field(
        alias="fabricInterfaceType",
        description="Numbered(Point-to-Point) or unNumbered",
        default=FabricInterfaceTypeEnum.P2P,
    )

    # Advanced Features
    target_subnet_mask: int = Field(
        alias="targetSubnetMask",
        description="Mask for underlay subnet IP range",
        ge=30,
        le=31,
        default=30,
    )
    anycast_gateway_mac: str = Field(
        alias="anycastGatewayMac",
        description="Shared anycast gateway MAC address for all VTEPs",
        default="2020.0000.00aa",
    )
    fabric_mtu: int = Field(
        alias="fabricMtu",
        description="Intra Fabric Interface MTU. Must be an even number",
        ge=576,
        le=9216,
        multiple_of=2,
        default=9216,
    )
    l2_host_interface_mtu: int = Field(
        alias="l2HostInterfaceMtu",
        description="Layer 2 host interface MTU. Must be an even number",
        ge=1500,
        le=9216,
        default=9216,
    )

    # vPC Configuration
    vpc_domain_id_range: str = Field(
        alias="vpcDomainIdRange",
        description="vPC Domain id range (minimum: 1, maximum: 1000) to use for new pairings",
        default="1-1000",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 1000}},
    )
    vpc_peer_link_vlan: str = Field(
        alias="vpcPeerLinkVlan",
        description="VLAN range (minimum: 2, maximum: 4094) for vPC Peer Link SVI",
        default="3600",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    vpc_peer_link_enable_native_vlan: bool = Field(
        alias="vpcPeerLinkEnableNativeVlan",
        description="Enable vPC Peer Link for Native Vlan",
        default=False,
    )
    vpc_peer_keep_alive_option: VpcPeerKeepAliveOptionEnum = Field(
        alias="vpcPeerKeepAliveOption",
        description="Use vPC Peer Keep Alive with Loopback or Management",
        default=VpcPeerKeepAliveOptionEnum.MANAGEMENT,
    )
    vpc_auto_recovery_timer: int = Field(
        alias="vpcAutoRecoveryTimer",
        description="vPC auto recovery timer (in seconds)",
        ge=240,
        le=3600,
        default=360,
    )
    vpc_delay_restore_timer: int = Field(
        alias="vpcDelayRestoreTimer",
        description="vPC delay restore timer (in seconds)",
        ge=1,
        le=3600,
        default=150,
    )

    # Loopback Configuration
    bgp_loopback_id: int = Field(
        alias="bgpLoopbackId",
        description="Underlay Routing Loopback Id",
        ge=0,
        le=1023,
        default=0,
    )
    nve_loopback_id: int = Field(
        alias="nveLoopbackId",
        description="Underlay VTEP loopback Id associated with the Network Virtualization Edge (nve) interface",
        ge=0,
        le=1023,
        default=1,
    )
    route_reflector_count: RouteReflectorCountEnum = Field(
        alias="routeReflectorCount",
        description="Number of spines acting as Route-Reflectors",
        default=RouteReflectorCountEnum.TWO,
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

    # Optional Advanced Settings
    performance_monitoring: bool = Field(
        alias="performanceMonitoring",
        description=("If enabled, switch metrics are collected through periodic SNMP polling. Alternative to real-time telemetry"),
        default=False,
    )
    tenant_dhcp: bool = Field(alias="tenantDhcp", description="Enable Tenant DHCP", default=True)
    advertise_physical_ip: bool = Field(
        alias="advertisePhysicalIp",
        description="For Primary VTEP IP Advertisement As Next-Hop Of Prefix Routes",
        default=False,
    )
    advertise_physical_ip_on_border: bool = Field(
        alias="advertisePhysicalIpOnBorder",
        description=("Enable advertise-pip on vPC borders and border gateways only. Applicable only when vPC advertise-pip is not enabled"),
        default=True,
    )

    # Protocol Settings
    bgp_authentication: bool = Field(
        alias="bgpAuthentication",
        description="Enables or disables the BGP authentication",
        default=False,
    )
    bgp_authentication_key_type: BgpAuthenticationKeyTypeEnum = Field(
        alias="bgpAuthenticationKeyType",
        description="BGP key encryption type: 3 - 3DES, 6 - Cisco type 6, 7 - Cisco type 7",
        default=BgpAuthenticationKeyTypeEnum.THREE_DES,
    )
    bfd: bool = Field(description="Enable BFD.  Valid for IPv4 Underlay only", default=False)
    bfd_ibgp: bool = Field(alias="bfdIbgp", description="Enable BFD For iBGP", default=False)

    # Management Settings
    nxapi: bool = Field(description="Enable NX-API over HTTPS", default=True)
    nxapi_http: bool = Field(alias="nxapiHttp", description="Enable NX-API over HTTP", default=True)
    nxapi_https_port: int = Field(
        alias="nxapiHttpsPort",
        description="HTTPS port for NX-API",
        ge=1,
        le=65535,
        default=443,
    )
    nxapi_http_port: int = Field(
        alias="nxapiHttpPort",
        description="HTTP port for NX-API",
        ge=1,
        le=65535,
        default=80,
    )

    # Bootstrap Settings
    day0_bootstrap: bool = Field(
        alias="day0Bootstrap",
        description="Automatic IP Assignment For POAP",
        default=False,
    )
    bootstrap_subnet_collection: list[BootstrapSubnetModel] = Field(
        alias="bootstrapSubnetCollection",
        description="List of IPv4 or IPv6 subnets to be used for bootstrap",
        default_factory=list,
    )

    # Netflow Settings
    netflow_settings: NetflowSettingsModel = Field(
        alias="netflowSettings",
        description="Settings associated with netflow",
        default_factory=NetflowSettingsModel,
    )

    # Multicast Settings
    rendezvous_point_count: RendezvousPointCountEnum = Field(
        alias="rendezvousPointCount",
        description="Number of spines acting as Rendezvous-Points (RPs)",
        default=RendezvousPointCountEnum.TWO,
    )
    rendezvous_point_loopback_id: int = Field(
        alias="rendezvousPointLoopbackId",
        description="Rendezvous point loopback Id",
        ge=0,
        le=1023,
        default=254,
    )

    # System Settings
    snmp_trap: bool = Field(
        alias="snmpTrap",
        description="Configure ND as a receiver for SNMP traps",
        default=True,
    )
    cdp: bool = Field(description="Enable CDP on management interface", default=False)
    real_time_interface_statistics_collection: bool = Field(
        alias="realTimeInterfaceStatisticsCollection",
        description="Enable Real Time Interface Statistics Collection. Valid for NX-OS only",
        default=False,
    )
    tcam_allocation: bool = Field(
        alias="tcamAllocation",
        description="TCAM commands are automatically generated for VxLAN and vPC Fabric Peering when Enabled",
        default=True,
    )

    # vPC Extended Configuration
    vpc_peer_link_port_channel_id: str = Field(
        alias="vpcPeerLinkPortChannelId",
        description="vPC Peer Link Port Channel ID (minimum: 1, maximum: 4096)",
        default="500",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 4096}},
    )
    vpc_ipv6_neighbor_discovery_sync: bool = Field(
        alias="vpcIpv6NeighborDiscoverySync",
        description="Enable IPv6 ND synchronization between vPC peers",
        default=True,
    )
    vpc_layer3_peer_router: bool = Field(
        alias="vpcLayer3PeerRouter",
        description="Enable Layer-3 Peer-Router on all Leaf switches",
        default=True,
    )
    vpc_tor_delay_restore_timer: int = Field(
        alias="vpcTorDelayRestoreTimer",
        description="vPC delay restore timer for ToR switches (in seconds)",
        default=30,
        ge=1,
        le=3600,
    )
    fabric_vpc_domain_id: bool = Field(
        alias="fabricVpcDomainId",
        description="Enable the same vPC Domain Id for all vPC Pairs.  Not Recommended.",
        default=False,
    )
    shared_vpc_domain_id: int = Field(
        alias="sharedVpcDomainId",
        description="vPC Domain Id to be used on all vPC pairs",
        default=1,
        ge=1,
        le=1000,
    )
    fabric_vpc_qos: bool = Field(
        alias="fabricVpcQos",
        description="Qos on spines for guaranteed delivery of vPC Fabric Peering communication",
        default=False,
    )
    fabric_vpc_qos_policy_name: str = Field(
        alias="fabricVpcQosPolicyName",
        description="Qos Policy name should be same on all spines",
        default="spine_qos_for_fabric_vpc_peering",
        max_length=40,
        min_length=1,
    )
    enable_peer_switch: bool = Field(
        alias="enablePeerSwitch",
        description="Enable the vPC peer-switch feature on ToR switches",
        default=False,
    )

    # Bootstrap / Day-0 / DHCP
    local_dhcp_server: bool = Field(
        alias="localDhcpServer",
        description="Automatic IP Assignment For POAP From Local DHCP Server",
        default=False,
    )
    dhcp_protocol_version: DhcpProtocolVersionEnum = Field(
        alias="dhcpProtocolVersion",
        description="IP protocol version for Local DHCP Server",
        default=DhcpProtocolVersionEnum.DHCPV4,
    )
    dhcp_start_address: FabricDhcpGatewayAddress = Field(
        alias="dhcpStartAddress",
        description="DHCP Scope Start Address For Switch POAP",
        default=None,
    )
    dhcp_end_address: FabricDhcpGatewayAddress = Field(
        alias="dhcpEndAddress",
        description="DHCP Scope End Address For Switch POAP",
        default=None,
    )
    management_gateway: FabricDhcpGatewayAddress = Field(
        alias="managementGateway",
        description="Default Gateway For Management VRF On The Switch",
        default=None,
    )
    management_ipv4_prefix: int = Field(
        alias="managementIpv4Prefix",
        description="Switch Mgmt IP Subnet Prefix if ipv4",
        ge=8,
        le=30,
        default=24,
    )
    management_ipv6_prefix: int = Field(
        alias="managementIpv6Prefix",
        description="Switch Management IP Subnet Prefix if ipv6",
        default=64,
        ge=64,
        le=126,
    )
    extra_config_nxos_bootstrap: str = Field(
        alias="extraConfigNxosBootstrap",
        description="Additional CLIs required during device bootup/login e.g. AAA/Radius",
        default="",
    )
    unnumbered_bootstrap_loopback_id: int = Field(
        alias="unNumberedBootstrapLoopbackId",
        description="Bootstrap Seed Switch Loopback Interface ID",
        default=253,
        ge=0,
        le=1023,
    )
    unnumbered_dhcp_start_address: FabricIPv4Address = Field(
        alias="unNumberedDhcpStartAddress",
        description="IPv4 Switch Loopback DHCP Scope Start Address. Must be a subset of IGP/BGP Loopback Prefix Pool",
        default=None,
    )
    unnumbered_dhcp_end_address: FabricIPv4Address = Field(
        alias="unNumberedDhcpEndAddress",
        description="IPv4 Switch Loopback DHCP Scope End Address. Must be a subset of IGP/BGP Loopback Prefix Pool",
        default=None,
    )
    inband_management: bool = Field(
        alias="inbandManagement",
        description="Manage switches with only Inband connectivity",
        default=False,
    )
    inband_dhcp_servers: list[RequiredFabricIPv4Address] = Field(
        alias="inbandDhcpServers",
        description="List of external DHCP server IPv4 addresses (maximum 3)",
        max_length=3,
        default_factory=list,
    )
    seed_switch_core_interfaces: list[FabricInterfaceName] = Field(
        alias="seedSwitchCoreInterfaces",
        description="Seed switch fabric interfaces. Core-facing interface list on seed switch",
        default_factory=list,
    )
    spine_switch_core_interfaces: list[FabricInterfaceName] = Field(
        alias="spineSwitchCoreInterfaces",
        description="Spine switch fabric interfaces. Core-facing interface list on all spines",
        default_factory=list,
    )

    # Backup / Restore
    real_time_backup: bool | None = Field(
        alias="realTimeBackup",
        description="Backup hourly only if there is any config deployment since last backup",
        default=False,
    )
    scheduled_backup: bool | None = Field(
        alias="scheduledBackup",
        description="Enable backup at the specified time daily",
        default=False,
    )
    scheduled_backup_time: ScheduledBackupTime = Field(
        alias="scheduledBackupTime",
        description="Time (UTC) in 24 hour format to take a daily backup if enabled (00:00 to 23:59)",
        default=None,
    )

    # IPv6 / Dual-Stack
    underlay_ipv6: bool = Field(
        alias="underlayIpv6",
        description="If not enabled, IPv4 underlay is used",
        default=False,
    )
    ipv6_multicast_group_subnet: RequiredFabricIPv6MulticastGroupSubnet = Field(
        alias="ipv6MulticastGroupSubnet",
        description="IPv6 Multicast address with prefix 112 to 128",
        default="ff1e::/121",
    )
    tenant_routed_multicast_ipv6: bool = Field(
        alias="tenantRoutedMulticastIpv6",
        description="For Overlay IPv6 Multicast Support In VXLAN Fabrics",
        default=False,
    )
    ipv6_link_local: bool = Field(
        alias="ipv6LinkLocal",
        description="If not enabled, Spine-Leaf interfaces will use global IPv6 addresses",
        default=True,
    )
    ipv6_subnet_target_mask: int = Field(
        alias="ipv6SubnetTargetMask",
        description="Mask for Underlay Subnet IPv6 Range",
        default=126,
        ge=126,
        le=127,
    )
    ipv6_subnet_range: RequiredFabricIPv6CIDR = Field(
        alias="ipv6SubnetRange",
        description="Underlay Subnet ipv6 range to assign Numbered and Peer Link SVI IPs",
        default="fd00::a04:0/112",
    )
    bgp_loopback_ipv6_range: RequiredFabricIPv6CIDR = Field(
        alias="bgpLoopbackIpv6Range",
        description="Typically Loopback0 IPv6 Address Range",
        default="fd00::a02:0/119",
    )
    nve_loopback_ipv6_range: RequiredFabricIPv6CIDR = Field(
        alias="nveLoopbackIpv6Range",
        description="Typically Loopback1 and Anycast Loopback IPv6 Address Range",
        default="fd00::a03:0/118",
    )
    ipv6_anycast_rendezvous_point_ip_range: RequiredFabricIPv6CIDR = Field(
        alias="ipv6AnycastRendezvousPointIpRange",
        description="Anycast RP IPv6 Address Range",
        default="fd00::254:254:0/118",
    )

    # Multicast / Rendezvous Point Extended
    mvpn_vrf_route_import_id: bool = Field(
        alias="mvpnVrfRouteImportId",
        description="Enable MVPN VRI ID Generation For Tenant Routed Multicast With IPv4 Underlay",
        default=True,
    )
    mvpn_vrf_route_import_id_range: str | None = Field(
        alias="mvpnVrfRouteImportIdRange",
        description=(
            "MVPN VRI ID (minimum: 1, maximum: 65535) for vPC, applicable when TRM enabled with IPv6 underlay, or "
            "mvpnVrfRouteImportId enabled with IPv4 underlay"
        ),
        default=None,
        pattern="^(\\d{1,5}|[1-9]\\d{0,4}-[1-9]\\d{0,4})(,(\\d{1,5}|[1-9]\\d{0,4}-[1-9]\\d{0,4}))*$",
    )
    vrf_route_import_id_reallocation: bool = Field(
        alias="vrfRouteImportIdReallocation",
        description="One time VRI ID re-allocation based on 'MVPN VRI ID Range'",
        default=False,
    )
    l3vni_multicast_group: RequiredFabricBareIPv4Address = Field(
        alias="l3vniMulticastGroup",
        description="Default Underlay Multicast group IPv4 address assigned for every overlay VRF",
        default="239.1.1.0",
    )
    l3_vni_ipv6_multicast_group: RequiredFabricIPv6Address = Field(
        alias="l3VniIpv6MulticastGroup",
        description="Default Underlay Multicast group IPv6 address assigned for every overlay VRF",
        default="ff1e::",
    )
    rendezvous_point_mode: RendezvousPointModeEnum = Field(
        alias="rendezvousPointMode",
        description="Multicast rendezvous point Mode. For IPv6 underlay, please use asm only",
        default=RendezvousPointModeEnum.ASM,
    )
    phantom_rendezvous_point_loopback_id1: int = Field(
        alias="phantomRendezvousPointLoopbackId1",
        description="Underlay phantom rendezvous point loopback primary Id for PIM Bidir deployments",
        default=2,
        ge=0,
        le=1023,
    )
    phantom_rendezvous_point_loopback_id2: int = Field(
        alias="phantomRendezvousPointLoopbackId2",
        description="Underlay phantom rendezvous point loopback secondary Id for PIM Bidir deployments",
        default=3,
        ge=0,
        le=1023,
    )
    phantom_rendezvous_point_loopback_id3: int = Field(
        alias="phantomRendezvousPointLoopbackId3",
        description="Underlay phantom rendezvous point loopback tertiary Id for PIM Bidir deployments",
        default=4,
        ge=0,
        le=1023,
    )
    phantom_rendezvous_point_loopback_id4: int = Field(
        alias="phantomRendezvousPointLoopbackId4",
        description="Underlay phantom rendezvous point loopback quaternary Id for PIM Bidir deployments",
        default=5,
        ge=0,
        le=1023,
    )
    anycast_loopback_id: int = Field(
        alias="anycastLoopbackId",
        description="Underlay Anycast Loopback Id.  Used for vPC Peering in VXLANv6 Fabrics",
        default=10,
        ge=0,
        le=1023,
    )

    # VRF Lite / Sub-Interface
    sub_interface_dot1q_range: str = Field(
        alias="subInterfaceDot1qRange",
        description="Per aggregation dot1q range for VRF-Lite connectivity (minimum: 2, maximum: 4093)",
        default="2-511",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4093}},
    )
    vrf_lite_auto_config: VrfLiteAutoConfigEnum = Field(
        alias="vrfLiteAutoConfig",
        description=(
            "VRF Lite Inter-Fabric Connection Deployment Options. If 'back2BackAndToExternal' is selected, VRF Lite "
            "IFCs are auto created between border devices of two Easy Fabrics, and between border devices in Easy "
            "Fabric and edge routers in External Fabric. The IP address is taken from the 'VRF Lite Subnet IP Range' "
            "pool."
        ),
        default=VrfLiteAutoConfigEnum.MANUAL,
    )
    vrf_lite_subnet_range: FabricIPv4CIDR = Field(
        alias="vrfLiteSubnetRange",
        description="Address range to assign P2P Interfabric Connections",
        default="10.33.0.0/16",
    )
    vrf_lite_subnet_target_mask: int = Field(
        alias="vrfLiteSubnetTargetMask",
        description="VRF Lite Subnet Mask",
        default=30,
        ge=8,
        le=31,
    )
    auto_unique_vrf_lite_ip_prefix: bool = Field(
        alias="autoUniqueVrfLiteIpPrefix",
        description=(
            "When enabled, IP prefix allocated to the VRF LITE IFC is not reused on VRF extension over VRF LITE IFC. "
            "Instead, unique IP Subnet is allocated for each VRF extension over VRF LITE IFC."
        ),
        default=False,
    )
    auto_symmetric_vrf_lite: bool = Field(
        alias="autoSymmetricVrfLite",
        description=(
            "Whether to auto generate VRF LITE sub-interface and BGP peering configuration on managed "
            "neighbor devices. If set, auto created VRF Lite IFC links will have "
            "'Auto Deploy for Peer' enabled."
        ),
        default=False,
    )
    auto_vrf_lite_default_vrf: bool = Field(
        alias="autoVrfLiteDefaultVrf",
        description=(
            "For ipv4 underlay, whether to auto generate BGP peering in Default VRF for VRF Lite IFC auto deployment "
            "option. If set, will auto create VRF Lite Inter-Fabric links with 'Auto Deploy Default VRF' knob enabled"
        ),
        default=False,
    )
    auto_symmetric_default_vrf: bool = Field(
        alias="autoSymmetricDefaultVrf",
        description=(
            "Whether to auto generate Default VRF interface and BGP peering configuration on managed neighbor devices. "
            "If set, auto created VRF Lite IFC links will have 'Auto Deploy Default VRF for Peer' enabled."
        ),
        default=False,
    )
    default_vrf_redistribution_bgp_route_map: str = Field(
        alias="defaultVrfRedistributionBgpRouteMap",
        description=("Route Map used to redistribute BGP routes to IGP in default vrf in auto created VRF Lite IFC links"),
        default="extcon-rmap-filter",
    )

    # Per-VRF Loopback
    per_vrf_loopback_auto_provision: bool = Field(
        alias="perVrfLoopbackAutoProvision",
        description=(
            "Auto provision an IPv4 loopback on a VTEP on VRF attachment. Note: Enabling this option auto-provisions "
            "loopback on existing VRF attachments and also when Edit, QuickAttach, or Multiattach actions are "
            "performed. Provisioned loopbacks cannot be deleted until VRFs are unattached."
        ),
        default=False,
    )
    per_vrf_loopback_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="perVrfLoopbackIpRange",
        description="Prefix pool to assign IPv4 addresses to loopbacks on VTEPs on a per VRF basis",
        default="10.5.0.0/22",
    )
    per_vrf_loopback_auto_provision_ipv6: bool = Field(
        alias="perVrfLoopbackAutoProvisionIpv6",
        description="Auto provision an IPv6 loopback on a VTEP on VRF attachment.",
        default=False,
    )
    per_vrf_loopback_ipv6_range: RequiredFabricIPv6CIDR = Field(
        alias="perVrfLoopbackIpv6Range",
        description="Prefix pool to assign IPv6 addresses to loopbacks on VTEPs on a per VRF basis",
        default="fd00::a05:0/112",
    )
    per_vrf_unique_loopback_auto_provision: bool = Field(
        alias="perVrfUniqueLoopbackAutoProvision",
        description=(
            "Auto provision a unique IPV4 loopback on a VTEP on VRF attachment. Note: Enabling this option "
            "auto-provisions unique loopback in the fabric per request. This option and per VRF per VTEP loopback "
            "auto-provisioning are mutually exclusive. Provisioned unique loopbacks will be released upon VRF "
            "unattachment or per request."
        ),
        default=False,
    )
    per_vrf_unique_loopback_ip_range: FabricIPv4CIDR = Field(
        alias="perVrfUniqueLoopbackIpRange",
        description="Prefix pool to assign unique IPv4 addresses to loopbacks on VTEPs on a per VRF basis",
        default="10.6.0.0/22",
    )
    per_vrf_unique_loopback_auto_provision_v6: bool = Field(
        alias="perVrfUniqueLoopbackAutoProvisionV6",
        description="Auto provision a unique IPV6 loopback on a VTEP on VRF attachment.",
        default=False,
    )
    per_vrf_unique_loopback_ipv6_range: IPv6CIDR = Field(
        alias="perVrfUniqueLoopbackIpv6Range",
        description="Prefix pool to assign unique IPv6 addresses to loopbacks on VTEPs on a per VRF basis",
        default="fd00::a06:0/112",
    )

    # Authentication — BGP Extended
    bgp_authentication_key: SecretStr | None = Field(
        alias="bgpAuthenticationKey",
        description="Encrypted BGP authentication key based on type",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {"min_length": 1, "max_length": 256},
            "nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}],
        },
    )

    # Authentication — PIM
    pim_hello_authentication: bool = Field(
        alias="pimHelloAuthentication",
        description="Valid for IPv4 Underlay only",
        default=False,
    )
    pim_hello_authentication_key: SecretStr | None = Field(
        alias="pimHelloAuthenticationKey",
        description="3DES Encrypted",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {"min_length": 1, "max_length": 256},
            "nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}],
        },
    )

    # Authentication — BFD
    bfd_authentication: bool = Field(
        alias="bfdAuthentication",
        description="Enable BFD Authentication.  Valid for P2P Interfaces only",
        default=False,
    )
    bfd_authentication_key_id: int = Field(
        alias="bfdAuthenticationKeyId",
        description="BFD Authentication Key ID",
        ge=1,
        le=255,
        default=100,
    )
    bfd_authentication_key: SecretStr | None = Field(
        alias="bfdAuthenticationKey",
        description="Encrypted SHA1 secret value",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {"min_length": 1, "max_length": 40},
            "nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}],
        },
    )
    bfd_ospf: bool = Field(alias="bfdOspf", description="Enable BFD For OSPF", default=False)
    bfd_isis: bool = Field(alias="bfdIsis", description="Enable BFD For ISIS", default=False)
    bfd_pim: bool = Field(alias="bfdPim", description="Enable BFD For PIM", default=False)

    # Authentication — OSPF
    ospf_authentication: bool = Field(
        alias="ospfAuthentication",
        description="Enable OSPF Authentication",
        default=False,
    )
    ospf_authentication_key_id: int = Field(
        alias="ospfAuthenticationKeyId",
        description="(Min:0, Max:255)",
        default=127,
        ge=0,
        le=255,
    )
    ospf_authentication_key: SecretStr | None = Field(
        alias="ospfAuthenticationKey",
        description="OSPF Authentication Key.  3DES Encrypted",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {"min_length": 1, "max_length": 256},
            "nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}],
        },
    )

    # IS-IS
    isis_level: IsisLevelEnum = Field(alias="isisLevel", description="IS-IS Level", default=IsisLevelEnum.LEVEL_2)
    isis_area_number: str = Field(
        alias="isisAreaNumber",
        pattern=r"^[a-fA-F0-9]{4}$",
        description=(
            "NET in form of XX.<4-hex-digit Custom Area Number>.XXXX.XXXX.XXXX.00, default Area Number "
            "is 0001. If area number in existing NETs matches the previous area number set in fabric "
            "settings and is different from the "
            "current area number, these NETs will be updated by Recalculate and Deploy."
        ),
        default="0001",
    )
    isis_point_to_point: bool = Field(
        alias="isisPointToPoint",
        description="This will enable network point-to-point on fabric interfaces which are numbered",
        default=True,
    )
    isis_authentication: bool = Field(
        alias="isisAuthentication",
        description="Enable IS-IS Authentication",
        default=False,
    )
    isis_authentication_keychain_name: str | None = Field(
        alias="isisAuthenticationKeychainName",
        description="IS-IS Authentication Keychain Name",
        default=None,
        json_schema_extra={"nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}]},
        max_length=63,
        min_length=1,
    )
    isis_authentication_keychain_key_id: int = Field(
        alias="isisAuthenticationKeychainKeyId",
        description="IS-IS Authentication Key ID",
        default=127,
        ge=0,
        le=65535,
    )
    isis_authentication_key: SecretStr | None = Field(
        alias="isisAuthenticationKey",
        description="IS-IS Authentication Key.  Cisco Type 7 Encrypted",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {"min_length": 1, "max_length": 255},
            "nd_release_constraints": [{"minimum_version": "4.3.1", "pattern": "^\\S+$"}],
        },
    )
    isis_overload: bool = Field(
        alias="isisOverload",
        description="Set IS-IS Overload Bit.  When enabled, set the overload bit for an elapsed time after a reload",
        default=True,
    )
    isis_overload_elapse_time: int = Field(
        alias="isisOverloadElapseTime",
        description="IS-IS Overload Bit Elapsed Time. Clear the overload bit after an elapsed time in seconds",
        ge=5,
        le=86400,
        default=60,
    )

    # MACsec
    macsec: bool = Field(
        description=(
            "Enable MACsec in the fabric. MACsec fabric parameters are used for configuring MACsec on a fabric link if MACsec is enabled on the link."
        ),
        default=False,
    )
    macsec_cipher_suite: MacsecCipherSuiteEnum = Field(
        alias="macsecCipherSuite",
        description="Configure Cipher Suite",
        default=MacsecCipherSuiteEnum.GCM_AES_XPN_256,
    )
    macsec_key_string: SecretStr | None = Field(
        alias="macsecKeyString",
        description="MACsec Primary Key String.  Cisco Type 7 Encrypted Octet String",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {
                "min_length": 1,
                "max_length": 130,
                "pattern": "^[a-fA-F0-9]+$",
            },
        },
    )
    macsec_algorithm: MacsecAlgorithmEnum = Field(
        alias="macsecAlgorithm",
        description="MACsec Primary Cryptographic Algorithm.  AES_128_CMAC or AES_256_CMAC",
        default=MacsecAlgorithmEnum.AES_128_CMAC,
    )
    macsec_fallback_key_string: SecretStr | None = Field(
        alias="macsecFallbackKeyString",
        description="MACsec Fallback Key String. Cisco Type 7 Encrypted Octet String",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {
                "min_length": 1,
                "max_length": 130,
                "pattern": "^[a-fA-F0-9]+$",
            },
        },
    )
    macsec_fallback_algorithm: MacsecAlgorithmEnum = Field(
        alias="macsecFallbackAlgorithm",
        description="MACsec Fallback Cryptographic Algorithm.  AES_128_CMAC or AES_256_CMAC",
        default=MacsecAlgorithmEnum.AES_128_CMAC,
    )
    macsec_report_timer: int = Field(
        alias="macsecReportTimer",
        description="MACsec Operational Status periodic report timer in minutes",
        default=5,
        ge=5,
        le=60,
    )

    # VRF Lite MACsec
    vrf_lite_macsec: bool = Field(
        alias="vrfLiteMacsec",
        description=(
            "Enable MACsec on DCI links. DCI MACsec fabric parameters are used for configuring MACsec on a DCI link if "
            "'Use Link MACsec Setting' is disabled on the link."
        ),
        default=False,
    )
    vrf_lite_macsec_cipher_suite: MacsecCipherSuiteEnum = Field(
        alias="vrfLiteMacsecCipherSuite",
        description="DCI MACsec Cipher Suite",
        default=MacsecCipherSuiteEnum.GCM_AES_XPN_256,
    )
    vrf_lite_macsec_key_string: SecretStr | None = Field(
        alias="vrfLiteMacsecKeyString",
        description="DCI MACsec Primary Key String.  Cisco Type 7 Encrypted Octet String",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {
                "min_length": 1,
                "max_length": 130,
                "pattern": "^[a-fA-F0-9]+$",
            },
        },
    )
    vrf_lite_macsec_algorithm: MacsecAlgorithmEnum = Field(
        alias="vrfLiteMacsecAlgorithm",
        description="DCI MACsec Primary Cryptographic Algorithm",
        default=MacsecAlgorithmEnum.AES_128_CMAC,
    )
    vrf_lite_macsec_fallback_key_string: SecretStr | None = Field(
        alias="vrfLiteMacsecFallbackKeyString",
        description=("DCI MACsec Fallback Key String.  Cisco Type 7 Encrypted Octet String. This parameter is used when DCI link has QKD disabled."),
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {
                "pattern": "^[a-fA-F0-9]+$",
                "min_length": 1,
                "max_length": 130,
            },
        },
    )
    vrf_lite_macsec_fallback_algorithm: MacsecAlgorithmEnum = Field(
        alias="vrfLiteMacsecFallbackAlgorithm",
        description="AES_128_CMAC or AES_256_CMAC. This parameter is used when DCI link has QKD disabled.",
        default=MacsecAlgorithmEnum.AES_128_CMAC,
    )

    # Quantum Key Distribution / Trustpoint
    quantum_key_distribution: bool = Field(
        alias="quantumKeyDistribution",
        description=("Enable Data Center Interconnect Media Access Control Security with Quantum Key Distribution config"),
        default=False,
    )
    quantum_key_distribution_profile_name: str | None = Field(
        alias="quantumKeyDistributionProfileName",
        description="Name of crypto profile (Max Size 63)",
        default=None,
        max_length=63,
        min_length=1,
    )
    key_management_entity_server_ip: FabricIPv4Address = Field(
        alias="keyManagementEntityServerIp",
        description="Key Management Entity server ipv4 address",
        default=None,
        pattern="^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$",
        json_schema_extra={"secret": False},
    )
    key_management_entity_server_port: int = Field(
        alias="keyManagementEntityServerPort",
        description="Key Management Entity server port number",
        default=0,
        ge=0,
        le=65535,
        json_schema_extra={"secret": False},
    )
    trustpoint_label: str | None = Field(
        alias="trustpointLabel",
        description="Tls authentication type trustpoint label",
        default=None,
        max_length=64,
        min_length=1,
    )
    skip_certificate_verification: bool = Field(
        alias="skipCertificateVerification",
        description="Skip verification of incoming certificate",
        default=False,
    )

    # BGP / Routing Enhancements
    auto_bgp_neighbor_description: bool = Field(
        alias="autoBgpNeighborDescription",
        description="Generate BGP EVPN Neighbor Description",
        default=True,
    )
    ibgp_peer_template: FabricCliText = Field(
        alias="ibgpPeerTemplate",
        description=(
            "Specifies the iBGP Peer-Template config used for Route Reflectors and spines with border "
            "or border gateway role. This field should begin with '  template peer' or "
            "'  template peer-session'. This must have 2 "
            "leading spaces. Note ! All configs should strictly match show run output, with respect to case and "
            "newlines. Any mismatches will yield unexpected diffs during deploy."
        ),
        default="",
    )
    leaf_ibgp_peer_template: FabricCliText = Field(
        alias="leafIbgpPeerTemplate",
        description=(
            "Specifies the config used for leaf, border or border gateway.  If this field is empty, the peer template "
            "defined in iBGP Peer-Template Config is used on all BGP enabled devices (RRs, leafs, border or border "
            "gateway roles).  This field should begin with '  template peer' or '  template peer-session'. This must "
            "have 2 leading spaces. Note ! All configs should strictly match 'show run' output, with respect to case "
            "and newlines. Any mismatches will yield unexpected diffs during deploy."
        ),
        default="",
    )
    link_state_routing_tag: str = Field(
        alias="linkStateRoutingTag",
        description="Underlay routing protocol process tag",
        default="UNDERLAY",
        max_length=20,
        min_length=1,
    )
    static_underlay_ip_allocation: bool = Field(
        alias="staticUnderlayIpAllocation",
        description="Checking this will disable Dynamic Underlay IP Address Allocations",
        default=False,
    )
    router_id_range: FabricIPv4CIDR = Field(
        alias="routerIdRange",
        description="BGP Router ID Range in IPv4 subnet format used for IPv6 Underlay.",
        default="10.2.0.0/23",
    )

    # Security Group Tags (SGT)
    security_group_tag: bool = Field(
        alias="securityGroupTag",
        description="Security group can be enabled only with cli overlay mode",
        default=False,
    )
    security_group_tag_prefix: str = Field(
        alias="securityGroupTagPrefix",
        description="Prefix to be used when a new security group is created",
        default="SG_",
        max_length=10,
        min_length=1,
        pattern="^[a-zA-Z0-9-_]*$",
    )
    security_group_tag_mac_segmentation: bool = Field(
        alias="securityGroupTagMacSegmentation",
        description="Enable MAC based segmentation for security groups",
        default=False,
    )
    security_group_tag_id_range: str = Field(
        alias="securityGroupTagIdRange",
        description="Security group tag (SGT) identifier range (minimum: 16, maximum: 65535)",
        default="10000-14000",
        json_schema_extra={"nd_integer_range": {"minimum": 16, "maximum": 65535}},
    )
    security_group_tag_preprovision: bool = Field(
        alias="securityGroupTagPreprovision",
        description="Generate security groups configuration for non-enforced VRFs",
        default=False,
    )
    # Queuing / QoS
    default_queuing_policy: bool = Field(
        alias="defaultQueuingPolicy",
        description="Enable Default Queuing Policies",
        default=False,
    )
    default_queuing_policy_cloudscale: str = Field(
        alias="defaultQueuingPolicyCloudscale",
        description="Queuing Policy for all 92xx, -EX, -FX, -FX2, -FX3, -GX series switches in the fabric",
        default="queuing_policy_default_8q_cloudscale",
    )
    default_queuing_policy_r_series: str = Field(
        alias="defaultQueuingPolicyRSeries",
        description="Queueing policy for all Nexus R-series switches",
        default="queuing_policy_default_r_series",
    )
    default_queuing_policy_other: str = Field(
        alias="defaultQueuingPolicyOther",
        description="Queuing Policy for all other switches in the fabric",
        default="queuing_policy_default_other",
    )
    aiml_qos: bool = Field(
        alias="aimlQos",
        description=("Configures QoS and Queuing Policies specific to N9K Cloud Scale (CS) & Silicon One (S1) switch fabric for AI network workloads"),
        default=False,
    )
    aiml_qos_policy: AimlQosPolicyEnum = Field(
        alias="aimlQosPolicy",
        description=("Queuing Policy based on predominant fabric link speed: 800G / 400G / 100G / 25G. User-defined allows for custom configuration."),
        default=AimlQosPolicyEnum.V_400G,
    )
    # Omitted when unset so ND applies its own release-specific default; the declared
    # default changed between ND 4.2.1 ("26") and 4.3.1 ("24-31").
    roce_v2: str | None = Field(
        alias="roceV2",
        description=(
            "DSCP for RDMA traffic: numeric (0-63) with ranges/comma, named values "
            "(af11,af12,af13,af21,af22,af23,af31,af32,af33,af41,af42,af43,cs1,cs2,cs3,cs4,cs5,cs6,cs7,default,ef)"
        ),
        default=None,
        max_length=256,
        json_schema_extra={
            "nd_controller_defaults": [
                {
                    "minimum_version": "4.2.1",
                    "maximum_exclusive_version": "4.3.1",
                    "value": "26",
                },
                {"minimum_version": "4.3.1", "value": "24-31"},
            ]
        },
    )
    cnp: str = Field(
        description=(
            "DSCP value for Congestion Notification: numeric (0-63) with ranges/comma, named values "
            "(af11,af12,af13,af21,af22,af23,af31,af32,af33,af41,af42,af43,cs1,cs2,cs3,cs4,cs5,cs6,cs7,default,ef)"
        ),
        default="48",
        max_length=256,
    )
    wred_min: int = Field(
        alias="wredMin",
        description="WRED minimum threshold (in kbytes)",
        default=950,
        ge=0,
        le=52428,
    )
    wred_max: int = Field(
        alias="wredMax",
        description="WRED maximum threshold (in kbytes)",
        default=3000,
        ge=0,
        le=52428,
    )
    wred_drop_probability: int = Field(
        alias="wredDropProbability",
        description="Drop probability %",
        default=7,
        ge=0,
        le=100,
    )
    wred_weight: int = Field(
        alias="wredWeight",
        description="Influences how quickly WRED reacts to queue depth changes",
        default=0,
        ge=0,
        le=15,
    )
    bandwidth_remaining: int = Field(
        alias="bandwidthRemaining",
        description="Percentage of remaining bandwidth allocated to AI traffic queues",
        ge=0,
        le=100,
        default=50,
    )
    dlb: bool = Field(
        description=("Enables fabric-level Dynamic Load Balancing (DLB) configuration. Note: Inter-Switch-Links (ISL) will be configured as DLB Interfaces"),
        default=False,
    )
    dlb_mode: DlbModeEnum = Field(
        alias="dlbMode",
        description=(
            "Select system-wide flowlet, per-packet (packet spraying) or policy driven mixed mode. Note: Mixed mode is "
            "supported on Silicon One (S1) platform only."
        ),
        default=DlbModeEnum.FLOWLET,
    )
    dlb_mixed_mode_default: DlbMixedModeDefaultEnum = Field(
        alias="dlbMixedModeDefault",
        description="Default load balancing mode for policy driven mixed mode DLB",
        default=DlbMixedModeDefaultEnum.ECMP,
    )
    flowlet_aging: int | None = Field(
        alias="flowletAging",
        description=(
            "Flowlet aging timer in microseconds. Valid range depends on platform: Cloud Scale (CS)=1-2000000 (default "
            "500), Silicon One (S1)=1-1024 (default 256)"
        ),
        default=None,
        ge=1,
        le=2000000,
    )
    flowlet_dscp: str = Field(
        alias="flowletDscp",
        description=(
            "DSCP values for flowlet load balancing: numeric (0-63) with ranges/comma, named values "
            "(af11,af12,af13,af21,af22,af23,af31,af32,af33,af41,af42,af43,cs1,cs2,cs3,cs4,cs5,cs6,cs7,default,ef)"
        ),
        default="",
        max_length=256,
    )
    per_packet_dscp: str = Field(
        alias="perPacketDscp",
        description=(
            "DSCP values for per-packet load balancing: numeric (0-63) with ranges/comma, named values "
            "(af11,af12,af13,af21,af22,af23,af31,af32,af33,af41,af42,af43,cs1,cs2,cs3,cs4,cs5,cs6,cs7,default,ef)"
        ),
        default="",
        max_length=256,
    )
    ai_load_sharing: bool = Field(
        alias="aiLoadSharing",
        description="Enable IP load sharing using source and destination address for AI workloads",
        default=False,
    )
    priority_flow_control_watch_interval: int | None = Field(
        alias="priorityFlowControlWatchInterval",
        description="Acceptable values from 101 to 1000 (milliseconds). Leave blank for system default (100ms).",
        default=None,
        ge=101,
        le=1000,
    )

    # PTP
    ptp: bool = Field(description="Enable Precision Time Protocol (PTP)", default=False)
    ptp_loopback_id: int = Field(
        alias="ptpLoopbackId",
        description="Precision Time Protocol Source Loopback Id",
        ge=0,
        le=1023,
        default=0,
    )
    ptp_domain_id: int = Field(
        alias="ptpDomainId",
        description="Multiple Independent PTP Clocking Subdomains on a Single Network",
        ge=0,
        le=127,
        default=0,
    )
    ptp_vlan_id: int = Field(
        alias="ptpVlanId",
        description="Precision Time Protocol (PTP) Source VLAN ID.  SVI used for ptp source on ToRs",
        default=2,
        ge=2,
        le=3967,
    )

    # STP
    stp_root_option: StpRootOptionEnum = Field(
        alias="stpRootOption",
        description=(
            "Which protocol to use for configuring root bridge? rpvst+: Rapid Per-VLAN Spanning Tree, mst: Multiple "
            "Spanning Tree, unmanaged (default): STP Root not managed by ND"
        ),
        default=StpRootOptionEnum.UNMANAGED,
    )
    stp_vlan_range: str = Field(
        alias="stpVlanRange",
        description="Spanning tree Vlan range (minimum: 1, maximum: 4094)",
        default="1-3967",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 4094}},
    )
    mst_instance_range: str = Field(
        alias="mstInstanceRange",
        description="Minimum Spanning Tree instance range (minimum: 0, maximum: 4094)",
        default="0",
        json_schema_extra={"nd_integer_range": {"minimum": 0, "maximum": 4094}},
    )
    stp_bridge_priority: int = Field(
        alias="stpBridgePriority",
        description="Bridge priority for the spanning tree in increments of 4096",
        default=0,
        ge=0,
        le=61440,
        multiple_of=4096,
        json_schema_extra={
            "nd_discrete_values": list(range(0, 61441, 4096)),
        },
    )

    # MPLS Handoff
    mpls_handoff: bool = Field(alias="mplsHandoff", description="Enable MPLS Handoff", default=False)
    mpls_loopback_identifier: int = Field(
        alias="mplsLoopbackIdentifier",
        description="Used for VXLAN to MPLS SR/LDP Handoff",
        default=101,
        ge=0,
        le=1023,
    )
    mpls_isis_area_number: str = Field(
        alias="mplsIsisAreaNumber",
        description=(
            "NET in form of XX.<4-hex-digit Custom Area Number>.XXXX.XXXX.XXXX.00, default Area Number is 0001, used "
            "only if routing protocol on DCI MPLS link is is-is"
        ),
        default="0001",
        pattern="^[a-fA-F0-9]{4}$",
    )
    mpls_loopback_ip_range: RequiredFabricIPv4CIDR = Field(
        alias="mplsLoopbackIpRange",
        description="Used for VXLAN to MPLS SR/LDP Handoff",
        default="10.101.0.0/25",
    )

    # Private VLAN
    private_vlan: bool = Field(
        alias="privateVlan",
        description="Enable PVLAN on switches except spines and super spines",
        default=False,
    )
    default_private_vlan_secondary_network_template: str = Field(
        alias="defaultPrivateVlanSecondaryNetworkTemplate",
        description="Default PVLAN secondary network template",
        default="Pvlan_Secondary_Network",
    )
    allow_vlan_on_leaf_tor_pairing: AllowVlanOnLeafTorPairingEnum = Field(
        alias="allowVlanOnLeafTorPairing",
        description="Set trunk allowed vlan to 'none' or 'all' for leaf-tor pairing port-channels",
        default=AllowVlanOnLeafTorPairingEnum.NONE,
    )

    # Leaf / TOR
    leaf_tor_id_range: bool = Field(
        alias="leafTorIdRange",
        description="Use specific vPC/Port-channel ID range for leaf-tor pairings",
        default=False,
    )
    leaf_tor_vpc_port_channel_id_range: str = Field(
        alias="leafTorVpcPortChannelIdRange",
        description=(
            "Specify vPC/Port-channel ID range (minimum: 1, maximum: 4096), this range is used for auto-allocating "
            "vPC/Port-Channel IDs for leaf-tor pairings"
        ),
        default="1-499",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 4096}},
    )

    # Resource ID Ranges
    l3_vni_no_vlan_default_option: bool = Field(
        alias="l3VniNoVlanDefaultOption",
        description=(
            "L3 VNI configuration without VLAN configuration. This value is propagated on vrf creation as the default "
            "value of 'Enable L3VNI w/o VLAN' in vrf"
        ),
        default=False,
    )
    ip_service_level_agreement_id_range: str = Field(
        alias="ipServiceLevelAgreementIdRange",
        description=("Service Level Agreement (SLA) ID Range (minimum: 1, maximum: 655214748364735). Per switch SLA ID Range"),
        default="10000-19999",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 2147483647}},
    )
    object_tracking_number_range: str = Field(
        alias="objectTrackingNumberRange",
        description="Tracked Object ID Range (minimum: 1, maximum: 512) Per switch tracked object ID Range",
        default="100-299",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 512}},
    )
    service_network_vlan_range: str = Field(
        alias="serviceNetworkVlanRange",
        description=("Service Network VLAN Range (minimum: 2, maximum: 4094). Per Switch Overlay Service Network VLAN Range"),
        default="3000-3199",
        json_schema_extra={"nd_integer_range": {"minimum": 2, "maximum": 4094}},
    )
    route_map_sequence_number_range: str = Field(
        alias="routeMapSequenceNumberRange",
        description="Route Map Sequence Number Range (minimum: 1, maximum: 65534)",
        default="1-65534",
        json_schema_extra={"nd_integer_range": {"minimum": 1, "maximum": 65534}},
    )

    # DNS / NTP / Syslog Collections
    ntp_server_collection: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(default_factory=list, alias="ntpServerCollection")
    ntp_server_vrf_collection: list[str] = Field(default_factory=list, alias="ntpServerVrfCollection")
    dns_collection: list[Annotated[RequiredFabricIPAddress, Field(min_length=3, max_length=40)]] = Field(
        default_factory=list,
        alias="dnsCollection",
        description="List of IPv4 and IPv6 DNS addresses",
    )
    dns_vrf_collection: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(default_factory=list, alias="dnsVrfCollection")
    syslog_server_collection: list[Annotated[str, Field(min_length=1, max_length=199)]] = Field(default_factory=list, alias="syslogServerCollection")
    syslog_server_vrf_collection: list[str] = Field(default_factory=list, alias="syslogServerVrfCollection")
    syslog_severity_collection: list[Annotated[int, Field(ge=0, le=7)]] = Field(
        default_factory=list,
        alias="syslogSeverityCollection",
        description="List of Syslog severity values, one per Syslog server",
    )

    # Extra Config / Pre-Interface Config / AAA / Banner
    banner: FabricCliText = Field(
        description=("Message of the Day (motd) banner. Delimiter char (very first char is delimiter char) followed by message ending with delimiter"),
        default="",
    )
    extra_config_leaf: FabricCliText = Field(
        alias="extraConfigLeaf",
        description=(
            "Additional CLIs as captured from the show running configuration, added after interface configurations for "
            "all switches with a VTEP unless they have some spine role"
        ),
        default="",
    )
    extra_config_spine: FabricCliText = Field(
        alias="extraConfigSpine",
        description=(
            "Additional CLIs as captured from the show running configuration, added after interface configurations for all switches with some spine role"
        ),
        default="",
    )
    extra_config_tor: FabricCliText = Field(
        alias="extraConfigTor",
        description=("Additional CLIs as captured from the show running configuration, added after interface configurations for all ToRs"),
        default="",
    )
    extra_config_intra_fabric_links: FabricCliText = Field(
        alias="extraConfigIntraFabricLinks",
        description="Additional CLIs for all Intra-Fabric links",
        default="",
    )
    extra_config_aaa: FabricCliText = Field(alias="extraConfigAaa", description="AAA Configurations", default="")
    aaa: bool = Field(
        description="Include AAA configs from Manageability tab during device bootup",
        default=False,
    )
    pre_interface_config_leaf: FabricCliText = Field(
        alias="preInterfaceConfigLeaf",
        description=(
            "Additional CLIs as captured from the show running configuration, added before interface "
            "configurations for all switches with a VTEP unless they have some spine role"
        ),
        default="",
    )
    pre_interface_config_spine: FabricCliText = Field(
        alias="preInterfaceConfigSpine",
        description=(
            "Additional CLIs as captured from the show running configuration, added before interface configurations for all switches with some spine role"
        ),
        default="",
    )
    pre_interface_config_tor: FabricCliText = Field(
        alias="preInterfaceConfigTor",
        description=("Additional CLIs as captured from the show running configuration, added before interface configurations for all ToRs"),
        default="",
    )

    # System / Compliance / OAM / Misc
    anycast_border_gateway_advertise_physical_ip: bool = Field(
        alias="anycastBorderGatewayAdvertisePhysicalIp",
        description="To advertise Anycast Border Gateway PIP as VTEP. Effective on MSD fabric 'Recalculate Config'",
        default=False,
    )
    greenfield_debug_flag: GreenfieldDebugFlagEnum = Field(
        alias="greenfieldDebugFlag",
        description="Allow switch configuration to be cleared without a reload when preserveConfig is set to false",
        default=GreenfieldDebugFlagEnum.DISABLE,
    )
    interface_statistics_load_interval: int = Field(
        alias="interfaceStatisticsLoadInterval",
        description="Interface Statistics Load Interval. Time in seconds",
        ge=5,
        le=300,
        default=10,
    )
    nve_hold_down_timer: int = Field(
        alias="nveHoldDownTimer",
        description="NVE Source Inteface HoldDown Time in seconds",
        default=180,
        ge=1,
        le=1500,
    )
    next_generation_oam: bool = Field(
        alias="nextGenerationOAM",
        description=("Enable the Next Generation (NG) OAM feature for all switches in the fabric to aid in trouble-shooting VXLAN EVPN fabrics"),
        default=True,
    )
    ngoam_south_bound_loop_detect: bool = Field(
        alias="ngoamSouthBoundLoopDetect",
        description="Enable the Next Generation (NG) OAM southbound loop detection",
        default=False,
    )
    ngoam_south_bound_loop_detect_probe_interval: int = Field(
        alias="ngoamSouthBoundLoopDetectProbeInterval",
        description="Set Next Generation (NG) OAM southbound loop detection probe interval in seconds.",
        default=300,
        ge=60,
        le=3600,
    )
    ngoam_south_bound_loop_detect_recovery_interval: int = Field(
        alias="ngoamSouthBoundLoopDetectRecoveryInterval",
        description="Set the Next Generation (NG) OAM southbound loop detection recovery interval in seconds",
        default=600,
        ge=300,
        le=3600,
    )
    strict_config_compliance_mode: bool = Field(
        alias="strictConfigComplianceMode",
        description=("Enable bi-directional compliance checks to flag additional configs in the running config that are not in the intent/expected config"),
        default=False,
    )
    advanced_ssh_option: bool = Field(
        alias="advancedSshOption",
        description="Enable AAA IP Authorization.  Enable only, when IP Authorization is enabled in the AAA Server",
        default=False,
    )
    copp_policy: CoppPolicyEnum = Field(
        alias="coppPolicy",
        description="Fabric wide CoPP policy. Customized CoPP policy should be provided when 'manual' is selected.",
        default=CoppPolicyEnum.STRICT,
    )
    power_redundancy_mode: PowerRedundancyModeEnum = Field(
        alias="powerRedundancyMode",
        description="Default Power Supply Mode for NX-OS Switches",
        default=PowerRedundancyModeEnum.REDUNDANT,
    )
    host_interface_admin_state: bool = Field(
        alias="hostInterfaceAdminState",
        description="Unshut Host Interfaces by Default",
        default=True,
    )
    heartbeat_interval: int = Field(
        alias="heartbeatInterval",
        description="XConnect heartbeat interval for periodic link status checks",
        default=190,
        ge=150,
        le=5000,
    )
    policy_based_routing: bool = Field(
        alias="policyBasedRouting",
        description="Enable feature pbr, sla sender, epbr, or enable feature pbr, based on the L4-L7 Services use case",
        default=False,
    )
    brownfield_network_name_format: str = Field(
        alias="brownfieldNetworkNameFormat",
        description="Generated network name should be less than 64 characters",
        default="Auto_Net_VNI$$VNI$$_VLAN$$VLAN_ID$$",
        max_length=80,
        min_length=1,
    )
    brownfield_skip_overlay_network_attachments: bool = Field(
        alias="brownfieldSkipOverlayNetworkAttachments",
        description="Skip Overlay Network Interface Attachments for Brownfield and Host Port Resync cases",
        default=False,
    )

    # Hypershield / Connectivity
    allow_smart_switch_onboarding: bool = Field(
        alias="allowSmartSwitchOnboarding",
        description="Enable onboarding of smart switches to Hypershield for firewall service",
        default=False,
    )
    enable_dpu_pinning: bool = Field(
        alias="enableDpuPinning",
        description="Enable pinning of VRFs and networks to specific DPUs on smart switches",
        default=False,
    )
    connectivity_domain_name: str | None = Field(
        alias="connectivityDomainName",
        description="Domain name to connect to Hypershield",
        default=None,
        max_length=63,
        min_length=1,
        pattern="^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,6}$",
    )
    hypershield_connectivity_source_intf: str | None = Field(
        alias="hypershieldConnectivitySourceIntf",
        description="Loopback interface on smart switch for communication with Hypershield",
        default=None,
        max_length=40,
        min_length=1,
    )

    # Additional controls exposed by the ND 4.3.1 iBGP VXLAN native template.
    ai_load_sharing_opcode: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="aiLoadSharingOpcode",
        description="Use the RoCEv2 opcode for AI load-sharing hash selection.",
        default=False,
    )
    ai_load_sharing_packet_sequence_number: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="aiLoadSharingPacketSequenceNumber",
        description="Use the RoCEv2 packet sequence number for AI load-sharing hash selection.",
        default=False,
    )
    ai_load_sharing_queuepair: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="aiLoadSharingQueuepair",
        description="Use the RoCEv2 source and receiver queue pair for AI load-sharing hash selection.",
        default=False,
    )
    allow_smart_switch_ha: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="allowSmartSwitchHA",
        description="Enable Hypershield high availability for smart switches.",
        default=False,
    )
    auto_smart_switch_vpc_pair_ha: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="autoSmartSwitchVpcPairHA",
        description="Automatically configure high availability for smart-switch vPC pairs.",
        default=False,
    )
    bfd_min_rx_interval: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="bfdMinRxInterval",
        description="BFD minimum receive interval in milliseconds.",
        ge=10,
        le=999,
        default=50,
    )
    bfd_multiplier: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="bfdMultiplier",
        description="BFD detection multiplier.",
        ge=1,
        le=50,
        default=3,
    )
    bfd_tx_interval: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="bfdTxInterval",
        description="BFD transmit interval in milliseconds.",
        ge=10,
        le=999,
        default=50,
    )
    dlb_all_interfaces: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="dlbAllInterfaces",
        description="Apply dynamic load balancing to all supported interfaces.",
        default=True,
    )
    hypershield_ha_peer_link_subnet: Annotated[FabricIPv4CIDR, NDMinimumVersion("4.3.1")] = Field(
        alias="hypershieldHAPeerLinkSubnet",
        description="IPv4 subnet pool for Hypershield HA peer-link connectivity.",
        default="10.12.0.0/22",
    )
    hypershield_ha_peer_link_subnet_granularity: Annotated[Literal["/30", "/31"] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="hypershieldHAPeerLinkSubnetGranularity",
        description="Hypershield HA peer-link subnet prefix size.",
        default="/30",
    )
    hypershield_ha_source_intf: Annotated[str | None, NDMinimumVersion("4.3.1")] = Field(
        alias="hypershieldHASourceIntf",
        description="Loopback interface used as the Hypershield HA source interface.",
        min_length=3,
        max_length=40,
        default="loopback1023",
    )
    hypershield_ha_source_subnet: Annotated[FabricIPv4CIDR, NDMinimumVersion("4.3.1")] = Field(
        alias="hypershieldHASourceSubnet",
        description="IPv4 subnet pool for the Hypershield HA source loopback.",
        default="10.11.0.0/23",
    )
    hypershield_ha_vlan: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="hypershieldHAVlan",
        description="VLAN used for Hypershield high availability.",
        ge=2,
        le=4094,
        default=3601,
    )
    use_hypershield_source_loopback_for_ha: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="useHypershieldSourceLoopbackForHA",
        description="Reuse the Hypershield source loopback for high availability.",
        default=False,
    )
    isis_auth_use_key_entries: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="isisAuthUseKeyEntries",
        description="Use the configured IS-IS key entries for authentication.",
        default=False,
    )
    isis_border_level12: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="isisBorderLevel12",
        description="Apply IS-IS level 1-2 to border devices.",
        default=False,
    )
    isis_keys: Annotated[list[KeychainKeyEntryModel] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="isisKeys", description="IS-IS keychain entries.", default=None, json_schema_extra={"secret": False}
    )
    ntp_auth_algorithm: Annotated[Literal["aes128cmac", "md5"] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ntpAuthAlgorithm",
        description="NTP authentication algorithm.",
        default="aes128cmac",
    )
    ntp_auth_enable: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(alias="ntpAuthEnable", description="Enable NTP authentication.", default=False)
    ntp_auth_key: Annotated[SecretStr | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ntpAuthKey",
        description="NTP authentication key.",
        default=None,
        json_schema_extra={
            "secret": True,
            "nd_string_constraints": {
                "min_length": 1,
                "max_length": 128,
                "pattern": r"^\S+$",
            },
        },
    )
    ntp_auth_key_id: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ntpAuthKeyId",
        description="NTP authentication key identifier.",
        ge=1,
        le=65535,
        default=1,
    )
    ntp_auth_key_type: Annotated[Literal["6", "7"] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ntpAuthKeyType", description="NTP authentication key type.", default="7"
    )

    @model_validator(mode="before")
    @classmethod
    def validate_ntp_auth_key_input_length(cls, data: Any, info: ValidationInfo):
        """Check actual input pairs without assuming an omitted merged counterpart.

        A partial merged proposal inherits its existing key type. Construction
        cannot distinguish that update from an implicit create, so an omitted
        type in merged input leaves the coupled limit to the controller when
        no existing fabric provides it. The unconditional 128-character bound
        remains enforced by the field's string constraints.
        """
        if not isinstance(data, dict):
            return data
        context = info.context or {}
        if context.get("mode") == "response" or context.get("source") == "response":
            return data
        # Assignment validation sees a transient full dictionary while generic
        # merge applies fields in declaration order. Validate the original raw
        # proposal instead of a temporary key/type pair or stored ciphertext.
        if info.field_name in cls.model_fields:
            return data
        key = data.get("ntp_auth_key", data.get("ntpAuthKey"))
        if isinstance(key, SecretStr):
            key = key.get_secret_value()
        if not isinstance(key, str):
            return data
        key_type = data.get("ntp_auth_key_type", data.get("ntpAuthKeyType"))
        if key_type is None and context.get("state") == "merged":
            return data
        if (key_type or "7") == "7" and len(key) > 32:
            raise ValueError("ntp_auth_key must contain at most 32 characters when ntp_auth_key_type is '7'")
        return data

    ospf_auth_keychain_name: Annotated[str | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfAuthKeychainName",
        description="OSPF authentication keychain name.",
        min_length=1,
        max_length=63,
        pattern=r"^\S+$",
        default=None,
    )
    ospf_auth_use_keychain: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfAuthUseKeychain",
        description="Use an OSPF authentication keychain.",
        default=False,
    )
    ospf_auto_cost_ref_bw: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfAutoCostRefBw",
        description="OSPF auto-cost reference bandwidth.",
        ge=1,
        le=4000,
        default=40,
    )
    ospf_keys: Annotated[list[KeychainKeyEntryModel] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfKeys", description="OSPF keychain entries.", default=None, json_schema_extra={"secret": False}
    )
    ospf_log_adj_changes: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfLogAdjChanges",
        description="Log OSPF adjacency changes.",
        default=False,
    )
    ospf_max_metric_startup_wait: Annotated[int | None, NDMinimumVersion("4.3.1")] = Field(
        alias="ospfMaxMetricStartupWait",
        description="Maximum OSPF metric startup wait in seconds.",
        ge=5,
        le=86400,
        default=600,
        json_schema_extra={"nd_release_constraints": [{"minimum_version": "4.3.1", "minimum": 5, "maximum": 86400}]},
    )
    pim_auth_keychain_name: Annotated[str | None, NDMinimumVersion("4.3.1")] = Field(
        alias="pimAuthKeychainName",
        description="PIM authentication keychain name.",
        min_length=1,
        max_length=63,
        pattern=r"^\S+$",
        default=None,
    )
    pim_auth_use_keychain: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="pimAuthUseKeychain",
        description="Use a PIM authentication keychain.",
        default=False,
    )
    pim_keys: Annotated[list[KeychainKeyEntryModel] | None, NDMinimumVersion("4.3.1")] = Field(
        alias="pimKeys", description="PIM keychain entries.", default=None, json_schema_extra={"secret": False}
    )
    system_qos_classification: Annotated[bool | None, NDMinimumVersion("4.3.1")] = Field(
        alias="systemQosClassification",
        description="Enable system QoS classification.",
        default=True,
    )

    @field_validator("per_vrf_loopback_ipv6_range", "per_vrf_unique_loopback_ipv6_range")
    @classmethod
    def validate_loopback_ipv6_prefix(cls, value: str | None) -> str | None:
        """Require an explicit prefix length for per-VRF IPv6 loopback pools."""
        if value is not None and "/" not in value:
            raise ValueError("Specify an explicit IPv6 prefix length, for example 'fd00::/112'.")
        return value

    @field_validator("overlay_mode", mode="before")
    @classmethod
    def deserialize_overlay_mode(cls, value: Any, info: ValidationInfo) -> Any:
        """Translate ND's overlay-mode spelling only while parsing a response."""
        if (info.context or {}).get("mode") == "response" and value == "configProfile":
            return OverlayModeEnum.CONFIG_PROFILE.value
        return value

    @field_validator("link_state_routing_protocol", mode="before")
    @classmethod
    def deserialize_link_state_routing_protocol(cls, value: Any, info: ValidationInfo) -> Any:
        """Translate ND's IS-IS spelling only while parsing a response."""
        if (info.context or {}).get("mode") == "response" and value == "is-is":
            return LinkStateRoutingProtocolEnum.ISIS.value
        return value

    @field_serializer("overlay_mode")
    def serialize_overlay_mode(self, value: OverlayModeEnum | str, info: FieldSerializationInfo) -> str:
        """Use the ND spelling in payloads and the public spelling elsewhere."""
        public_value = value.value if isinstance(value, OverlayModeEnum) else value
        if (info.context or {}).get("mode") == "payload" and public_value == OverlayModeEnum.CONFIG_PROFILE.value:
            return "configProfile"
        return public_value

    @field_serializer("link_state_routing_protocol")
    def serialize_link_state_routing_protocol(self, value: LinkStateRoutingProtocolEnum | str, info: FieldSerializationInfo) -> str:
        """Use the ND spelling in payloads and the public spelling elsewhere."""
        public_value = value.value if isinstance(value, LinkStateRoutingProtocolEnum) else value
        if (info.context or {}).get("mode") == "payload" and public_value == LinkStateRoutingProtocolEnum.ISIS.value:
            return "is-is"
        return public_value

    @field_validator("bgp_asn")
    @classmethod
    def validate_bgp_asn(cls, value: str | None) -> str | None:
        """
        # Summary

        Validate BGP ASN format and range.

        ## Description

        Accepts either a plain integer ASN (1-4294967295) or dotted four-byte
        ASN notation in the form ``MMMM.NNNN`` where both parts are in the
        range 1-65535 / 0-65535 respectively.

        ## Raises

        - `ValueError` - If the value does not match the expected ASN format
        """
        return validate_bgp_asn_value(value)

    @field_validator("site_id")
    @classmethod
    def validate_site_id(cls, value: str | None) -> str | None:
        """
        # Summary

        Validate site ID format.

        ## Raises

        - `ValueError` - If site ID is not numeric or outside valid range
        """

        return validate_site_id_value(value)

    @field_validator("anycast_gateway_mac")
    @classmethod
    def validate_mac_address(cls, value: str) -> str:
        """
        # Summary

        Validate MAC address format.

        ## Raises

        - `ValueError` - If MAC address format is invalid
        """
        return normalize_anycast_gateway_mac(value)

    @field_serializer(
        "bgp_authentication_key",
        "pim_hello_authentication_key",
        "bfd_authentication_key",
        "ospf_authentication_key",
        "isis_authentication_key",
        "macsec_key_string",
        "macsec_fallback_key_string",
        "vrf_lite_macsec_key_string",
        "vrf_lite_macsec_fallback_key_string",
        "ntp_auth_key",
    )
    def _serialize_secret_keys(self, value: SecretStr | None, info: FieldSerializationInfo) -> str | None:
        """Real value only for the API payload; masked in config/diff/gathered/error output."""
        return serialize_secret_value(value, info)


class IbgpTelemetrySettingsModel(TelemetrySettingsModel):
    """iBGP telemetry settings managed through the fabric CRUD endpoint."""

    _argspec_exclude_fields: ClassVar[set[str]] = {"energy_management"}

    energy_management: ClassVar[None] = None

    @model_validator(mode="before")
    @classmethod
    def exclude_unmanaged_energy_settings(cls, data: Any, info: ValidationInfo) -> Any:
        """Discard response-only energy settings and reject them as writable input."""
        if not isinstance(data, dict):
            return data
        keys = {"energy_management", "energyManagement"}.intersection(data)
        if not keys:
            return data
        if (info.context or {}).get("mode") != "response":
            if any(data[key] is not None for key in keys):
                raise ValueError("energy_management is not managed by the iBGP fabric module")
            return data
        return {key: value for key, value in data.items() if key not in keys}


class VxlanIbgpTelemetryFlowCollectionModel(TelemetryFlowCollectionModel):
    """Flow collection defaults for standard iBGP VXLAN."""

    traffic_analytics_scope: TelemetryTrafficAnalyticsScopeEnum = Field(
        alias="trafficAnalyticsScope",
        description="Traffic analytics scope",
        default=TelemetryTrafficAnalyticsScopeEnum.INTER_FABRIC,
    )


class VxlanIbgpTelemetrySettingsModel(IbgpTelemetrySettingsModel):
    """Telemetry settings for standard iBGP VXLAN."""

    flow_collection: VxlanIbgpTelemetryFlowCollectionModel = Field(
        alias="flowCollection",
        description="Flow collection settings",
        default_factory=VxlanIbgpTelemetryFlowCollectionModel,
    )


class FabricIbgpModel(FabricBaseModel):
    """
    # Summary

    Complete model for creating a new iBGP VXLAN fabric.

    This model combines all necessary components for fabric creation including
    basic fabric properties, management settings, telemetry, and streaming configuration.

    ## Raises

    - `ValueError` - If required fields are missing or invalid
    - `TypeError` - If field types don't match expected types
    """

    supports_gathered_filtering: ClassVar[bool] = True

    _fabric_type: ClassVar[FabricTypeEnum] = FabricTypeEnum.VXLAN_IBGP
    _argspec_exclude_fields: ClassVar[set[str]] = {"alert_suspend"}

    alert_suspend: ClassVar[None] = None
    telemetry_settings: VxlanIbgpTelemetrySettingsModel | None = Field(alias="telemetrySettings", description="Telemetry configuration", default=None)

    telemetry_collection_type: TelemetryCollectionTypeEnum = Field(
        alias="telemetryCollectionType", description="Telemetry collection method.", default=TelemetryCollectionTypeEnum.OUT_OF_BAND
    )

    # Core Management Configuration
    management: VxlanIbgpManagementModel | None = Field(description="iBGP VXLAN management configuration", default=None)

    @model_validator(mode="before")
    @classmethod
    def exclude_unmanaged_alert_state(cls, data: Any, info: ValidationInfo) -> Any:
        """Discard response-only alert state and reject it as writable input."""
        if not isinstance(data, dict):
            return data
        keys = {"alert_suspend", "alertSuspend"}.intersection(data)
        if not keys:
            return data
        if (info.context or {}).get("mode") != "response":
            if any(data[key] is not None for key in keys):
                raise ValueError("alert_suspend is not managed by the iBGP fabric module")
            return data
        return {key: value for key, value in data.items() if key not in keys}

    @field_validator("telemetry_settings", mode="before")
    @classmethod
    def use_ibgp_telemetry_settings(cls, value: Any, info: ValidationInfo) -> Any:
        """Narrow internally created shared settings without materializing energy defaults."""
        if isinstance(value, dict) and value and set(value) <= {"energy_management", "energyManagement"} and (info.context or {}).get("mode") == "response":
            return None
        if isinstance(value, TelemetrySettingsModel) and not isinstance(value, cls.model_fields["telemetry_settings"].annotation):
            if "energy_management" in value.model_fields_set and (info.context or {}).get("mode") != "response":
                raise ValueError("energy_management is not managed by the iBGP fabric module")
            return value.model_dump(exclude={"energy_management"}, exclude_unset=True)
        return value

    def get_diff(self, other: NDBaseModel, exclude_unset: bool = False) -> bool:
        """Ignore in-band-only source settings when comparing out-of-band telemetry."""
        if not isinstance(other, type(self)):
            return super().get_diff(other, exclude_unset=exclude_unset)
        effective_mode = other.telemetry_collection_type
        if exclude_unset and "telemetry_collection_type" not in other.model_fields_set:
            effective_mode = self.telemetry_collection_type
        if effective_mode != TelemetryCollectionTypeEnum.OUT_OF_BAND:
            return super().get_diff(other, exclude_unset=exclude_unset)

        comparison_existing = self.model_copy()
        comparison_proposed = other.model_copy()
        for comparison in (comparison_existing, comparison_proposed):
            for name in ("telemetry_source_interface", "telemetry_source_vrf"):
                object.__setattr__(comparison, name, None)
                comparison.model_fields_set.discard(name)
        return super(FabricIbgpModel, comparison_existing).get_diff(comparison_proposed, exclude_unset=exclude_unset)

    def _post_validate_consistency(self) -> None:
        """Propagate BGP ASN to site_id if site_id is empty."""
        super()._post_validate_consistency()
        default_site_id_from_bgp_asn(self.management)
