#!/usr/bin/python

# Copyright: (c) 2026, Mike Wiebe (@mwiebe) <mwiebe@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

ANSIBLE_METADATA = {
    "metadata_version": "1.1",
    "status": ["preview"],
    "supported_by": "community",
}

DOCUMENTATION = r"""
---
module: nd_manage_fabric_external
version_added: "2.0.0"
short_description: Manage External Connectivity fabrics on Cisco Nexus Dashboard
description:
- Manage External Connectivity fabrics on Cisco Nexus Dashboard (ND).
- It supports creating, updating, replacing, deleting, and gathering External Connectivity fabrics.
author:
- Mike Wiebe (@mwiebe)
- Matt Tarkington (@mtarking)
options:
  config:
    description:
    - The list of External Connectivity fabrics to configure.
    - For O(state=gathered), O(config) may be omitted to return all External Connectivity fabrics.
    - When O(config) is provided with O(state=gathered), every supplied supported property acts as a filter criterion.
      Criteria within one list item use AND semantics, while multiple list items use OR semantics.
    - Omitted properties are not used as gathered filter criteria, even when those properties have documented defaults.
    - "Supported gathered filter properties: O(config.fabric_name), O(config.license_tier),
      O(config.security_domain), and O(config.telemetry_collection)."
    - Other properties are not supported as gathered filter criteria.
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
        - Optional filter for O(state=gathered).
        type: str
        default: essentials
        choices: [ essentials, advantage, premier ]
      telemetry_collection:
        description:
        - Enable telemetry collection for the fabric.
        - Optional filter for O(state=gathered).
        type: bool
        default: false
      telemetry_collection_type:
        description:
        - Telemetry collection method.
        - Applies when O(config.telemetry_collection=true).
        type: str
        default: outOfBand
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
        - Optional filter for O(state=gathered).
        type: str
        default: all
      management:
        description:
        - The External Connectivity management configuration for the fabric.
        type: dict
        suboptions:
          # General
          bgp_asn:
            description:
            - Autonomous system number 1-4294967295 | 1-65535[.0-65535].
            - An optional leading C(+) on a decimal ASN is removed before sending the value to ND.
            - Required when creating a fabric and when using O(state=replaced) or O(state=overridden).
            - May be omitted from a partial O(state=merged) update to an existing fabric.
            type: str
          ai_monitoring:
            description:
            - Enable AI monitoring features.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          software_update_in_monitored_mode:
            description:
            - Allow image management while the fabric is in monitored mode.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          monitored_mode:
            description:
            - If enabled, fabric is only monitored.
            - No configuration will be deployed.
            type: bool
            default: false
          performance_monitoring:
            description:
            - If enabled, switch metrics are collected through periodic SNMP polling.
            - Alternative to real-time telemetry.
            type: bool
            default: false

          # Advanced
          strict_config_compliance_mode:
            description:
            - Enable bidirectional configuration compliance checks.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          advanced_ssh_option:
            description:
            - Enable only, when IP Authorization is enabled in the AAA Server.
            type: bool
            default: false
          cdp:
            description:
            - Enable CDP on management interface.
            type: bool
            default: false
          copp_policy:
            description:
            - Fabric wide CoPP policy.
            - Customized CoPP policy should be provided when C(manual) is selected.
            type: str
            default: manual
            choices: [ dense, lenient, moderate, strict, manual ]
          create_bgp_config:
            description:
            - Generate BGP configuration for core and edge routers.
            - Uses O(config.management.bgp_asn) when enabled.
            type: bool
            default: true
          extra_config_fabric:
            description:
            - Additional CLIs for all switches.
            type: str
            default: ""
          inband_management:
            description:
            - Import switches with reachability over the switch front-panel ports.
            type: bool
            default: false
          interface_statistics_load_interval:
            description:
            - Interface Statistics Load Interval Time in seconds.
            - Applies when O(config.management.real_time_interface_statistics_collection=true).
            type: int
            default: 10
          mpls_handoff:
            description:
            - Enable MPLS Handoff.
            type: bool
            default: false
          mpls_loopback_identifier:
            description:
            - Underlay MPLS Loopback Identifier.
            - Applies when O(config.management.mpls_handoff=true).
            type: int
            default: 101
          nxapi:
            description:
            - Enable NX-API over HTTPS.
            type: bool
            default: false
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
          nxapi_https_port:
            description:
            - HTTPS port for NX-API (1-65535).
            - Applies when O(config.management.nxapi=true).
            type: int
            default: 443
          power_redundancy_mode:
            description:
            - Default Power Supply Mode for NX-OS Switches.
            type: str
            default: redundant
            choices: [ redundant, combined, inputSrcRedundant ]
          ptp:
            description:
            - Enable Precision Time Protocol (PTP).
            type: bool
            default: false
          ptp_domain_id:
            description:
            - Multiple Independent PTP Clocking Subdomains on a Single Network.
            - Applies when O(config.management.ptp=true).
            type: int
            default: 0
          ptp_loopback_id:
            description:
            - Precision Time Protocol Source Loopback Id.
            - Applies when O(config.management.ptp=true).
            type: int
            default: 0
          real_time_interface_statistics_collection:
            description:
            - Enable Real Time Interface Statistics Collection.
            - Valid for NX-OS only.
            type: bool
            default: false
          snmp_trap:
            description:
            - Configure Nexus Dashboard as a receiver for SNMP traps.
            type: bool
            default: true

          # Resources
          allow_same_loopback_ip_on_switches:
            description:
            - Allow the same loopback IP address to be configured on multiple switches (e.g. RP loopback IP).
            type: bool
            default: false
          mpls_loopback_ip_range:
            description:
            - MPLS Loopback IP Address Range.
            - Applies when O(config.management.mpls_handoff=true).
            type: str
            default: "10.102.0.0/25"
          sub_interface_dot1q_range:
            description:
            - Per aggregation dot1q range for VRF-Lite connectivity (minimum 2, maximum 4093).
            type: str
            default: "2-511"

          # Manageability
          dns_collection:
            description:
            - List of IPv4 and IPv6 DNS addresses.
            type: list
            elements: str
            default: []
          dns_vrf_collection:
            description:
            - DNS Server VRFs.
            - One VRF for all DNS servers or a list of VRFs, one per DNS server.
            - Entries correspond to the addresses in O(config.management.dns_collection).
            type: list
            elements: str
            default: []
          extra_config_aaa:
            description:
            - Additional CLIs for AAA Configuration.
            type: str
            default: ""
          connectivity_domain_name:
            description:
            - Domain name to connect to Hypershield.
            - Applies to smart switches onboarded with O(config.management.allow_smart_switch_onboarding=true).
            type: str

          # Bootstrap
          aaa:
            description:
            - Include AAA configs from Advanced tab during device bootup.
            type: bool
            default: false
          bootstrap_subnet_collection:
            description:
            - List of IPv4 or IPv6 subnets to be used for bootstrap.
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
                - Default gateway for bootstrap subnet.
                type: str
                required: true
              subnet_prefix:
                description:
                - Prefix length. Use C(8)-C(30) for IPv4 or C(64)-C(126) for IPv6.
                type: int
                required: true
          day0_bootstrap:
            description:
            - Support day 0 touchless switch bringup.
            - Enables the POAP context for O(config.management.local_dhcp_server) and O(config.management.bootstrap_subnet_collection).
            type: bool
            default: false
          day0_plug_and_play:
            description:
            - Enable Plug n Play for Catalyst 9000 switches.
            - Applies to the day 0 bootstrap workflow controlled by O(config.management.day0_bootstrap).
            type: bool
            default: false
          dhcp_end_address:
            description:
            - DHCP Scope End Address For Switch POAP.
            - Applies when O(config.management.day0_bootstrap=true),
              O(config.management.local_dhcp_server=true).
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - Use O(config.management.dhcp_protocol_version=dhcpv4) for IPv4 or O(config.management.dhcp_protocol_version=dhcpv6) for IPv6.
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          dhcp_protocol_version:
            description:
            - IP protocol version for Local DHCP Server.
            - Applies when O(config.management.day0_bootstrap=true) and O(config.management.local_dhcp_server=true).
            type: str
            default: dhcpv4
            choices: [ dhcpv4, dhcpv6 ]
          dhcp_start_address:
            description:
            - DHCP Scope Start Address For Switch POAP.
            - Applies when O(config.management.day0_bootstrap=true),
              O(config.management.local_dhcp_server=true).
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - Use O(config.management.dhcp_protocol_version=dhcpv4) for IPv4 or O(config.management.dhcp_protocol_version=dhcpv6) for IPv6.
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          domain_name:
            description:
            - Domain name for DHCP server PnP block.
            - Applies to the day 0 Plug and Play DHCP block when O(config.management.day0_plug_and_play=true).
            type: str
            default: ""
          extra_config_nxos_bootstrap:
            description:
            - Additional CLIs required during device bootup/login e.g. AAA/Radius (NX-OS).
            type: str
            default: ""
          extra_config_xe_bootstrap:
            description:
            - Additional CLIs required during device bootup/login e.g. AAA/Radius (IOS-XE).
            type: str
            default: ""
          inband_day0_bootstrap:
            description:
            - Support day 0 touchless switch bringup via inband management.
            - Applies to O(config.management.day0_bootstrap=true) using O(config.management.inband_management=true).
            type: bool
            default: false
          local_dhcp_server:
            description:
            - Automatic IP Assignment For POAP from Local DHCP Server.
            - Applies when O(config.management.day0_bootstrap=true); O(config.management.dhcp_protocol_version) selects the address family.
            type: bool
            default: false
          management_gateway:
            description:
            - Default Gateway For Management VRF On The Switch.
            - Applies to management addressing when O(config.management.day0_bootstrap=true).
            - The module accepts IPv4 and IPv6 addresses without a prefix length on ND 4.2.1 or later.
            - With local DHCP and an IPv6 gateway, select O(config.management.dhcp_protocol_version=dhcpv6).
            - Local DHCPv6 requires a V6 controller installation.
            - Omit on create to leave it unset; omission from a partial O(state=merged) update preserves the existing value.
            type: str
          management_ipv4_prefix:
            description:
            - Switch Mgmt IP Subnet Prefix if ipv4.
            type: int
            default: 24
          management_ipv6_prefix:
            description:
            - Switch Management IP Subnet Prefix if ipv6.
            type: int
            default: 64
          ios_xe_tor_bootstrap_vlan:
            description:
            - Catalyst ToR bootstrap VLAN for inband PnP (1 to 4094).
            - Available in ND 4.3.1 or later.
            type: int
            default: 1

          # Flow Monitor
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
                - Used when O(config.management.netflow_settings.netflow=true); monitors reference records by name.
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
                    - Applies when O(config.management.netflow_settings.netflow_record_collection.record_template=netflowLayer2Record).
                    type: bool
                    default: false
              netflow_monitor_collection:
                description:
                - List of netflow monitors.
                - Used when O(config.management.netflow_settings.netflow=true); each monitor names a record and at least one exporter.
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
              # Flow Monitor
              netflow_sampler_collection:
                description:
                - List of NetFlow samplers.
                - Available in ND 4.2.1 and 4.3.1 native templates.
                type: list
                elements: dict
                suboptions:
                  sampler_name:
                    description:
                    - Name of the sampler.
                    - Available in ND 4.2.1 and 4.3.1 native templates.
                    type: str
                  num_samples:
                    description:
                    - Samples per sampling operation (1 to 63).
                    - Available in ND 4.2.1 and 4.3.1 native templates.
                    type: int
                  sampling_rate:
                    description:
                    - Packets per sampling operation (1 to 131071).
                    - Available in ND 4.2.1 and 4.3.1 native templates.
                    type: int

          # Configuration Backup
          real_time_backup:
            description:
            - Hourly Fabric Backup only if there is any config deployment since last backup.
            type: bool
          scheduled_backup:
            description:
            - Enable backup at the specified time daily.
            type: bool
          scheduled_backup_time:
            description:
            - Time (UTC) in 24-hour C(HH:MM) format to take a daily backup if enabled (C(00:00) to C(23:59)).
            - Applies when O(config.management.scheduled_backup=true).
            type: str
          enable_remote_switch_backup:
            description:
            - Enable switch backup to remote storage.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          remote_storage_server:
            description:
            - Name of remote storage configured in Nexus Dashboard (maximum 63 characters).
            - Available in ND 4.3.1 or later.
            type: str

          # Hypershield
          allow_smart_switch_onboarding:
            description:
            - Enable onboarding of smart switches to Hypershield for firewall service.
            - The Hypershield connectivity options below apply to onboarded smart switches.
            type: bool
            default: false
          enable_dpu_pinning:
            description:
            - Enable pinning of VRFs and networks to specific DPUs on smart switches.
            - Applies to smart switches onboarded with O(config.management.allow_smart_switch_onboarding=true).
            type: bool
            default: false
          hypershield_connectivity_source_intf:
            description:
            - Loopback interface on smart switch for communication with Hypershield.
            - Applies to smart switches onboarded with O(config.management.allow_smart_switch_onboarding=true).
            type: str
          allow_smart_switch_ha:
            description:
            - Enable high availability configuration for smart switches.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          auto_smart_switch_vpc_pair_ha:
            description:
            - Enable automatic HA configuration for smart-switch vPC pairs.
            - Available in ND 4.3.1 or later.
            type: bool
            default: false
          hypershield_ha_peer_link_subnet:
            description:
            - IPv4 subnet pool for HA peer-link connectivity.
            - Available in ND 4.3.1 or later.
            type: str
            default: "10.12.0.0/22"
          hypershield_ha_peer_link_subnet_granularity:
            description:
            - Subnet prefix size for HA peer-link allocations.
            - Available in ND 4.3.1 or later.
            type: str
            default: "/30"
            choices: [ "/30", "/31" ]
          hypershield_ha_source_intf:
            description:
            - Loopback interface used as the HA source (3 to 40 characters).
            - Available in ND 4.3.1 or later.
            type: str
            default: loopback1023
          hypershield_ha_source_subnet:
            description:
            - IPv4 subnet pool for the HA source loopback.
            - Available in ND 4.3.1 or later.
            type: str
            default: "10.11.0.0/23"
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
                default: disabled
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
                - Name of the configured NAS server for flow collection.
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
    - Use O(state=gathered) to read External Connectivity fabric configurations from Nexus Dashboard without making changes.
      Omit O(config) to gather all External Connectivity fabrics, or provide O(config) to return matching fabrics.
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
        - Applies when O(config_actions.deploy=true).
        type: str
        default: switch
        choices: [ switch, global ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.2.1 or higher.
- Only External Connectivity fabric type (C(externalConnectivity)) is supported by this module.
- After creating the fabric, use a separate O(state=merged) task with the same O(config.fabric_name)
  to apply O(config.telemetry_settings) and O(config.external_streaming_settings).
- Keep C(ansible_persistent_log_messages) disabled for these settings merges to protect credentials carried forward in the fabric update.
- With O(state=replaced) or O(state=overridden), omitted settings revert to their documented defaults except for identified
  dynamic or controller-owned values, which are preserved from an existing fabric.
- The O(config.management.bgp_asn) field is required when creating a fabric.
"""

EXAMPLES = r"""
# Omitting config_actions stages changes without saving or deploying them.
- name: Create an External Connectivity fabric using state merged
  cisco.nd.nd_manage_fabric_external:
    state: merged
    config:
      - fabric_name: my_ext_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65001"
          copp_policy: manual
          create_bgp_config: true
          cdp: false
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
  cisco.nd.nd_manage_fabric_external:
    state: merged
    config:
      - fabric_name: my_ext_fabric
        management:
          bgp_asn: "65002"
          performance_monitoring: true
          snmp_trap: false
  register: result

- name: Create or fully replace an External Connectivity fabric using state replaced
  cisco.nd.nd_manage_fabric_external:
    state: replaced
    config:
      - fabric_name: my_ext_fabric
        location:
          latitude: 37.7749
          longitude: -122.4194
        license_tier: premier
        security_domain: all
        telemetry_collection: false
        management:
          bgp_asn: "65004"
          copp_policy: strict
          create_bgp_config: true
          cdp: true
          snmp_trap: false
          nxapi: true
          nxapi_http: true
          nxapi_https_port: 443
          nxapi_http_port: 80
          performance_monitoring: true
          real_time_interface_statistics_collection: true
          interface_statistics_load_interval: 30
          sub_interface_dot1q_range: "2-511"
          power_redundancy_mode: combined
          day0_bootstrap: false
          local_dhcp_server: false
          dhcp_protocol_version: dhcpv4
          management_ipv4_prefix: 24
          management_ipv6_prefix: 64
  register: result

- name: Replace fabric with only required fields
  cisco.nd.nd_manage_fabric_external:
    state: replaced
    config:
      - fabric_name: my_ext_fabric
        management:
          bgp_asn: "65004"
  register: result

- name: Save and deploy External Connectivity fabric configuration after changes
  cisco.nd.nd_manage_fabric_external:
    state: merged
    config:
      - fabric_name: my_ext_fabric
        management:
          bgp_asn: "65004"
          interface_statistics_load_interval: 30
    config_actions:
      save: true
      deploy: true
      type: switch
  register: result

- name: Delete a specific fabric using state deleted
  cisco.nd.nd_manage_fabric_external:
    state: deleted
    config:
      - fabric_name: my_ext_fabric
  register: result

- name: Delete multiple fabrics in a single task
  cisco.nd.nd_manage_fabric_external:
    state: deleted
    config:
      - fabric_name: ext_fabric_east
      - fabric_name: ext_fabric_west
  register: result

- name: Gather all External Connectivity fabrics
  cisco.nd.nd_manage_fabric_external:
    state: gathered
  register: result

- name: Gather selected External Connectivity fabrics
  cisco.nd.nd_manage_fabric_external:
    state: gathered
    config:
      - fabric_name: ext_fabric_east
      - license_tier: advantage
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
    - Normalized, supported External fabric configuration before changes.
    - Unsupported controller-only properties are omitted.
    type: list
    returned: always
    sample: [{"fabric_name": "ext_fabric_east", "management": {"bgp_asn": "65501"}}]
after:
    description:
    - Normalized, supported External fabric configuration after changes.
    - Unsupported controller-only properties are omitted.
    type: list
    returned: always
    sample: [{"fabric_name": "ext_fabric_east", "management": {"bgp_asn": "65502"}}]
gathered:
    description:
    - External Connectivity fabric configurations matching the supplied O(config) filters.
    - Returned in reusable Ansible configuration format.
    type: list
    elements: dict
    returned: when O(state=gathered)
diff:
    description: Configuration differences between before and after states.
    type: list
    returned: when O(state) is not V(gathered)
    sample: [{"fabric_name": "ext_fabric_east", "management": {"bgp_asn": "65502"}}]
proposed:
    description: Proposed configuration sent to the module.
    type: list
    returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
    sample: [{"fabric_name": "ext_fabric_east", "management": {"bgp_asn": "65502"}}]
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
    sample: ["/api/v1/manage/fabrics/ext_fabric_east"]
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
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_external import FabricExternalConnectivityModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_external import ManageExternalFabricOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import FABRIC_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import get_raw_module_args


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(FabricExternalConnectivityModel.get_argument_spec(include_defaults=True))

    module = FabricAnsibleModule(
        argument_spec=argument_spec,
        sparse_config_spec=FabricExternalConnectivityModel.get_argument_spec()["config"],
        supports_check_mode=True,
        required_if=FabricExternalConnectivityModel.get_required_if(),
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
            model_orchestrator=ManageExternalFabricOrchestrator,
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
