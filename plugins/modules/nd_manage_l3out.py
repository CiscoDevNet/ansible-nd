#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {
    "metadata_version": "1.1",
    "status": ["preview"],
    "supported_by": "community",
}

DOCUMENTATION = r"""
---
module: nd_manage_l3out
version_added: "2.0.0"
short_description: Manage L3Outs (Layer-3 Outs) on Cisco Nexus Dashboard
description:
- Manage L3Out (Layer-3 Out) configurations on Cisco Nexus Dashboard (ND).
- L3Outs provide connectivity between ND-managed fabrics and external networks.
- It supports creating, updating, deleting, and gathering L3Out configurations.
- Supports multiple connectivity types (routed, subInterface, svi) and routing protocols (BGP, static).
- Requires ND 4.1 or later.
author:
- Slawomir Kaszlikowski (@skaszlik)
options:
  fabric_name:
    description:
    - Name of the target fabric for L3Out operations.
    type: str
    required: true
  state:
    description:
    - The desired state of the L3Out resources on Cisco Nexus Dashboard.
    - Use O(state=merged) to merge L3Out configurations into the fabric.
      If an L3Out exists, it will be updated with the provided configuration.
      If an L3Out does not exist, it will be created.
    - Use O(state=replaced) to completely replace existing L3Out configurations.
      If an L3Out exists, it will be fully replaced. If it does not exist, it will be created.
    - Use O(state=deleted) to delete the L3Outs specified in O(config).
      The O(config) list is required and each item must include at least O(config.name).
    - Use O(state=gathered) to read all L3Out configurations associated with
      O(fabric_name) without changing the controller or managed devices.
      O(config) must be omitted or empty because filtering is not supported.
    type: str
    choices: [ merged, replaced, deleted, gathered ]
    default: merged
  config:
    description:
    - A list of dictionaries containing L3Out configurations.
    - Required for O(state=merged), O(state=replaced), and O(state=deleted).
    - Omit this option or provide an empty list for O(state=gathered).
    - Nonempty O(config) is rejected for O(state=gathered) because this
      module supports gather-all only.
    type: list
    elements: dict
    required: false
    suboptions:
      name:
        description:
        - Name of the L3Out.
        - Must be 1-64 characters, containing only alphanumeric characters, underscores, and hyphens.
        type: str
        required: true
      attach:
        description:
        - Whether to attach or detach the L3Out after create/update.
        - When C(true), the L3Out will be attached (deployed) to the fabrics.
        - Nexus Dashboard resets attachment after a definition update, so an
          updated L3Out is reattached when this option is C(true), even when it
          was attached before the update.
        - When C(false), the L3Out will be detached from the fabrics.
        - An updated L3Out is reattached when C(true), even if it was attached before the update.
        - When not specified, no attachment action is performed.
        - Only applicable when O(state) is C(merged) or C(replaced).
        type: bool
      fabric1_name:
        description:
        - Name of the first fabric associated with the L3Out.
        - Required when O(state) is C(merged) or C(replaced).
        type: str
      fabric2_name:
        description:
        - Name of the second fabric associated with the L3Out.
        - Required when O(state) is C(merged) or C(replaced).
        type: str
      vrf1_name:
        description:
        - Name of the VRF from the first fabric.
        - Required when O(state) is C(merged) or C(replaced).
        type: str
      vrf2_name:
        description:
        - Name of the VRF from the second fabric.
        - Required when O(state) is C(merged) or C(replaced).
        type: str
      tenant1_name:
        description:
        - Name of the tenant to which vrf1 belongs.
        - Only required if fabric 1 is being configured.
        type: str
      tenant2_name:
        description:
        - Name of the tenant to which vrf2 belongs.
        - Only required if fabric 2 is being configured.
        type: str
      configured_fabrics:
        description:
        - Specifies which fabrics will have configuration generated.
        - C(both) - Generate configuration for both fabrics.
        - C(fabric1) - Generate configuration only for fabric 1.
        - C(fabric2) - Generate configuration only for fabric 2.
        - Required when O(state) is C(merged) or C(replaced).
        type: str
        choices: [ both, fabric1, fabric2 ]
      ip_version:
        description:
        - The IP version used by the L3Out.
        - C(ipv4) - IPv4 only.
        - C(ipv6) - IPv6 only.
        - C(both) - Both IPv4 and IPv6 (dual-stack).
        - Required when O(state) is C(merged) or C(replaced).
        type: str
        choices: [ ipv4, ipv6, both ]
      connectivity_details:
        description:
        - Connectivity details for the L3Out including interface type and links.
        - Required when O(state) is C(merged) or C(replaced).
        type: dict
        suboptions:
          routing_interface_type:
            description:
            - The type of routing interface used by the L3Out.
            - C(routed) - Routed interfaces (physical ports).
            - C(subInterface) - Sub-interfaces with dot1q encapsulation.
            - C(svi) - Switched Virtual Interfaces (SVIs).
            type: str
            required: true
            choices: [ routed, subInterface, svi ]
          links:
            description:
            - List of links for the L3Out connectivity.
            - The lifecycle of the underlying links is managed by a separate module.
              This module does not create, update, or delete links; the user must
              manage links separately.
            type: list
            elements: dict
            suboptions:
              mtu:
                description:
                - Interface MTU on both ends of the link.
                - Must be between 576 and 9216.
                type: int
              ipv4_pim:
                description:
                - Enable IPv4 PIM on the link.
                type: bool
              ipv6_pim:
                description:
                - Enable IPv6 PIM on the link.
                type: bool
              ipv4_mask_length:
                description:
                - IPv4 subnet mask length.
                - Required when O(config.ip_version) is C(ipv4) or C(both).
                - Must be between 1 and 31.
                type: int
              ipv6_prefix_length:
                description:
                - IPv6 subnet prefix length.
                - Required when O(config.ip_version) is C(ipv6) or C(both).
                - Must be between 1 and 127.
                type: int
              vlan_id:
                description:
                - Encapsulation VLAN for the link.
                - For C(subInterface) this is the dot1q VLAN tag and must be between 1 and 4094.
                - For C(svi) this is the SVI VLAN ID and must be between 2 and 4094.
                - Required when O(config.connectivity_details.routing_interface_type) is C(subInterface) or C(svi).
                - Not applicable when O(config.connectivity_details.routing_interface_type) is C(routed).
                type: int
              switch1_details:
                description:
                - Details for the switch on the first fabric side of the link.
                type: dict
                suboptions:
                  switch_id:
                    description:
                    - Unique identifier of the switch.
                    - Accepts either the switch serial number (e.g. C(FDO12345678)) or the
                      switch management IP address (e.g. C(10.1.1.11)).
                    - When a management IP is provided, it is automatically resolved to the
                      serial number via the fabric switch inventory.
                    type: str
                    required: true
                  interface_name:
                    description:
                    - Name of the interface on the switch.
                    type: str
                    required: true
                  interface_admin_state:
                    description:
                    - Admin state of the interface.
                    type: bool
                  interface_ipv4_address:
                    description:
                    - IPv4 address assigned to the L3Out interface.
                    type: str
                  interface_ipv6_address:
                    description:
                    - IPv6 address assigned to the L3Out interface.
                    type: str
                  routing_tag:
                    description:
                    - Routing tag for this L3Out interface IP address.
                    - Independently configurable on each side of the link.
                    - Must be between 0 and 4294967295.
                    - Supported by the Nexus Dashboard 4.3 L3Out API.
                    type: int
                  netflow:
                    description:
                    - Enable NetFlow on the interface.
                    type: bool
                  netflow_monitor:
                    description:
                    - NetFlow monitor profile name.
                    type: str
                  interface_description:
                    description:
                    - Description for the interface.
                    type: str
              switch2_details:
                description:
                - Details for the switch on the second fabric side of the link.
                type: dict
                suboptions:
                  switch_id:
                    description:
                    - Unique identifier of the switch.
                    - Accepts either the switch serial number (e.g. C(FDO12345678)) or the
                      switch management IP address (e.g. C(10.1.1.11)).
                    - When a management IP is provided, it is automatically resolved to the
                      serial number via the fabric switch inventory.
                    type: str
                    required: true
                  interface_name:
                    description:
                    - Name of the interface on the switch.
                    type: str
                    required: true
                  interface_admin_state:
                    description:
                    - Admin state of the interface.
                    type: bool
                  interface_ipv4_address:
                    description:
                    - IPv4 address assigned to the L3Out interface.
                    type: str
                  interface_ipv6_address:
                    description:
                    - IPv6 address assigned to the L3Out interface.
                    type: str
                  routing_tag:
                    description:
                    - Routing tag for this L3Out interface IP address.
                    - Independently configurable on each side of the link.
                    - Must be between 0 and 4294967295.
                    - Supported by the Nexus Dashboard 4.3 L3Out API.
                    type: int
                  netflow:
                    description:
                    - Enable NetFlow on the interface.
                    type: bool
                  netflow_monitor:
                    description:
                    - NetFlow monitor profile name.
                    type: str
                  interface_description:
                    description:
                    - Description for the interface.
                    type: str
      routing_details:
        description:
        - Routing configuration for the L3Out.
        - Required when O(state) is C(merged) or C(replaced).
        - Provide O(config.routing_details.bgp) when O(config.routing_details.routing_protocol) is C(bgp),
          or O(config.routing_details.static) when it is C(static). The two are mutually exclusive.
        type: dict
        suboptions:
          routing_protocol:
            description:
            - The routing protocol for the L3Out.
            - C(bgp) - Use BGP routing.
            - C(static) - Use static routing.
            type: str
            required: true
            choices: [ bgp, static ]
          bgp:
            description:
            - BGP routing configuration.
            - Required when O(config.routing_details.routing_protocol) is C(bgp).
            - Mutually exclusive with O(config.routing_details.static).
            type: dict
            suboptions:
              auth:
                description:
                - Enable BGP authentication.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: bool
              bfd:
                description:
                - Enable BFD for BGP.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: bool
              hold_interval:
                description:
                - BGP hold interval in seconds.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: int
              keep_alive_interval:
                description:
                - BGP keepalive interval in seconds.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: int
              fabric1_details:
                description:
                - BGP configuration details for fabric 1.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: dict
                suboptions:
                  local_asn:
                    description:
                    - Local ASN for BGP peering.
                    type: str
                  auth_key:
                    description:
                    - BGP authentication key.
                    - This field is not logged in module output (no_log).
                    type: str
                  auth_key_encryption_type:
                    description:
                    - Encryption type for the authentication key.
                    - C(3des) - 3DES encryption.
                    - C(type6) - Type 6 encryption.
                    - C(type7) - Type 7 encryption.
                    type: str
                    choices: [ 3des, type6, type7 ]
                  advertise_host_routes:
                    description:
                    - Advertise host routes.
                    type: bool
                  advertise_default_route:
                    description:
                    - Advertise default route.
                    type: bool
                  configure_static_default_route:
                    description:
                    - Configure static default route.
                    type: bool
                  soft_reconfiguration_inbound:
                    description:
                    - Soft reconfiguration inbound setting.
                    type: str
                    choices: [ enabled, disabled, enabledAlways ]
                  default_originate:
                    description:
                    - Enable default originate.
                    type: bool
                  log_neighbor_change:
                    description:
                    - Log neighbor state changes.
                    type: bool
                  no_prepend:
                    description:
                    - Do not prepend local ASN to AS path.
                    type: bool
                  replace_as:
                    description:
                    - Replace AS path with local ASN.
                    type: bool
                  as_override:
                    description:
                    - Override AS path.
                    type: bool
                  disable_peer_as_check:
                    description:
                    - Disable peer AS check.
                    type: bool
                  allow_as_in_asn_occurence_number:
                    description:
                    - Number of times to allow local ASN in AS path.
                    type: int
                  ipv4_peering_details:
                    description:
                    - IPv4 BGP peering details.
                    type: dict
                    suboptions:
                      ipv4_route_map_in:
                        description:
                        - Inbound route map for IPv4.
                        type: str
                      ipv4_route_map_out:
                        description:
                        - Outbound route map for IPv4.
                        type: str
                  ipv6_peering_details:
                    description:
                    - IPv6 BGP peering details.
                    type: dict
                    suboptions:
                      ipv6_route_map_in:
                        description:
                        - Inbound route map for IPv6.
                        type: str
                      ipv6_route_map_out:
                        description:
                        - Outbound route map for IPv6.
                        type: str
              fabric2_details:
                description:
                - BGP configuration details for fabric 2.
                - Only applicable when O(config.routing_details.routing_protocol) is C(bgp).
                type: dict
                suboptions:
                  local_asn:
                    description:
                    - Local ASN for BGP peering.
                    type: str
                  auth_key:
                    description:
                    - BGP authentication key.
                    - This field is not logged in module output (no_log).
                    type: str
                  auth_key_encryption_type:
                    description:
                    - Encryption type for the authentication key.
                    - C(3des) - 3DES encryption.
                    - C(type6) - Type 6 encryption.
                    - C(type7) - Type 7 encryption.
                    type: str
                    choices: [ 3des, type6, type7 ]
                  advertise_host_routes:
                    description:
                    - Advertise host routes.
                    type: bool
                  advertise_default_route:
                    description:
                    - Advertise default route.
                    type: bool
                  configure_static_default_route:
                    description:
                    - Configure static default route.
                    type: bool
                  soft_reconfiguration_inbound:
                    description:
                    - Soft reconfiguration inbound setting.
                    type: str
                    choices: [ enabled, disabled, enabledAlways ]
                  default_originate:
                    description:
                    - Enable default originate.
                    type: bool
                  log_neighbor_change:
                    description:
                    - Log neighbor state changes.
                    type: bool
                  no_prepend:
                    description:
                    - Do not prepend local ASN to AS path.
                    type: bool
                  replace_as:
                    description:
                    - Replace AS path with local ASN.
                    type: bool
                  as_override:
                    description:
                    - Override AS path.
                    type: bool
                  disable_peer_as_check:
                    description:
                    - Disable peer AS check.
                    type: bool
                  allow_as_in_asn_occurence_number:
                    description:
                    - Number of times to allow local ASN in AS path.
                    type: int
                  ipv4_peering_details:
                    description:
                    - IPv4 BGP peering details.
                    type: dict
                    suboptions:
                      ipv4_route_map_in:
                        description:
                        - Inbound route map for IPv4.
                        type: str
                      ipv4_route_map_out:
                        description:
                        - Outbound route map for IPv4.
                        type: str
                  ipv6_peering_details:
                    description:
                    - IPv6 BGP peering details.
                    type: dict
                    suboptions:
                      ipv6_route_map_in:
                        description:
                        - Inbound route map for IPv6.
                        type: str
                      ipv6_route_map_out:
                        description:
                        - Outbound route map for IPv6.
                        type: str
          static:
            description:
            - Static routing configuration.
            - Required when O(config.routing_details.routing_protocol) is C(static).
            - Mutually exclusive with O(config.routing_details.bgp).
            type: dict
            suboptions:
              fabric1_static_routes:
                description:
                - Static routes for fabric 1.
                - Only applicable when O(config.routing_details.routing_protocol) is C(static).
                type: list
                elements: dict
                suboptions:
                  ip_version:
                    description:
                    - IP version for the static route.
                    type: str
                    required: true
                    choices: [ ipv4, ipv6 ]
                  ip_prefix:
                    description:
                    - Destination IP prefix for the route.
                    type: str
                    required: true
                  next_hop:
                    description:
                    - Next hop IP address.
                    type: str
                    required: true
                  switch_ids:
                    description:
                    - List of switch IDs where the route should be configured.
                    type: list
                    elements: str
                    required: true
                  route_preference:
                    description:
                    - Administrative distance for the route.
                    type: int
                  next_hop_name:
                    description:
                    - Name for the next hop.
                    type: str
                  tag:
                    description:
                    - Tag value for the route.
                    type: int
                  track_id:
                    description:
                    - Track ID for route tracking.
                    type: int
                  next_hop_vrf_name:
                    description:
                    - VRF name for the next hop.
                    type: str
              fabric2_static_routes:
                description:
                - Static routes for fabric 2.
                - Only applicable when O(config.routing_details.routing_protocol) is C(static).
                type: list
                elements: dict
                suboptions:
                  ip_version:
                    description:
                    - IP version for the static route.
                    type: str
                    required: true
                    choices: [ ipv4, ipv6 ]
                  ip_prefix:
                    description:
                    - Destination IP prefix for the route.
                    type: str
                    required: true
                  next_hop:
                    description:
                    - Next hop IP address.
                    type: str
                    required: true
                  switch_ids:
                    description:
                    - List of switch IDs where the route should be configured.
                    type: list
                    elements: str
                    required: true
                  route_preference:
                    description:
                    - Administrative distance for the route.
                    type: int
                  next_hop_name:
                    description:
                    - Name for the next hop.
                    type: str
                  tag:
                    description:
                    - Tag value for the route.
                    type: int
                  track_id:
                    description:
                    - Track ID for route tracking.
                    type: int
                  next_hop_vrf_name:
                    description:
                    - VRF name for the next hop.
                    type: str
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.1 or higher.
- L3Outs provide inter-fabric connectivity between ND-managed fabrics and external networks.
- The fabric_name parameter refers to the fabric context for the L3Out operations (typically fabric1).
- The RV(before) output shows existing L3Outs in the fabric before any changes.
- The RV(after) output shows L3Outs in the fabric after changes are applied.
- Changing the O(config.routing_details.routing_protocol) of an existing L3Out (for example from C(static) to C(bgp))
  is rejected by Nexus Dashboard with an HTTP 400 error. To switch routing protocol, remove the L3Out and recreate it
  with the desired protocol.
"""

EXAMPLES = r"""
- name: Create L3Out with routed interfaces and BGP
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: merged
    config:
      - name: my-l3out
        fabric1_name: DC1-Fabric
        fabric2_name: External-Fabric
        vrf1_name: production
        vrf2_name: external
        tenant1_name: tenant1
        tenant2_name: tenant2
        configured_fabrics: both
        ip_version: ipv4
        connectivity_details:
          routing_interface_type: routed
          links:
            - mtu: 9216
              ipv4_mask_length: 30
              switch1_details:
                switch_id: FDO12345678
                interface_name: Ethernet1/1
                interface_ipv4_address: 10.0.0.1
                routing_tag: 12345
              switch2_details:
                switch_id: FDO87654321
                interface_name: Ethernet1/1
                interface_ipv4_address: 10.0.0.2
                routing_tag: 54321
        routing_details:
          routing_protocol: bgp
          bgp:
            auth: false
            bfd: true
            hold_interval: 180
            keep_alive_interval: 60
            fabric1_details:
              local_asn: "65001"
              advertise_default_route: true
              ipv4_peering_details:
                ipv4_route_map_in: rm-in
                ipv4_route_map_out: rm-out
            fabric2_details:
              local_asn: "65002"
              advertise_default_route: true
  register: create_l3out

- name: Create L3Out with attach (deploy after creation)
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: merged
    config:
      - name: my-l3out-deployed
        attach: true
        fabric1_name: DC1-Fabric
        fabric2_name: External-Fabric
        vrf1_name: production
        vrf2_name: external
        configured_fabrics: both
        ip_version: ipv4
        connectivity_details:
          routing_interface_type: subInterface
          links:
            - vlan_id: 100
              mtu: 1500
              ipv4_mask_length: 30
              switch1_details:
                switch_id: FDO12345678
                interface_name: Ethernet1/1.100
                interface_ipv4_address: 10.0.0.1
              switch2_details:
                switch_id: FDO87654321
                interface_name: Ethernet1/1.100
                interface_ipv4_address: 10.0.0.2
        routing_details:
          routing_protocol: bgp
          bgp:
            fabric1_details:
              local_asn: "65001"
            fabric2_details:
              local_asn: "65002"

- name: Detach (undeploy) an existing L3Out
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: merged
    config:
      - name: my-l3out-deployed
        attach: false
        fabric1_name: DC1-Fabric
        fabric2_name: External-Fabric
        vrf1_name: production
        vrf2_name: external
        configured_fabrics: both
        ip_version: ipv4
        connectivity_details:
          routing_interface_type: subInterface
          links:
            - vlan_id: 100
              mtu: 1500
              ipv4_mask_length: 30
              switch1_details:
                switch_id: FDO12345678
                interface_name: Ethernet1/1.100
                interface_ipv4_address: 10.0.0.1
              switch2_details:
                switch_id: FDO87654321
                interface_name: Ethernet1/1.100
                interface_ipv4_address: 10.0.0.2
        routing_details:
          routing_protocol: bgp
          bgp:
            fabric1_details:
              local_asn: "65001"
            fabric2_details:
              local_asn: "65002"

- name: Create L3Out with subInterface and static routing
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: merged
    config:
      - name: l3out-static
        fabric1_name: DC1-Fabric
        fabric2_name: External-Fabric
        vrf1_name: production
        vrf2_name: external
        configured_fabrics: fabric1
        ip_version: ipv4
        connectivity_details:
          routing_interface_type: subInterface
          links:
            - vlan_id: 100
              mtu: 1500
              ipv4_mask_length: 24
              switch1_details:
                switch_id: FDO12345678
                interface_name: Ethernet1/2.100
                interface_ipv4_address: 192.168.100.1
                interface_description: "Link to external network"
              switch2_details:
                switch_id: FDO87654321
                interface_name: Ethernet1/2.100
                interface_ipv4_address: 192.168.100.2
                interface_description: "Link from DC1"
        routing_details:
          routing_protocol: static
          static:
            fabric1_static_routes:
              - ip_version: ipv4
                ip_prefix: 0.0.0.0/0
                next_hop: 192.168.100.254
                switch_ids:
                  - FDO12345678
                route_preference: 1

- name: Replace an existing L3Out completely
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: replaced
    config:
      - name: my-l3out
        fabric1_name: DC1-Fabric
        fabric2_name: External-Fabric
        vrf1_name: new-vrf
        vrf2_name: external
        configured_fabrics: fabric1
        ip_version: ipv4
        connectivity_details:
          routing_interface_type: routed
          links:
            - ipv4_mask_length: 30
              switch1_details:
                switch_id: FDO12345678
                interface_name: Ethernet1/3
                interface_ipv4_address: 10.0.1.1
              switch2_details:
                switch_id: FDO87654321
                interface_name: Ethernet1/3
                interface_ipv4_address: 10.0.1.2
        routing_details:
          routing_protocol: static
          static:
            fabric1_static_routes:
              - ip_version: ipv4
                ip_prefix: 0.0.0.0/0
                next_hop: 10.0.1.2
                switch_ids:
                  - FDO12345678

- name: Delete specific L3Outs
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: deleted
    config:
      - name: my-l3out
      - name: l3out-static

- name: Gather all L3Outs associated with a fabric
  cisco.nd.nd_manage_l3out:
    fabric_name: "{{ fabric_name }}"
    state: gathered
  register: gathered_l3outs
"""

RETURN = r"""
changed:
  description: Whether any changes were made.
  type: bool
  returned: always
before:
  description: The state of L3Outs in the fabric before any changes.
  type: list
  elements: dict
  returned: always
after:
  description: The state of L3Outs in the fabric after changes are applied.
  type: list
  elements: dict
  returned: always
diff:
  description: The differences between before and after states.
  type: list
  returned: when O(state) is not V(gathered)
  contains:
    before:
      description: State before changes.
      type: list
      elements: dict
    after:
      description: State after changes.
      type: list
      elements: dict
gathered:
  description:
    - All L3Out configurations associated with O(fabric_name).
    - Controller-provided fields defined by the module's O(config) argument specification are retained.
    - Secret fields are returned with their values masked.
    - The attach field reports controller attachment status. Supplying it to a
      write state can invoke the separate attachment action.
    - Masked secret placeholders must be replaced with the intended secret before
      gathered output is used as write-state configuration.
  returned: when O(state=gathered)
  type: list
  elements: dict
attachment_changed:
  description: Whether the requested attachment state changed.
  type: bool
  returned: when an attachment transition is accepted or planned
attachment_results:
  description:
    - Per-L3Out controller result rows in normal mode.
    - Planned attachment transitions in check mode.
  type: list
  elements: dict
  returned: when an attachment transition is accepted or planned
"""

import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import (
    NDStateMachineError,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    require_pydantic,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.l3out.l3out import (
    L3OutModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import (
    NDStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_l3out import (
    L3OutOrchestrator,
)

# Fields required by the OpenAPI l3Out schema for create/update operations
_WRITE_STATE_REQUIRED_FIELDS = [
    "fabric1_name",
    "fabric2_name",
    "vrf1_name",
    "vrf2_name",
    "configured_fabrics",
    "ip_version",
    "connectivity_details",
    "routing_details",
]


def _validate_config_for_state(module: AnsibleModule) -> None:
    """
    Validate that config items have all required fields for the current state.

    For merged/replaced states, the ND L3Out API requires a complete object.
    For deleted state, config must be provided with at least the L3Out name(s).
    For gathered state, config must be omitted or empty because only gather-all
    operations are supported.
    Validating locally produces clear error messages instead of opaque
    controller-side bulk item failures.
    """
    state = module.params.get("state")
    config = module.params.get("config") or []

    if state == "gathered":
        if config:
            module.fail_json(
                msg=(
                    "config is not supported when state is gathered because this module currently supports "
                    "gather-all only; omit config or use an empty list."
                )
            )
        return

    if state == "deleted" and not config:
        module.fail_json(
            msg=("The 'config' parameter is required for state=deleted. " "Provide a list of L3Outs to delete, each with at least a 'name' field.")
        )

    if state not in ("merged", "replaced"):
        return

    for idx, item in enumerate(config):
        missing = [f for f in _WRITE_STATE_REQUIRED_FIELDS if not item.get(f)]
        if missing:
            name = item.get("name", f"config[{idx}]")
            module.fail_json(
                msg=(
                    f"L3Out '{name}': missing required fields for state={state}: "
                    f"{', '.join(missing)}. "
                    f"All L3Out fields are required for create/update operations."
                )
            )


def _attachment_requests(nd_state_machine: NDStateMachine) -> list:
    """Return only attachment transitions not already satisfied/accepted."""
    observed = {item.name: item.attach for item in nd_state_machine.before if item.attach is not None}
    effects = getattr(nd_state_machine.model_orchestrator, "attachment_effects", {})
    written = {item.get_identifier_value() for item in getattr(nd_state_machine, "sent", ())}

    requests = []
    for item in nd_state_machine.proposed:
        if item.attach is None:
            continue
        # A newly created L3Out is detached by default.  This makes an
        # explicit attach=false idempotent without posting a redundant action.
        # ND also resets attachment after every accepted definition update.
        # In-run attachment effects take precedence because connectivity and
        # protocol-replacement workflows may already have restored attachment.
        if item.name in effects:
            current = effects[item.name]
        elif item.get_identifier_value() in written:
            current = False
        else:
            current = observed.get(item.name, False)
        if current != item.attach:
            requests.append({"name": item.name, "attach": item.attach})
    return requests


def _handle_attachments(nd_state_machine: NDStateMachine, check_mode: bool) -> dict:
    """
    Process attach/detach operations for L3Outs that have the attach field set.

    This is called after manage_state() completes to handle deployment operations.
    Attach/detach is a separate API action endpoint and is excluded from the
    model diff, so this function explicitly tracks and reports changes.

    Updates can reset attachment state, so an updated L3Out requested as
    attached must be attached again even when it was previously attached.

    Returns:
        A dict with attachment change status and successful action evidence.

    Raises:
        Any controller, response-contract, or per-item failure. Failures must
        never be downgraded to warnings or retried as ambiguous mutations.
    """
    result = {"attachment_changed": False, "attachment_results": []}
    # Compute requests before projecting definition-write effects. The state
    # machine can share model objects between proposed and existing; mutating
    # existing first would also overwrite the explicit desired attach value.
    attachments = _attachment_requests(nd_state_machine)
    effects = getattr(nd_state_machine.model_orchestrator, "attachment_effects", {})
    if effects:
        # Project controller-confirmed reset/transition evidence before the
        # next action. If reattachment fails, failure output must not claim the
        # desired attached state that the definition PUT already invalidated.
        _apply_attachment_state(
            nd_state_machine,
            [{"name": name, "attach": attach} for name, attach in effects.items()],
        )

    if not attachments:
        return result

    if check_mode:
        result["attachment_changed"] = True
        result["attachment_results"] = attachments
        _apply_attachment_state(nd_state_machine, attachments)
        return result

    api_result = nd_state_machine.model_orchestrator.set_attachments(attachments)
    result["attachment_changed"] = True
    result["attachment_results"] = api_result["results"]
    _apply_attachment_state(nd_state_machine, attachments)

    return result


def _apply_attachment_state(nd_state_machine: NDStateMachine, attachments: list) -> None:
    """Project planned/controller-accepted attachment effects into after state."""
    desired = {item["name"]: item["attach"] for item in attachments}
    existing = getattr(nd_state_machine, "existing", None)
    if existing is None:
        return
    for item in existing:
        if item.name in desired:
            item.attach = desired[item.name]
    output = getattr(nd_state_machine, "output", None)
    assign = getattr(output, "assign", None)
    if callable(assign):
        assign(after=existing)


def _merge_attachment_output(output: dict, attachment_result: dict) -> None:
    """Add a controller-accepted/planned transition to the module result."""
    if not attachment_result["attachment_changed"]:
        return
    output["changed"] = True
    output["attachment_changed"] = True
    output["attachment_results"] = attachment_result["attachment_results"]


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(L3OutModel.get_argument_spec())

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=[
            ("state", "merged", ["config"]),
            ("state", "replaced", ["config"]),
            ("state", "deleted", ["config"]),
        ],
    )
    require_pydantic(module)

    # Validate required fields before entering state machine
    _validate_config_for_state(module)

    nd_state_machine = None

    try:
        # Initialize StateMachine
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=L3OutOrchestrator,
        )

        # Pre-normalize: resolve management IP switch_id values to serials
        # before diffing. ND stores serials, so proposed items using IPs would
        # otherwise always appear "changed" vs. the serial-based current state.
        if module.params.get("state") in ("merged", "replaced"):
            for item in nd_state_machine.proposed:
                nd_state_machine.model_orchestrator._resolve_links(item)

        # Manage state (merged, replaced, deleted, gathered)
        nd_state_machine.manage_state()

        # Attachment is a separate controller mutation and must never run for gathered.
        attach_result = {
            "attachment_changed": False,
            "attachment_failures": [],
        }

        # Post-state: handle attach/detach operations
        if module.params["state"] != "gathered":
            attach_result = _handle_attachments(nd_state_machine, module.check_mode)

        # Format output
        output = nd_state_machine.output.format()

        # Merge attachment state into output
        _merge_attachment_output(output, attach_result)

        module.exit_json(**output)

    except NDStateMachineError as e:
        try:
            output = nd_state_machine.output.format() if nd_state_machine else {}
        except Exception:
            output = {}
        error_msg = f"Module execution failed: {str(e)}"
        if module.params.get("output_level") == "debug":
            error_msg += f"\nTraceback:\n{traceback.format_exc()}"
        module.fail_json(msg=error_msg, **output)

    except Exception as e:
        try:
            output = nd_state_machine.output.format() if nd_state_machine else {}
        except Exception:
            output = {}
        error_msg = f"Module failed: {str(e)}"
        if module.params.get("output_level") == "debug":
            error_msg += f"\nTraceback:\n{traceback.format_exc()}"
        module.fail_json(msg=error_msg, **output)


if __name__ == "__main__":
    main()
