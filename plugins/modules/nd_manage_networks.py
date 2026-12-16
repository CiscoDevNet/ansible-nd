#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

DOCUMENTATION = r"""
---
module: nd_manage_networks
version_added: "2.0.0"
short_description: Manages Network definitions on Cisco Nexus Dashboard.
description:
  - Manages Network definitions, switch attachments, and deployment on Cisco Nexus Dashboard.
  - Supported standalone fabrics include Data Center VXLAN EVPN and AI Data Center VXLAN EVPN
    fabrics with iBGP or eBGP, Campus VXLAN EVPN fabrics, and External and
    Inter-fabric Connectivity fabrics.
  - Automatically detects the fabric type from Nexus Dashboard.
  - Supports Fabric groups and Multi-cluster Fabric groups. Use C(child_fabric_config)
    for member-specific settings. When targeting a member directly, only
    V(gathered) is supported; make changes through the parent fabric.
  - Supported Network definition properties include identity, VLAN, gateway,
    PVLAN, TRM, and netflow. Playbooks cannot select Network template names or
    supply template configuration. Supported PVLAN modes select ND shipping
    templates internally.
author:
  - Akshayanat C S (@achengam)
options:
  deletion_mode:
    description:
      - V(standard) retains the normal detach, deploy and delete workflow.
      - V(finalize) deletes only explicitly listed definitions without attachment or deployment requests.
        The caller is responsible for completing detachment and deployment before selecting this mode.
      - Finalization requires O(state=deleted), non-empty O(config), and a standalone Manage fabric.
        Normal definition discovery, input validation and deletion error handling still apply.
      - Finalization does not perform additional attachment-readiness or post-delete absence queries.
        A successful result confirms definition operations succeeded; it is not an independent resource or switch audit.
    type: str
    choices: [standard, finalize]
    default: standard
  fabric_name:
    description:
      - Name of the fabric to operate on.
      - The module auto-detects whether this is a standalone, parent, or child
        fabric and routes accordingly.
    type: str
    required: true
  state:
    description:
      - Desired state of Network resources.
      - V(merged) creates named Networks when absent and updates supplied properties, preserving omitted properties and unlisted Networks.
      - V(replaced) creates or replaces named Network definitions. Omitted manageable scalars reset to defaults or clear where supported;
        omitted lists clear or default. Unlisted Networks remain unchanged.
      - V(overridden) uses V(replaced) property semantics and deletes Networks omitted from O(config).
      - Existing allocated Network IDs and VLAN IDs are retained when omitted. Attachment-only and deployment-only entries do not replace definitions.
      - V(deleted) removes specified Networks (or all if config is empty).
      - V(gathered) returns current Network state.
      - V(staged) uses V(replaced) definition semantics for listed Networks,
        so omitted definition properties can be reset to their defaults.
      - V(staged) uses fabric-wide V(overridden) attachment scope by default.
        Use O(staged_attachment_scope=listed) to preserve attachments on unlisted Networks.
        Staged detachment never removes Network definitions.
      - V(staged) always skips deployment. Item-level C(deploy=true) is ignored;
        deploy staged changes later with a deployment workflow.
      - V(staged) with C(config=[]) stages detachment of every current Network
        attachment with O(staged_attachment_scope=fabric), or does nothing with O(staged_attachment_scope=listed).
    type: str
    choices: [ merged, replaced, overridden, deleted, gathered, staged ]
    default: merged
  staged_attachment_scope:
    description:
      - Controls which Networks are considered for attachment reconciliation in O(state=staged).
      - V(fabric) stages detachment of attachments omitted from the full desired fabric configuration.
      - V(listed) stages attachment changes only for Networks named in O(config). Other Networks and their attachments remain unchanged.
      - For a listed Network, omit C(attach) or set C(attach=[]) to stage detachment from all switches.
      - This option does not change definition reconciliation or trigger deployment. V(listed) is only valid with O(state=staged).
    type: str
    choices: [ fabric, listed ]
    default: fabric
  config_actions:
    description:
      - Controls optional deployment after Network changes.
      - When omitted, deployment is enabled and scoped by Network name and affected switch IDs.
      - C(type=switch) deploys pending configuration on affected switches, including configuration from other resources.
      - In V(merged), when the task lists attachment switches, optional switch deployment is limited to those switches.
        Existing attachments omitted from the task remain attached.
      - When the task lists no switches, affected current attachments supply the switch targets; no targets are reported as a skip.
      - C(type=resource) deploys the named Networks to their affected switches.
      - When no switch targets exist, deployment is skipped with C(no_targets) for either scope.
      - Per-item C(config[].deploy) overrides are supported only with C(type=resource).
      - Required detach cleanup before Network deletion is always resource-filtered
        by Network name and affected switch IDs, regardless of C(type).
      - When a Network has no attachment targets, no cleanup deployment is sent;
        the module proceeds directly to definition removal.
      - C(state=staged) always skips deployment.
    type: dict
    suboptions:
      deploy:
        description: Whether to deploy pending Network changes.
        type: bool
        default: true
      type:
        description: Scope for optional deployment.
        type: str
        choices: [ switch, resource ]
        default: resource
  config:
    description:
      - List of Network definition configurations to manage.
      - Each element defines a Network with identity, VLAN, gateway,
        PVLAN, attachment, deployment, and other settings.
      - Entries containing only the Network name and attachment or deployment settings manage those operations without replacing the definition.
      - On standalone fabrics, all Network definition, attachment, and deployment
        options are applied directly to the target fabric.
      - In V(merged), supplied IGMP or NetFlow monitor settings use existing
        TRM or NetFlow enablement when the corresponding flag is omitted.
        This applies at the same standalone or child-fabric scope.
      - For parent fabrics, each item may include a C(child_fabric_config) list
        to provide per-child-fabric overrides. The parent-level C(attach) and
        C(deploy) options are applied only on the parent
        fabric and are not sent to child fabrics.
      - On Fabric groups and Multi-cluster Fabric groups, child-only properties must be placed under
        C(child_fabric_config). Supplying them at the top level is rejected for
        V(merged), V(replaced), V(overridden), and V(staged). These properties
        are ignored in top-level V(gathered) and V(deleted) selectors.
      - For child fabrics targeted directly, only C(state=gathered) is supported.
    type: list
    elements: dict
    default: []
    suboptions:
      network_name:
        description: Name of the Network.
        type: str
      display_name:
        description: Display name.
        type: str
      vrf_name:
        description: VRF name associated with the Network.
        type: str
      network_mode:
        description:
          - Network mode.
          - When omitted, existing Networks retain their current network_mode in V(merged), V(replaced), V(overridden), and V(staged).
          - Their existing VRF association is also retained when both C(network_mode) and C(vrf_name) are omitted.
          - Specify C(network_mode) explicitly to request a network_mode change, or if the existing network_mode cannot be determined from controller readback.
          - New ordinary Networks default to Layer 3. New primary PVLANs without L3 properties and secondary PVLANs resolve to Layer 2.
          - New Layer 3 and Layer 2 with VRF Networks require C(vrf_name).
          - Layer 2 with VRF requires fabric Security Groups and MAC segmentation.
          - External fabrics support only Layer 2 definitions. Omitted C(network_mode) resolves to Layer 2.
          - External definition options are C(network_name), C(vlan_id), optional C(vlan_name), and optional C(network_id).
          - ND assigns the External Network ID when C(network_id) is omitted during creation.
          - External Networks require C(vlan_id) on creation. VRF, gateway, PVLAN, and other feature settings are not supported.
          - Layer 2 Networks do not accept L3-only properties such as gateways, MTU, and ARP suppression.
        type: str
        choices: [ layer2, layer2WithVrf, layer3 ]
      x_connect:
        description: Enable Layer 2 cross-connect; not applicable on parent fabrics.
        type: bool
      deploy:
        description:
          - Per-Network deployment override, valid only with C(config_actions.type=resource).
          - When omitted, inherits C(config_actions.deploy).
          - For parent fabrics, deployment is performed once after all child
            fabric tasks complete.
          - Applies only to parent/standalone Network attachments, not child
            fabric override entries.
          - For C(state=deleted), the C(deploy) value is ignored; the module
            detaches existing attachments, deploys the detach using a
            resource-filtered Network name and affected switch IDs regardless
            of C(config_actions.type), and then removes the Network. A Network
            with no attachment targets proceeds directly to definition removal
            without a cleanup deployment.
        type: bool
        default: true
      attach:
        description:
          - Parent/standalone switch attachment entries for this Network.
          - Switches are identified by management IP address and resolved before
            attachment changes are applied.
          - If C(attach) entries are present, the module attaches the Network to
            those switches.
          - ND may identify a vPC peer to attach automatically. List each member
            explicitly to set its attachment VLAN, ports, or switch-local options.
          - In C(state=replaced), omitting C(attach) deattaches existing
            attachments for the matching Network.
          - In C(state=overridden), attachments not specified in the desired
            configuration are deattached.
          - External and Inter-fabric Connectivity fabrics do not support C(attachment_options),
            C(interface_group_name), or customer VLAN mapping (C(mapping_type) and C(customer_vlan)).
            C(native_vlan) and C(freeform_config) remain supported.
          - Not supported under C(child_fabric_config).
        type: list
        elements: dict
        suboptions:
          ip_address:
            description: Switch management IP address.
            type: str
            required: true
          vlan_id:
            description:
              - Attachment VLAN ID.
              - Changing the VLAN of an existing vPC attachment affects both members. List both members under C(attach)
                with the same new C(vlan_id), or the module fails before writing.
              - Reapplying the current attachment VLAN or changing only one member's ports does not require listing both members.
            type: int
          interfaces:
            description:
              - Interface attachment entries.
              - Under C(state=merged), omission preserves existing port bindings.
              - Under V(replaced) and V(overridden), omission clears existing port bindings on a listed attachment.
              - An explicit empty list requests no interface bindings and also
                supports a new switch-only attachment.
              - In V(replaced), V(overridden) and V(staged), removed ports cause the exact Network/switch attachment
                to be detached and reattached with desired ports before any final deployment.
            type: list
            elements: dict
            suboptions:
              mode:
                description:
                  - Interface mode.
                  - C(normal) Networks allow C(access), C(dot1q_tunnel), and C(trunk).
                  - C(primary) Networks allow C(promiscuous) and C(trunk_promiscuous).
                  - C(community) and C(isolated) Networks allow C(pvlan_host) and C(trunk_secondary).
                type: str
                required: true
                choices: [ access, dot1q_tunnel, trunk, promiscuous, trunk_promiscuous, pvlan_host, trunk_secondary ]
              interface_range:
                description: Interface or interface range.
                type: str
                required: true
              interface_group_name:
                description:
                  - Interface group name.
                  - Supported only with C(mode=access) or C(mode=trunk).
                type: str
              native_vlan:
                description:
                  - Whether this is a native VLAN attachment.
                  - Supported only with C(mode=trunk).
                  - Cannot be combined with C(mapping_type=single).
                type: bool
                default: false
              mapping_type:
                description:
                  - VLAN mapping type.
                  - Supported only with C(mode=trunk).
                  - C(single) requires C(customer_vlan) and cannot be combined with C(native_vlan=true).
                type: str
                choices: [ none, single ]
              customer_vlan:
                description:
                  - Customer VLAN.
                  - Supported only with C(mapping_type=single).
                type: int
          deploy:
            description: Per-attachment deploy flag.
            type: bool
            default: true
          attachment_options:
            description:
              - Switch-specific attachment options.
              - In V(merged), omitted options retain saved writable values; an empty dictionary resets the options.
              - In V(replaced) and V(overridden), omitted options reset to defaults or are cleared, including route-target lists.
            type: dict
            suboptions:
              dpu_secure:
                description: Enable DPU secure mode for this attachment; smart switches only.
                type: bool
              dpu_affinity:
                description: DPU affinity for this attachment; smart switches only.
                type: str
                choices: [ dynamic, dpu1, dpu2, dpu3, dpu4 ]
              svi_enabled:
                description: Set the SVI administrative state when an SVI exists.
                type: bool
              switch_route_target_import:
                description: Switch-level import route targets for VXLAN Network attachments on switches with the Border or Border Gateway role.
                type: list
                elements: str
              switch_route_target_export:
                description: Switch-level export route targets for VXLAN Network attachments on switches with the Border or Border Gateway role.
                type: list
                elements: str
              is_active:
                description: Active switch selection for classic and routed fabrics only.
                type: bool
          freeform_config:
            description:
              - Additional free-form CLI configuration for this attachment.
              - Omission preserves the saved value in V(merged) and clears it in V(replaced) and V(overridden).
            type: str
      network_id:
        description:
          - Network segment ID.
          - An omitted ID preserves the existing Network identity on standalone fabrics and Fabric groups,
            including in C(replaced), C(overridden), and C(staged).
        type: int
      vlan_id:
        description:
          - VLAN ID.
          - Omission preserves the observed existing VLAN ID on standalone Networks and parent definitions in
            Fabric groups or Multi-cluster Fabric groups, including under C(replaced), C(overridden), and C(staged).
          - No VLAN ID is inferred when the controller does not return one. Attachment VLAN IDs are managed separately.
        type: int
      vlan_network_type:
        description:
          - VLAN network type.
          - New Networks default to C(normal). Omission preserves an existing Network's type in all write states,
            including C(replaced), C(overridden), and C(staged).
          - C(primary) is mapped to the ND private primary Network type.
          - C(primary) supports Layer 2 and Layer 3. When its network_mode is derived, VRF or L3-specific properties select Layer 3
            and require O(config.vrf_name); otherwise it uses Layer 2.
          - C(community) and C(isolated) are mapped to private secondary Network templates and require O(config.primary_network_id).
          - C(primary), C(community), and C(isolated) are not supported on Multi-cluster Fabric groups.
          - PVLAN definition and attachment changes require a Data Center VXLAN EVPN fabric with private VLAN enabled.
          - For Fabric groups, every member fabric must meet these requirements. PVLAN configuration is not supported on
            Campus VXLAN fabrics or Fabric groups containing Campus VXLAN members.
          - C(normal) Networks allow C(access), C(dot1q_tunnel), and C(trunk) attachment interface modes.
          - C(primary) Networks allow C(promiscuous) and C(trunk_promiscuous) attachment interface modes.
          - C(community) and C(isolated) Networks allow C(pvlan_host) and C(trunk_secondary) attachment interface modes.
        type: str
        choices: [ normal, primary, community, isolated ]
      primary_network_id:
        description:
          - Primary Network ID used by C(community) and C(isolated) Networks.
          - When O(config.vlan_network_type) is omitted, an existing secondary Network retains its primary binding unless this option is supplied.
        type: int
      vlan_name:
        description: VLAN name; names over 32 characters require switch support for long VLAN names.
        type: str
      route_target_both:
        description:
          - Enable automatic L2VNI route-target import/export assignment.
          - NX-OS specific.
          - Configure this on the standalone fabric or the Fabric-group parent, not under O(config.child_fabric_config).
        type: bool
      gateway_ipv4_address:
        description:
          - IPv4 gateway address and prefix.
          - An empty string clears the gateway; omission in V(merged) preserves it.
        type: str
      gateway_ipv6_address:
        description:
          - IPv6 gateway address and prefix.
          - An empty string clears the gateway; omission in V(merged) preserves it.
        type: str
      secondary_gateway_ipv4_collection:
        description: Secondary IPv4 gateway addresses.
        type: list
        elements: str
      secondary_gateway_ipv6_collection:
        description: Secondary IPv6 gateway addresses.
        type: list
        elements: str
      vlan_intf_desc:
        description: VLAN interface description.
        type: str
      mtu:
        description:
          - Network interface MTU.
          - Defaults to C(9216) for Layer 3 definition creation and replacement. Omission in V(merged) preserves the current value.
        type: int
      arp_suppression:
        description:
          - Enable ARP suppression.
          - Requires an SVI and NX-OS.
          - Defaults to C(false) for definition creation and replacement. Omission in V(merged) preserves the current value.
        type: bool
      routing_tag:
        description: Routing tag; NX-OS only.
        type: int
      dhcp_servers:
        description: DHCP relay servers; requires fabric Tenant DHCP; not applicable on parent fabrics.
        type: list
        elements: dict
        suboptions:
          server_address:
            description: DHCP server address.
            type: str
            required: true
          server_vrf:
            description: DHCP server VRF.
            type: str
      loopback_id:
        description: Loopback ID; not applicable on parent fabrics.
        type: int
      igmp_version:
        description:
          - IGMP version; not applicable on parent fabrics.
          - Requires IPv4 TRM at the same scope.
          - NX-OS supports versions 2-3; IOS-XE supports 1-3.
        type: int
        choices: [ 1, 2, 3 ]
      trm_enable:
        description: Enable IPv4 Tenant Routed Multicast; requires fabric IPv4 TRM; not applicable on parent fabrics.
        type: bool
      ipv6_trm:
        description: Enable IPv6 Tenant Routed Multicast; not applicable on parent fabrics.
        type: bool
      multicast_group_address:
        description:
          - Multicast group address; not applicable on parent fabrics.
          - Omit this option on fabrics configured for ingress replication.
          - When omitted, ND assigns the address on creation and preserves it on updates, including V(replaced), V(overridden), and V(staged).
          - After changing a fabric from ingress replication to multicast, specify this option when updating an existing Network
            that has no multicast group, even if automatic multicast group generation is enabled.
          - An empty string or YAML null is treated as omitted.
        type: str
      netflow_enable:
        description:
          - Enable netflow.
          - Requires fabric NetFlow and NX-OS.
          - Not applicable on parent fabrics.
          - Defaults to C(false) for definition creation and replacement. Omission in V(merged) preserves the current value.
        type: bool
      vlan_netflow_monitor:
        description:
          - Layer 2 VLAN NetFlow monitor name.
          - Requires O(config[].netflow_enable=true).
          - Not applicable on parent fabrics.
          - Use a fabric-defined Layer 2 monitor; Campus requires N9000.
        type: str
      interface_netflow_monitor:
        description:
          - Interface netflow monitor name.
          - Requires O(config[].netflow_enable=true).
          - Not applicable on parent fabrics.
          - Not valid for Layer 2 Only Networks.
          - Use a fabric-defined Layer 3 monitor on N9000; the fabric Layer 2 Record must be disabled.
        type: str
      gateway_on_border:
        description: Enable L3 gateway on border and border gateway switches; not applicable on parent fabrics.
        type: bool
      child_fabric_config:
        description:
          - Per-child-fabric override entries for Fabric groups and Multi-cluster Fabric groups.
          - Each entry targets a child member fabric and may override its
            fabric-instance multicast, DHCP, TRM, and NetFlow settings.
          - In V(merged), omitted fields retain existing child settings.
          - For definition requests in V(replaced) and V(overridden), omitted editable settings reset on member fabrics,
            including when the member entry is omitted. Inherited parent fields and allocated multicast addresses are retained.
          - C(attach), C(deploy), Network name, mode, VRF,
            Network ID, VLAN ID, VLAN name, gateways, interface description,
            MTU, routing tag, ARP suppression,
            and PVLAN fields remain parent-owned.
          - Ignored when C(state=deleted); child fabric tasks are not executed
            for delete operations.
        type: list
        elements: dict
        suboptions:
          fabric_name:
            description: Child fabric name.
            type: str
            required: true
          x_connect:
            description: Child cross-connect; Layer 2 Networks only.
            type: bool
          dhcp_servers:
            description: DHCP relay servers; requires Tenant DHCP enabled on the child fabric.
            type: list
            elements: dict
            suboptions:
              server_address:
                description: DHCP server address.
                type: str
                required: true
              server_vrf:
                description: DHCP server VRF.
                type: str
          loopback_id:
            description: Loopback ID.
            type: int
          igmp_version:
            description:
              - IGMP version.
              - Requires O(config[].child_fabric_config[].trm_enable=true).
              - NX-OS supports versions 2-3; IOS-XE supports 1-3.
            type: int
            choices: [ 1, 2, 3 ]
          trm_enable:
            description: Enable IPv4 Tenant Routed Multicast. Requires the feature to be enabled in the child fabric settings.
            type: bool
          ipv6_trm:
            description: Enable IPv6 Tenant Routed Multicast.
            type: bool
          multicast_group_address:
            description:
              - Multicast group address.
              - Omit this option on members configured for ingress replication.
              - When omitted, preserves the child fabric's current address.
              - After changing a member fabric from ingress replication to multicast, specify this option under that member's C(child_fabric_config)
                when updating an existing Network that has no multicast group on that member, even if automatic multicast group generation is enabled.
              - An empty string or YAML null is treated as omitted.
            type: str
          netflow_enable:
            description: Enable NetFlow; requires child fabric NetFlow and NX-OS.
            type: bool
          vlan_netflow_monitor:
            description:
              - Layer 2 VLAN NetFlow monitor name.
              - Requires O(config[].child_fabric_config[].netflow_enable=true).
              - Use a fabric-defined Layer 2 monitor; Campus requires N9000.
            type: str
          interface_netflow_monitor:
            description:
              - Interface netflow monitor name.
              - Requires O(config[].child_fabric_config[].netflow_enable=true).
              - Not valid for Layer 2 Only Networks.
              - Use a fabric-defined Layer 3 monitor on N9000; the fabric Layer 2 Record must be disabled.
            type: str
          gateway_on_border:
            description: Enable gateway on border; effective only on border and border gateway switches.
            type: bool
extends_documentation_fragment:
  - cisco.nd.modules
  - cisco.nd.check_mode
"""
EXAMPLES = r"""
# Standalone fabric - create an L2 Network
- name: Create an L2-only Network on a standalone fabric
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config:
      - network_name: Network_BLUE
        network_mode: layer2
        network_id: 50010
        vlan_id: 2001
        vlan_name: Network_BLUE_VLAN
        deploy: false

# Standalone fabric - create a Network and attach it to a switch
- name: Create a Network and attach it to a switch interface
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config:
      - network_name: Network_BLUE
        network_mode: layer2
        network_id: 50010
        vlan_id: 2001
        vlan_name: Network_BLUE_VLAN
        attach:
          - ip_address: 192.0.2.10
            vlan_id: 2001
            interfaces:
              - mode: access
                interface_range: Ethernet1/10
    config_actions:
      type: switch

# Standalone fabric - create an L3 Network
- name: Create an L3 Network associated with a VRF
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config_actions:
      type: resource
    config:
      - network_name: Network_L3
        network_mode: layer3
        vrf_name: Tenant_A
        network_id: 50020
        vlan_id: 2002
        vlan_name: Network_L3_VLAN
        route_target_both: true
        gateway_ipv4_address: 10.10.20.1/24
        arp_suppression: true
        routing_tag: 12345
        deploy: false

# Standalone fabric - create a private primary Network
- name: Create a private primary Network
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config:
      - network_name: PVLAN_PRIMARY
        vlan_network_type: primary
        network_mode: layer2
        network_id: 50100
        vlan_id: 2100
        deploy: false

# Standalone fabric - create a private secondary community Network
- name: Create a private secondary community Network
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config:
      - network_name: PVLAN_COMMUNITY
        vlan_network_type: community
        primary_network_id: 50100
        network_id: 50101
        vlan_id: 2101
        vlan_name: PVLAN_COMMUNITY_VLAN
        route_target_both: true
        multicast_group_address: 239.1.1.101
        deploy: false

# Standalone fabric - create a private secondary isolated Network
- name: Create a private secondary isolated Network
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: merged
    config:
      - network_name: PVLAN_ISOLATED
        vlan_network_type: isolated
        primary_network_id: 50100
        network_id: 50102
        vlan_id: 2102
        deploy: false

# Fabric group - create Network with child fabric overrides
- name: Create Network on a parent fabric with child fabric overrides
  cisco.nd.nd_manage_networks:
    fabric_name: fabric_group
    state: merged
    config:
      - network_name: Network_PARENT
        network_mode: layer3
        vrf_name: TENANT_BLUE
        network_id: 50030
        vlan_id: 2030
        vlan_name: Network_PARENT_VLAN
        gateway_ipv4_address: 192.0.2.1/24
        child_fabric_config:
          - fabric_name: child_fabric_1
            multicast_group_address: 239.1.1.30

# Child fabric - gathered only
- name: Gather Networks on a child fabric
  cisco.nd.nd_manage_networks:
    fabric_name: child_fabric_1
    state: gathered
    config: []

# Delete Networks
- name: Delete a Network
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: deleted
    config:
      - network_name: Network_BLUE
        network_mode: layer2

# Replace Network configuration
- name: Replace Network configuration
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: replaced
    config:
      - network_name: Network_BLUE
        network_mode: layer2
        network_id: 50010
        vlan_id: 2001
        vlan_name: Network_BLUE_REPLACED

# Override Network configuration
- name: Override Network configuration
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: overridden
    config:
      - network_name: Network_BLUE
        network_mode: layer2
        network_id: 50010
        vlan_id: 2001

- name: Stage complete desired Network attachments without deployment
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: staged
    config:
      - network_name: Network_BLUE
        network_mode: layer2
        network_id: 50010
        vlan_id: 2001
        vlan_name: Network_BLUE_VLAN
        deploy: true
        attach:
          - ip_address: 192.0.2.10
            interfaces:
              - interface_range: Ethernet1/10
                mode: trunk
      - network_name: Network_GREEN
        network_mode: layer2
        network_id: 50011
        vlan_id: 2002
        vlan_name: Network_GREEN_VLAN
        attach:
          - ip_address: 192.0.2.11
            interfaces:
              - interface_range: Ethernet1/11
                mode: trunk

- name: Stage removal of a switch from one Network without touching other Networks
  cisco.nd.nd_manage_networks:
    fabric_name: fab1
    state: staged
    staged_attachment_scope: listed
    config:
      - network_name: Network_BLUE
        attach:
          - ip_address: 192.0.2.10
"""
RETURN = r"""
network_staging_effects:
  description:
    - Compact request-bound effect scope for V(staged), independent of output verbosity.
    - Reports affected whole switches from accepted attachment writes and changed Network definitions using existing native observations.
    - C(complete=true) requires successful non-check-mode execution, complete snapshots and bounded known effects.
    - O(staged_attachment_scope=listed) reports C(observed_scope=listed_staged_attachments) and cannot produce a complete fabric-wide receipt.
    - Custom or dynamic effects, incomplete observations and unknown switch identities require the caller to use full reconciliation.
    - This receipt describes staging effects and does not prove deployment or successful completion of the caller's whole run.
  type: dict
  returned: when the standalone staged workflow returns a result
deletion_finalization:
  description:
    - Version-1 operation result returned by O(deletion_mode=finalize), including resource, fabric name,
      requested names, request digest, and existing definitions from normal CRUD discovery.
    - C(detach_attempts) and C(deployment_attempts) are zero for this continuation.
    - C(deletion_operations_succeeded) is null in check mode, true when definition processing succeeds,
      and false when the returned definition result reports failure. Already absent targets can succeed without a DELETE request.
    - This result does not claim verified attachment readiness, definition absence, or final device convergence.
  returned: when O(deletion_mode=finalize) reaches definition planning
  type: dict
changed:
  description: Whether the module changed Network, attachment, or deployment state.
  returned: always
  type: bool
  sample: true
output_level:
  description: The output verbosity level in effect for the run, echoing the O(output_level) parameter.
  returned: always
  type: str
  sample: normal
before:
  description:
    - Network configuration present on ND before the operation.
    - Structured in the same user-facing form as O(config) where possible.
  returned: top-level for standalone and parent-only workflows; nested under parent_fabric and child_fabrics when child tasks run
  type: list
  elements: dict
  sample:
    - network_name: Network_BLUE
      network_mode: layer2
      network_id: 50010
      vlan_id: 2001
after:
  description:
    - Network configuration present on ND after the operation.
    - In check mode, the configuration that would result had the module run outside check mode.
  returned: top-level for standalone and parent-only workflows; nested under parent_fabric and child_fabrics when child tasks run
  type: list
  elements: dict
  sample:
    - network_name: Network_BLUE
      network_mode: layer2
      network_id: 50010
      vlan_id: 2001
diff:
  description: Configuration diff calculated by the module.
  returned: when O(state) is not V(gathered)
  type: list
  elements: dict
  sample:
    - network_name: Network_BLUE
      vlan_id: 2001
proposed:
  description: Network configuration proposed by the module before reconciliation with the controller.
  returned: when O(output_level) is V(info) or V(debug), and on selected check-mode or failure paths.
  type: list
  elements: dict
  sample:
    - network_name: Network_BLUE
      network_mode: layer2
      network_id: 50010
      vlan_id: 2001
gathered:
  description: Network configuration returned by the controller in user-facing format.
  returned: when O(state) is V(gathered)
  type: list
  elements: dict
  sample:
    - network_name: Network_BLUE
      network_mode: layer2
      network_id: 50010
      vlan_id: 2001
workflow_trace:
  description: Internal workflow trace entries collected by the Network coordinator.
  returned: when O(output_level) is V(debug) or verbosity is 3 or higher
  type: list
  elements: dict
  sample:
    - event: standalone_workflow_start
      state: merged
msg:
  description: Human-readable status or failure message.
  returned: on failure and on selected no-op or child-fabric failure paths
  type: str
  sample: "Unexpected error: controller rejected Network payload"
config_actions:
  description: Per-target optional deploy plan and execution results.
  returned: when an optional deploy is planned, completed, or skipped
  type: list
  elements: dict
fabric_type:
  description:
    - Resolved fabric topology used by the workflow.
    - Values include V(standalone), V(multisite_parent), V(multisite_child),
      V(multicluster_parent), and V(multicluster_child).
  returned: always
  type: str
workflow:
  description: Human-readable workflow path selected for the operation.
  returned: always
  type: str
parent_fabric:
  description:
    - Parent fabric result for Fabric groups or Multi-cluster Fabric groups that execute child
      fabric tasks.
    - Contains the same state-machine and API trace fields as a standalone
      result, plus C(fabric_name).
  returned: when a parent workflow processes one or more child fabrics
  type: dict
  sample:
    fabric_name: FABRIC_GROUP
    changed: true
    before: []
    after: []
child_fabrics:
  description:
    - Per-child-fabric results for Fabric groups or Multi-cluster Fabric groups.
    - Each entry contains the same state-machine and API trace fields as a
      standalone result, plus C(fabric_name).
  returned: when a parent workflow processes one or more child fabrics
  type: list
  elements: dict
  sample:
    - fabric_name: child_fabric_1
      changed: true
      before: []
      after: []
api_paths:
  description: REST API paths called by the module.
  returned: with verbosity C(-vv) or C(output_level=debug)
  type: list
  elements: str
  sample:
    - /api/v1/manage/fabrics/fab1/networks
api_verbs:
  description: REST API verbs called by the module.
  returned: with verbosity C(-vv) or C(output_level=debug)
  type: list
  elements: str
  sample:
    - POST
api_payload:
  description: REST request payloads sent to ND.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - networks:
        - networkName: Network_BLUE
          networkId: 50010
api_response:
  description: Raw normalized REST responses returned by ND.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - RETURN_CODE: 200
      MESSAGE: OK
api_result:
  description: Response-handler result for each REST call.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - success: true
      changed: true
api_diff:
  description: Per-REST-call diff data recorded by the result infrastructure.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - networkName: Network_BLUE
api_metadata:
  description: Per-REST-call metadata recorded by the result infrastructure.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - action: create
      state: merged
"""

import logging

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.argument_spec import config_actions_spec
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import RESOURCE_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_workflow_coordinator import (
    NetworkWorkflowCoordinator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_argument_specs import (
    network_module_argument_spec,
)

# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(
        fabric_name=dict(type="str", required=True),
        deletion_mode=dict(type="str", default="standard", choices=["standard", "finalize"]),
        state=dict(
            type="str",
            default="merged",
            choices=["merged", "replaced", "overridden", "deleted", "gathered", "staged"],
        ),
        staged_attachment_scope=dict(type="str", default="fabric", choices=["fabric", "listed"]),
        config=dict(
            type="list",
            elements="dict",
            required=False,
            default=[],
            options=network_module_argument_spec(),
        ),
    )
    argument_spec.update(config_actions_spec(RESOURCE_CONFIG_ACTIONS))

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
    )
    require_pydantic(module)
    setup_logging(module)
    module_log = logging.getLogger("nd.nd_manage_networks")

    try:
        module_log.debug("main: starting Network workflow")
        coordinator = NetworkWorkflowCoordinator(module=module)
        result = coordinator.run()

        module_log.debug("main: completed Network workflow changed=%s failed=%s", result.get("changed"), result.get("failed"))
        module.exit_json(**result)

    except NDStateMachineError as e:
        module.fail_json(msg=str(e))
    except NotImplementedError as e:
        module.fail_json(msg=f"Feature not yet implemented: {str(e)}")
    except Exception as e:
        module.fail_json(msg=f"Unexpected error: {str(e)}")


if __name__ == "__main__":
    main()
