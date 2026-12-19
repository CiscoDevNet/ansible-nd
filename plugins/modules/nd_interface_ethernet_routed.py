#!/usr/bin/python

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Ansible module for managing routed-mode ethernet interfaces on Cisco Nexus Dashboard."""

ANSIBLE_METADATA = {
    "metadata_version": "1.1",
    "status": ["preview"],
    "supported_by": "community",
}

DOCUMENTATION = r"""
---
module: nd_interface_ethernet_routed
version_added: "2.0.0"
short_description: Manage routed-mode (L3) ethernet interfaces on Cisco Nexus Dashboard
description:
- Manage routed-mode (L3) ethernet interfaces on Cisco Nexus Dashboard.
- It supports gathering, configuring, updating, and resetting routed ethernet interfaces on switches within a fabric.
- Physical ethernet interfaces always exist on the switch; configuring one with this module changes its mode to
  C(routed) and applies the requested policy.
- Existing C(l3PoMember) and C(iosXeL3PoMember) interfaces can be updated with O(state=merged) without changing their
  routed port-channel membership, but only the documented member-safe properties may be supplied.
author:
- Allen Robel (@allenrobel)
options:
  fabric_name:
    description:
    - The name of the fabric containing the target switches.
    type: str
    required: true
  config:
    description:
    - The list of routed ethernet interfaces to configure.
    - Each item specifies the target switch and interface configuration.
    - Multiple switches can be configured in a single task.
    - The structure mirrors the ND Manage Interfaces API payload.
    - Required for O(state=merged), O(state=replaced),
      O(state=overridden), and O(state=deleted).
    - Omit this option or use an empty list for O(state=gathered).
    type: list
    elements: dict
    required: false
    suboptions:
      switch_ip:
        description:
        - The management IP address of the switch on which to manage this interface.
        - This is resolved to the switch serial number (switchId) internally.
        type: str
        required: true
      interface_name:
        description:
        - The name of the ethernet interface (e.g., C(Ethernet1/7), C(GigabitEthernet3)).
        type: str
        required: true
      config_data:
        description:
        - The configuration data for the interface, following the ND API structure.
        type: dict
        suboptions:
          network_os:
            description:
            - Network OS specific configuration.
            type: dict
            suboptions:
              network_os_type:
                description:
                - The network OS (platform) type of the target switch. This is a discriminator that determines which
                  policy templates are applicable, and is required by the ND API schema.
                - Use V(nx-os) for Nexus switches and V(ios-xe) for Catalyst/CSR IOS-XE devices.
                type: str
                required: true
                choices: [ nx-os, ios-xe ]
              policy:
                description:
                - The policy configuration for the routed ethernet interface.
                - The policy fields present depend on O(config[].config_data.network_os.policy.policy_type).
                - Where a suboption names an ND default, that is the value Nexus Dashboard applies when the suboption is omitted on create;
                  existing values are left unchanged in O(state=merged).
                type: dict
                suboptions:
                  policy_type:
                    description:
                    - The routed ethernet policy template to apply. This is a discriminator that determines which of the
                      remaining C(policy) suboptions are applicable.
                    - Optional. When omitted it is derived from O(config[].config_data.network_os.network_os_type),
                      V(routedHost) for C(nx-os) and V(iosXeRoutedHost) for C(ios-xe).
                    - Use V(routedHost) for an NX-OS routed host interface.
                    - Use V(iosXeRoutedHost) for an IOS-XE routed host interface.
                    - Do not specify a member policy as input. C(l3PoMember) and C(iosXeL3PoMember) are discovered
                      from current controller intent when updating an existing member.
                    type: str
                    choices: [ routedHost, iosXeRoutedHost ]
                  admin_state:
                    description:
                    - The administrative state of the interface.
                    - The ND default is V(true).
                    - Applies to all policy_type values.
                    type: bool
                  description:
                    description:
                    - The description of the interface.
                    - Applies to all policy_type values. Maximum length is 200 for C(iosXeRoutedHost), 254 for C(routedHost).
                    type: str
                  extra_config:
                    description:
                    - Additional CLI configuration commands to apply to the interface.
                    - Applies to all policy_type values.
                    - For a C(l3PoMember) or C(iosXeL3PoMember) interface, membership-changing and interface-context
                      commands are rejected. If an existing member already contains one of those unsafe commands,
                      an update that omits O(config[].config_data.network_os.policy.extra_config) fails closed;
                      supply an explicit safe replacement in the same request to recover it.
                    - For C(l3PoMember) and C(iosXeL3PoMember), membership-changing and interface-context commands
                      are rejected. This includes C(channel-group), C(no channel-group), C(default interface),
                      C(default-interface), C(interface), C(exit), C(end), and C(configure terminal), including
                      their ordinary CLI abbreviations.
                    type: str
                  ip:
                    description:
                    - The IPv4 address of the interface (e.g. C(10.1.1.1)). Required together with
                      O(config[].config_data.network_os.policy.prefix).
                    - CIDR input such as C(10.1.1.1/30) is accepted. Its mask length fills
                      O(config[].config_data.network_os.policy.prefix) when that option is omitted and must agree with it when it is set.
                    - Applies to all policy_type values.
                    type: str
                  prefix:
                    description:
                    - The mask length (1-31) used with O(config[].config_data.network_os.policy.ip).
                    - Applies to all policy_type values.
                    type: int
                  mtu:
                    description:
                    - The interface MTU.
                    - Range is 576-9216 for C(routedHost), 1500-9216 for C(iosXeRoutedHost).
                    - The ND default is V(9216) for C(routedHost) and V(1500) for C(iosXeRoutedHost).
                    - Applies to all policy_type values.
                    type: int
                  speed:
                    description:
                    - The interface speed.
                    - For C(routedHost), one of C(auto), C(10Mb), C(100Mb), C(1Gb), C(2.5Gb), C(5Gb), C(10Gb), C(25Gb), C(40Gb),
                      C(50Gb), C(100Gb), C(200Gb), C(400Gb), C(800Gb).
                    - For C(iosXeRoutedHost), one of C(auto), C(10Mb), C(100Mb), C(1Gb), C(2.5Gb), C(5Gb), C(10Gb), C(25Gb),
                      C(40Gb), C(100Gb), C(noNegotiate).
                    - The choices below are the union of both sets; a value outside the selected policy_type's subset is rejected
                      by the module.
                    - The ND default is V(auto).
                    - Applies to all policy_type values.
                    type: str
                    choices: [ auto, 10Mb, 100Mb, 1Gb, 2.5Gb, 5Gb, 10Gb, 25Gb, 40Gb, 50Gb, 100Gb, 200Gb, 400Gb, 800Gb, noNegotiate ]
                  vrf:
                    description:
                    - The VRF to which the interface belongs.
                    - Maximum 32 characters.
                    - Applies to all policy_type values.
                    type: str
                  fec:
                    description:
                    - The forward error correction (FEC) mode.
                    - The ND default is V(auto).
                    - Applies when policy_type is C(routedHost).
                    type: str
                    choices: [ auto, fcFec, 'off', rsCons16, rsFec, rsIEEE ]
                  ip_redirects:
                    description:
                    - Whether to disable IPv4 and IPv6 redirects on the interface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(routedHost).
                    type: bool
                  netflow:
                    description:
                    - Whether to enable netflow on the interface. Netflow must be enabled on the fabric.
                    - The ND default is V(false).
                    - Applies when policy_type is C(routedHost).
                    type: bool
                  netflow_monitor:
                    description:
                    - The netflow monitor name.
                    - Applies when policy_type is C(routedHost).
                    type: str
                  netflow_sampler:
                    description:
                    - The netflow sampler name (Nexus 7000 platforms only).
                    - Applies when policy_type is C(routedHost).
                    type: str
                  pfc:
                    description:
                    - Whether to enable priority flow control.
                    - The ND default is V(false).
                    - Applies when policy_type is C(routedHost).
                    type: bool
                  pim_dr_priority:
                    description:
                    - The PIM DR election priority (1-4294967295).
                    - The ND default is V(1).
                    - Applies when policy_type is C(routedHost).
                    type: int
                  pim_sparse:
                    description:
                    - Whether to enable PIM sparse mode on the interface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(routedHost).
                    type: bool
                  qos:
                    description:
                    - Whether to apply a QoS policy to the interface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(routedHost).
                    type: bool
                  qos_policy:
                    description:
                    - The custom QoS policy name. The policy must be defined previously.
                    - Applies when policy_type is C(routedHost).
                    type: str
                  queuing_policy:
                    description:
                    - The queuing policy name. The policy must be defined previously.
                    - Applies when policy_type is C(routedHost).
                    type: str
                  routing_tag:
                    description:
                    - The routing tag associated with the interface IP address.
                    - Applies when policy_type is C(routedHost).
                    type: str
  config_actions:
    description:
    - Controls deploy behavior after interface mutations are complete.
    type: dict
    suboptions:
      deploy:
        description:
        - Whether to deploy interface changes after mutations are complete.
        - When V(true), all queued interface changes are deployed in a single bulk API call at the end of module
          execution via the C(interfaceActions/deploy) API. An explicitly named interface can also be deployed when this task
          makes no ND intent change, but only if its preview shows pending switch configuration (possibly staged by another task or operator).
        - When V(false), changes are staged but not deployed. Use a separate deploy module or task to deploy later.
        - When V(true) and the module fails after the controller has already accepted a subset of the requested changes, that
          accepted subset is still deployed and is named in the failure message, so a failed task does not leave accepted
          changes staged but undeployed.
        - Setting O(config_actions.deploy=false) is useful when batching changes across multiple interface tasks before a single deploy.
        - Deployment is opt-in. Set O(config_actions.deploy=true) explicitly to push changes to switches.
        type: bool
        default: false
  state:
    description:
    - The desired state of the network resources on the Cisco Nexus Dashboard.
    - Use O(state=merged) to create new resources and update existing ones as defined in your configuration.
      Resources on ND that are not specified in the configuration will be left unchanged.
      For C(l3PoMember) and C(iosXeL3PoMember), this is the only supported state and only O(config[].config_data.network_os.policy.admin_state),
      O(config[].config_data.network_os.policy.description), and O(config[].config_data.network_os.policy.extra_config)
      may be supplied; the member policy, owning port-channel identifier, mode, and all other modeled configurable fields are preserved.
    - Use O(state=replaced) to replace the resources specified in the configuration. An explicitly named
      C(l3PoMember) or C(iosXeL3PoMember) is rejected; use O(state=merged) for its member-safe fields.
    - Use O(state=overridden) to enforce the configuration as the single source of truth. Named interfaces are
      modified to exactly match the configuration. For NX-OS, every C(routedHost) interface in the fabric that is not
      present in the configuration is reset to the default for its switch role (fabric-wide remove-omitted semantics); use with
      extra caution. This includes an unconfigured NX-OS routed host interface on a switch whose role default is a trunk host
      (leaf, ToR, access and aggregation), which is returned to that trunk default. An unconfigured
      routed host interface on a spine or border switch is already at its role default and is left unchanged, as is an interface
      that is the parent of a subinterface. On a switch whose role is unknown to the module or not reported by Nexus Dashboard,
      an unconfigured routed host interface that the configuration does not name is also left unchanged.
      IOS-XE interfaces are merge-only under this state, so named C(iosXeRoutedHost) interfaces converge
      but omitted IOS-XE interfaces are left untouched and must be reset explicitly with O(state=deleted). Routed
      port-channel members remain outside remove-omitted scope and are rejected when explicitly named.
    - Use O(state=deleted) to reset the specified interfaces to their default configuration. Physical
      ethernet interfaces cannot be truly deleted from a switch. Each interface is reset to the default for its switch
      role, on NX-OS and IOS-XE alike. That is a default trunk host on leaf and ToR switches and a default routed host on spine,
      super spine, core router and edge router switches and on every border role (border, border spine, border gateway,
      and so on). A switch with any other role is reset to a default trunk host. An interface already at its role default is left
      unchanged. On a leaf or ToR switch
      this takes the interface out of routed mode. An explicitly named C(l3PoMember) or C(iosXeL3PoMember) is
      rejected because reset would change its port-channel membership.
    - Use O(state=gathered) to read configured C(routedHost) and
      C(iosXeRoutedHost) ethernet interfaces in the fabric without making changes.
      Unconfigured interfaces carrying only their routed policy template defaults
      are excluded, consistent with this module's existing managed-scope behavior.
      O(config) must be omitted or empty. Gathered filtering is not supported.
      Results are returned under C(gathered) in reusable configuration format.
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard.
- This module supports both NX-OS and IOS-XE routed ethernet interfaces (interface_type C(ethernet), mode C(routed)),
  selected via O(config[].config_data.network_os.network_os_type).
- This module manages the C(routedHost) (NX-OS) and C(iosXeRoutedHost) (IOS-XE) policy templates. An explicitly named
  C(l3PoMember) or C(iosXeL3PoMember) is also supported under O(state=merged), but only for C(admin_state),
  C(description), and C(extra_config). The update retains the member policy, owning port-channel identifier and mode,
  and all other modeled configurable fields. Qualified controller response-only echoes are not replayed; any
  unrecognized nested configuration field fails closed before mutation so a full PUT cannot silently discard future
  intent.
- If an existing member's C(extraConfig) contains a membership-changing or interface-context command, even an
  C(admin_state)-only or C(description)-only update fails closed rather than replaying that unsafe CLI. Supply an
  explicit safe O(config[].config_data.network_os.policy.extra_config) replacement in the same request to recover it.
- System routed policy types (fabric links, multi-site link members, VRF-Lite link members, C(l3PoMemberInternal),
  C(iosXeInternalL3PoMember), and similar) are never modified by this module, so O(state=overridden) cannot affect
  fabric underlay configuration.
- An interface named in O(config) that is currently owned by the fabric is rejected before any change is written,
  in check mode too. This covers an NX-OS interface carrying a system policy (fabric link, multi-site or VRF-Lite
  link member, vPC keep-alive, MPLS uplink, and similar) and an IOS-XE interface that is an endpoint of a fabric
  link, even when that interface reads as a plain C(iosXeRoutedHost). Converting a host-facing interface
  (for example a C(trunkHost) or C(accessHost) port) to routed remains allowed.
- Manage a routed port-channel parent and its C(ports) membership with
  M(cisco.nd.nd_interface_port_channel_routed). This ethernet module never attaches, detaches, or reparents an
  C(l3PoMember) or C(iosXeL3PoMember) member.
- A standalone routed member update proceeds only when current controller intent proves exactly one compatible routed
  port-channel parent claim. The member's configured port-channel identity must match the parent; the parent's
  configured policy, mode, and network OS must be compatible; and any present positive operational identity must
  match both. Orphaned, multiply claimed, incompatible, conflicting, or otherwise ambiguous ownership evidence fails
  closed in normal and check mode.
- With O(config_actions.deploy=false), a successful member update remains staged on the controller. With
  O(config_actions.deploy=true), the changed member is included in the module's final interface deployment call.
- O(state=overridden) operates fabric-wide for NX-OS interfaces. An empty O(config) list resets every managed
  NX-OS routed interface in the fabric to the default for its switch role. On a leaf or ToR switch this also returns every
  unconfigured routed host interface to a trunk host.
- IOS-XE interfaces are merge-only under O(state=overridden), they are converged when named in O(config) and
  are never reset when absent from it. To reset an IOS-XE interface, name it explicitly under O(state=deleted).
"""

EXAMPLES = r"""
- name: Configure a routed interface on a single NX-OS switch
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: routedHost  # optional; derived from network_os_type when omitted
              admin_state: true
              ip: 10.99.99.1
              prefix: 30
              description: L3 uplink to WAN edge
              vrf: blue
    config_actions:
      deploy: true
    state: merged
  register: result

- name: Convert a trunk interface to routed (mode flip) across multiple switches
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              ip: 10.99.99.1
              prefix: 30
              pim_sparse: true
              pim_dr_priority: 100
      - switch_ip: 192.168.1.2
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              ip: 10.99.99.5
              prefix: 30
    config_actions:
      deploy: true
    state: merged

- name: Configure an IOS-XE routed interface
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: GigabitEthernet3
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              admin_state: true
              ip: 10.200.3.1
              prefix: 30
              description: XE routed link
    config_actions:
      deploy: true
    state: merged

- name: Replace a routed interface configuration (full desired state)
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              admin_state: true
              ip: 10.99.99.9
              prefix: 30
              description: Replaced routed uplink
    config_actions:
      deploy: true
    state: replaced

- name: Override managed routed interfaces on a fabric (single source of truth)
  # Any NX-OS routedHost interface that exists on the fabric but is NOT listed in
  # `config` will be reset to the fabric default. IOS-XE interfaces are merge-only:
  # GigabitEthernet3 below converges, but an omitted IOS-XE interface is left as
  # is (reset it explicitly with state: deleted). System routed interfaces (fabric
  # links, multi-site links) are never touched. Use with caution.
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              ip: 10.99.99.1
              prefix: 30
      - switch_ip: 192.168.2.1
        interface_name: GigabitEthernet3
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              ip: 10.200.3.1
              prefix: 30
    config_actions:
      deploy: true
    state: overridden

- name: Reset routed interfaces to the fabric default configuration
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
    config_actions:
      deploy: true
    state: deleted

- name: Configure a routed interface without deploying (for batching)
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/7
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              ip: 10.99.99.1
              prefix: 30
    config_actions:
      deploy: false
    state: merged

- name: Update safe properties on an existing NX-OS routed port-channel member
  # The routed aggregate and its Ethernet1/24 membership already exist in controller intent.
  # Membership-changing commands are not permitted in extra_config.
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/24
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              admin_state: true
              description: Routed port-channel member managed by Ansible
              extra_config: "logging event link-status"
    config_actions:
      deploy: false
    state: merged

- name: Gather all configured module-managed routed ethernet interfaces
  cisco.nd.nd_interface_ethernet_routed:
    fabric_name: my_fabric
    state: gathered
  register: gathered_routed_interfaces
"""

RETURN = r"""
changed:
  description: Whether the module changed, or in check mode would change, the routed interface configuration.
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
  - The existing managed routed interface configurations before the module ran, normalized to one item per interface
    with singular C(interface_name).
  - For O(state=merged), O(state=replaced), and O(state=deleted), it includes all managed routed interfaces on every
    switch named in O(config), not only the explicitly named interfaces. Unconfigured fabric-default records are
    omitted unless explicitly named and relevant to the requested state.
  - For O(state=overridden), it includes every managed NX-OS C(routedHost) interface in the fabric plus the IOS-XE
    interfaces named in O(config).
  - An empty list when no matching routed interface configuration existed in that query scope.
  - For a supported C(l3PoMember) or C(iosXeL3PoMember) update, the entry is a host-shaped planning/reporting
    projection containing the member identity and safe fields. It uses C(routedHost) or C(iosXeRoutedHost) as the
    reporting policy and omits the authentic member discriminator, owning identifier, and membership metadata. It
    does not represent a policy conversion. Each explicitly named member contributes one such entry to C(before) and
    C(after); omitted members remain outside both lists.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/7
    interface_type: ethernet
    config_data:
      mode: routed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: routedHost
          admin_state: true
          ip: 10.99.99.1
          prefix: 30
          description: L3 uplink to WAN edge
after:
  description:
  - The resulting managed routed interface configurations in the same per-interface query scope and singular
    C(interface_name) format as C(before).
  - In check mode, the configuration that would result had the module run outside of check mode.
  - An interface reset to its fabric default by O(state=deleted) or O(state=overridden) leaves the managed scope and is absent from this list.
  - For a supported member update, the entry is the resulting host-shaped safe-field projection. The authentic member
    policy discriminator and parent membership remain unchanged on the controller but are not included in this output projection.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/7
    interface_type: ethernet
    config_data:
      mode: routed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: routedHost
          admin_state: true
          ip: 10.99.99.5
          prefix: 30
          description: L3 uplink to WAN edge
diff:
  description:
  - Reserved for the per-interface difference between C(before) and C(after).
  - Currently always an empty list for this module family; compare C(before) and C(after) directly.
  returned: when O(state) is not V(gathered)
  type: list
  elements: dict
  sample: []
proposed:
  description: The configuration the module proposed to apply, before reconciliation with the controller.
  returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/7
    interface_type: ethernet
    config_data:
      mode: routed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: routedHost
          ip: 10.99.99.5
          prefix: 30
gathered:
  description:
  - Configured C(routedHost) and C(iosXeRoutedHost) ethernet interfaces
    discovered from Nexus Dashboard.
  - Unconfigured interfaces carrying only routed policy template defaults
    are excluded.
  - Returned in reusable Ansible configuration format.
  returned: when O(state) is V(gathered)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/7
    config_data:
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: routedHost
          admin_state: true
          ip: 10.99.99.1
          prefix: 30
          description: L3 uplink to WAN edge
logs:
  description:
  - Reserved for internal diagnostic log messages collected during the run.
  - Currently always an empty list for this module family; use the C(ND_LOGGING_CONFIG) file-based logging described in the collection docs instead.
  returned: when O(output_level) is V(debug)
  type: list
  elements: str
  sample: []
msg:
  description:
  - A human-readable error message, present only when the module fails.
  - When O(config_actions.deploy=true) and the controller accepted some changes before the failure, the message names the
    interfaces whose accepted changes were deployed (or reports that deploying them also failed).
  returned: on failure
  type: str
  sample: "Module execution failed: Preflight failed: Cannot resolve switch_ip to switchId in fabric 'my_fabric' for: 192.0.2.254."
"""
# pylint: disable=wrong-import-position

import logging

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import EthernetRoutedInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.module_failure import fail_from_exception
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import config_actions_spec, nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_routed_interface import EthernetRoutedInterfaceOrchestrator


def main():
    """
    # Summary

    Entry point for the `nd_interface_ethernet_routed` Ansible module. Initializes the `NDStateMachine` with
    `EthernetRoutedInterfaceOrchestrator` and executes the requested state operation.

    ## Raises

    None (catches all exceptions and calls `module.fail_json`).
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(EthernetRoutedInterfaceModel.get_argument_spec())
    argument_spec.update(config_actions_spec(include=("deploy",)))

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=[
            ("state", "merged", ["config"]),
            ("state", "replaced", ["config"]),
            ("state", "overridden", ["config"]),
            ("state", "deleted", ["config"]),
        ],
    )
    require_pydantic(module)
    setup_logging(module)
    module_log = logging.getLogger("nd.nd_interface_ethernet_routed")

    config_items = module.params.get("config") or []

    if module.params["state"] == "gathered" and config_items:
        module.fail_json(
            msg=("config is not supported when state is gathered because this module " "currently supports gather-all only; omit config or use an empty list.")
        )

    nd_state_machine = None

    try:
        # Initialize StateMachine
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=EthernetRoutedInterfaceOrchestrator,
        )
        # Narrow type from NDBaseOrchestrator to NDBaseInterfaceOrchestrator so that
        # interface-specific attributes (deploy, remove_pending, deploy_pending) are
        # visible to Pylance and validated at runtime.
        if not isinstance(nd_state_machine.model_orchestrator, NDBaseInterfaceOrchestrator):
            raise AssertionError(f"Expected NDBaseInterfaceOrchestrator, got {type(nd_state_machine.model_orchestrator)}")
        deploy = nd_state_machine.model_orchestrator.apply_config_actions(module.params)

        module_log.debug(
            "manage_state begin state=%s check_mode=%s deploy=%s",
            module.params.get("state"),
            module.check_mode,
            deploy,
        )
        nd_state_machine.manage_state()
        module_log.debug("manage_state end")

        # Execute all queued bulk operations
        if not module.check_mode and module.params["state"] != "gathered":
            nd_state_machine.model_orchestrator.remove_pending()
            nd_state_machine.model_orchestrator.deploy_pending()

        module.exit_json(**nd_state_machine.output.format())

    except Exception as e:  # pylint: disable=broad-except
        fail_from_exception(module, module_log, nd_state_machine, e)


if __name__ == "__main__":
    main()
