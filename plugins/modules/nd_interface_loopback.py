#!/usr/bin/python

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Ansible module for managing loopback interfaces on Cisco Nexus Dashboard."""

from __future__ import annotations

ANSIBLE_METADATA = {
    "metadata_version": "1.1",
    "status": ["preview"],
    "supported_by": "community",
}

DOCUMENTATION = r"""
---
module: nd_interface_loopback
version_added: "2.0.0"
short_description: Manage loopback interfaces on Cisco Nexus Dashboard
description:
- Manage loopback interfaces on Cisco Nexus Dashboard.
- It supports creating, updating, and deleting loopback interfaces on switches within a fabric.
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
    - The list of loopback interfaces to configure.
    - Each item specifies the target switch and interface configuration.
    - Multiple switches can be configured in a single task.
    - The structure mirrors the ND Manage Interfaces API payload.
    - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
    - Not required for O(state=gathered).
    - For O(state=gathered), O(config) may be omitted to gather all user-managed loopback interfaces.
    - Supported gathered filter properties are O(config[].switch_ip), O(config[].interface_name),
      O(config[].config_data.network_os.policy.admin_state), O(config[].config_data.network_os.policy.ip),
      O(config[].config_data.network_os.policy.ipv6), and O(config[].config_data.network_os.policy.vrf).
    - Criteria within one list item use AND semantics, while multiple list items use OR semantics.
    - Unsupported gathered filter properties are rejected before any controller query.
    - Switch and interface-name criteria may reduce candidates through server-side Lucene queries. All criteria are
      evaluated locally as the final correctness layer.
    type: list
    elements: dict
    required: false
    suboptions:
      switch_ip:
        description:
        - The management IP address of the switch on which to manage this loopback interface.
        - This is resolved to the switch serial number (switchId) internally.
        - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
        - Optional filter for O(state=gathered).
        type: str
        required: false
      interface_name:
        description:
        - The name of the loopback interface (e.g., C(loopback0), C(Loopback10)).
        - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
        - Optional filter for O(state=gathered).
        type: str
        required: false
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
                - Selects the network OS branch used to validate a loopback configuration.
                - Required when O(config[].config_data.network_os) is supplied for
                  O(state=merged), O(state=replaced), or O(state=overridden).
                - Do not include this field in a partial O(state=gathered) filter.
                type: str
                required: false
                choices: [ nx-os, ios-xe ]
              policy:
                description:
                - The policy configuration for the loopback interface.
                - The policy fields present depend on O(config[].config_data.network_os.policy.policy_type).
                - Where a suboption names an ND default, that is the value Nexus Dashboard applies when the suboption is omitted on create;
                  existing values are left unchanged in O(state=merged).
                type: dict
                suboptions:
                  policy_type:
                    description:
                    - The loopback policy template to apply. This is a discriminator that determines which of the
                      remaining C(policy) suboptions are applicable.
                    - Use V(loopback) for a standard NX-OS loopback interface.
                    - Use V(ipfmLoopback) for an IP Fabric for Media loopback interface.
                    - Use V(mplsLoopback) for an MPLS loopback interface. V(mplsLoopback) requires MPLS Handoff to be enabled on the fabric.
                    - Use V(iosXeLoopback) for a general-purpose IOS-XE loopback.
                    - Use V(iosXeLoopbackShutNoshut) to manage only the admin state of an IOS-XE loopback.
                    - Use V(iosXeUnderlayLoopback) for an IOS-XE underlay (NVE source) loopback.
                    - Use V(iosXeInternalLoopback) for an IOS-XE internal loopback (IPv4/IPv6 and PIM options).
                    - Use V(csrLoopback) for a CSR loopback. Supported on Nexus Dashboard releases before 4.3.1; on 4.3.1 and later
                      the module fails before writing.
                    - Use V(csr1kvLoopback) for a CSR1kv loopback (admin state and freeform config only).
                    - Required when policy configuration is supplied for
                      O(state=merged), O(state=replaced), or O(state=overridden).
                    - Do not include this field in a partial O(state=gathered) filter.
                    type: str
                    required: false
                    choices: [ loopback, ipfmLoopback, mplsLoopback, iosXeLoopback, iosXeLoopbackShutNoshut, iosXeUnderlayLoopback,
                      iosXeInternalLoopback, csrLoopback, csr1kvLoopback ]
                  admin_state:
                    description:
                    - The administrative state of the loopback interface.
                    - The ND default is V(true).
                    - Applies to all policy_type values.
                    type: bool
                  ip:
                    description:
                    - The IPv4 address of the loopback interface.
                    - Accepts bare (C(10.1.1.1)) or CIDR (C(10.1.1.1/32)) input. CIDR input is normalized to the bare address, which is
                      what is sent to the controller and returned in module output.
                    - Applies to all policy_type values except C(iosXeLoopbackShutNoshut) and C(csr1kvLoopback).
                    - Required when creating a C(mplsLoopback) interface.
                    type: str
                  description:
                    description:
                    - The description of the loopback interface.
                    - Applies to all policy_type values except C(iosXeLoopbackShutNoshut) and C(csr1kvLoopback). Maximum length is 200 for
                      C(iosXeLoopback) and C(iosXeInternalLoopback), 254 otherwise.
                    type: str
                  extra_config:
                    description:
                    - Additional CLI configuration commands to apply to the interface.
                    - Applies to all policy_type values except C(iosXeLoopbackShutNoshut).
                    type: str
                  vrf:
                    description:
                    - The VRF to which the loopback interface belongs.
                    - Maximum 32 characters.
                    - The ND default is V(default) for C(ipfmLoopback); the other policy types have none.
                    - Applies when policy_type is C(loopback), C(ipfmLoopback), C(iosXeLoopback), C(iosXeInternalLoopback), or C(csrLoopback).
                    type: str
                  ipv6:
                    description:
                    - The IPv6 address of the loopback interface.
                    - Accepts bare (C(2001:db8::1)) or CIDR (C(2001:db8::1/128)) input. CIDR input is normalized to the bare address, which is
                      what is sent to the controller and returned in module output. The controller applies the C(/128) prefix length.
                    - Applies when policy_type is C(loopback) or C(iosXeInternalLoopback).
                    type: str
                  route_map_tag:
                    description:
                    - The route-map tag associated with the interface IP address.
                    - The ND default is V(12345).
                    - Decimal strings from older playbooks are accepted and sent to ND as integers.
                    - Applies when policy_type is C(loopback).
                    type: int
                  advertise_loopback:
                    description:
                    - Whether to advertise the loopback address via OSPF/IS-IS.
                    - The ND default is V(true).
                    - Applies when policy_type is C(ipfmLoopback).
                    type: bool
                  is_service_reflect:
                    description:
                    - Whether to use this loopback as the service-reflect source address.
                    - The ND default is V(false).
                    - Applies when policy_type is C(ipfmLoopback).
                    type: bool
                  routing_tag:
                    description:
                    - The routing tag associated with the interface IP address.
                    - Applies when policy_type is C(ipfmLoopback).
                    type: str
                  secondary_ip_list:
                    description:
                    - A list of secondary IPv4 addresses configured on the loopback interface.
                    - Applies when policy_type is C(ipfmLoopback).
                    type: list
                    elements: dict
                    suboptions:
                      ip:
                        description:
                        - The secondary IPv4 address, in bare host form (e.g. 10.2.2.3).
                        - The mask length is set separately via O(config[].config_data.network_os.policy.secondary_ip_list[].prefix); CIDR notation is rejected.
                        type: str
                      prefix:
                        description:
                        - The subnet mask length for the secondary IPv4 address (4-32).
                        type: int
                  secondary_ip:
                    description:
                    - Secondary IPv4 address of the NVE interface loopback.
                    - Accepts bare (C(10.1.1.2)) or CIDR (C(10.1.1.2/32)) input. CIDR input is normalized to the bare address, which is
                      what is sent to the controller and returned in module output.
                    - Applies when policy_type is C(iosXeUnderlayLoopback).
                    type: str
                  enable_pim:
                    description:
                    - Enable PIM on the interface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(iosXeInternalLoopback).
                    type: bool
                  dci_routing_protocol:
                    description:
                    - The DCI (Data Center Interconnect) link-state routing protocol.
                    - The ND default is V(isis).
                    - Applies when policy_type is C(mplsLoopback).
                    type: str
                    choices: [ ospf, isis ]
                  dci_routing_tag:
                    description:
                    - The DCI (Data Center Interconnect) routing tag.
                    - The ND default is V(MPLS_UNDERLAY).
                    - Must not be empty.
                    - Applies when policy_type is C(mplsLoopback).
                    type: str
                  ospf_area_id:
                    description:
                    - The OSPF area identifier.
                    - Maximum 15 characters.
                    - Applies when policy_type is C(mplsLoopback).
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
    - Use O(state=replaced) to replace the resources specified in the configuration.
    - Use O(state=overridden) to enforce the configuration as the single source of truth for the loopback interfaces managed by this module.
      The scope is fabric-wide, covering every switch in the fabric rather than only the switches named in the configuration.
      Managed loopback interfaces on ND will be modified to exactly match the configuration, and any managed loopback interface existing
      on ND but not present in the configuration will be deleted. Use with extra caution.
    - A managed loopback interface is one whose policy type is among the O(config[].config_data.network_os.policy.policy_type) choices.
      Loopback interfaces with any other policy type, such as the system-provisioned NX-OS C(underlayLoopback) or C(userDefined),
      are never modified or deleted by this module.
    - Use O(state=deleted) to remove the resources specified in the configuration from the Cisco Nexus Dashboard.
    - Use O(state=gathered) to read all user-managed loopback interfaces in the fabric without making changes.
      The result is returned under C(gathered) in a format that can be reused as O(config).
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard.
- This module supports both NX-OS and IOS-XE loopback interfaces (interface_type C(loopback)), selected via
  O(config[].config_data.network_os.network_os_type).
- This module manages three NX-OS loopback policy templates, selected via O(config[].config_data.network_os.policy.policy_type)
  C(loopback), C(ipfmLoopback) (IP Fabric for Media), and C(mplsLoopback), plus six IOS-XE managed templates
  C(iosXeLoopback), C(iosXeLoopbackShutNoshut), C(iosXeUnderlayLoopback), C(iosXeInternalLoopback), C(csrLoopback), and
  C(csr1kvLoopback). The user-defined (C(userDefined)) loopback policy is not yet supported for either network OS.
"""

EXAMPLES = r"""
- name: Create a loopback interface on a single switch
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.1
              admin_state: true
              description: Management loopback
              route_map_tag: 12345
              vrf: default
    config_actions:
      deploy: true
    state: merged
  register: result

- name: Create loopback interfaces across multiple switches
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.1
              description: Router ID loopback
      - switch_ip: 192.168.1.1
        interface_name: loopback1
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.2.1.1
              description: VTEP loopback
              route_map_tag: 12345
      - switch_ip: 192.168.1.2
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.2
              description: Router ID loopback on switch 2
    config_actions:
      deploy: true
    state: merged

- name: Replace a loopback interface
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.2
              description: Updated loopback description
    config_actions:
      deploy: true
    state: replaced

- name: Delete a loopback interface
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
    config_actions:
      deploy: true
    state: deleted

- name: Override loopback interfaces on a fabric (single source of truth)
  # Any loopback interface managed by this module that exists on the fabric
  # but is NOT listed in `config` will be DELETED. Use with extra caution.
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.1
              description: Router ID loopback
      - switch_ip: 192.168.1.2
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.2
              description: Router ID loopback on switch 2
    config_actions:
      deploy: true
    state: overridden

- name: Create loopback interfaces without deploying (for batching)
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.1
    config_actions:
      deploy: false
    state: merged

- name: Create a loopback interface with extra CLI configuration
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback0
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              ip: 10.1.1.1
              ipv6: 2001:db8::1/128
              description: Loopback with PIM and OSPF tuning
              vrf: default
              extra_config: |
                ip pim sparse-mode
                ip ospf network point-to-point
                no ip redirects
    config_actions:
      deploy: true
    state: merged

- name: Create an IPFM loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback11
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: ipfmLoopback
              ip: 10.2.2.2
              vrf: default
              advertise_loopback: true
              is_service_reflect: false
              routing_tag: "100"
              secondary_ip_list:
                - ip: 10.2.2.3
                  prefix: 32
    config_actions:
      deploy: true
    state: merged

- name: Create an MPLS loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback12
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: mplsLoopback
              ip: 10.3.3.3
              dci_routing_protocol: ospf
              dci_routing_tag: "200"
              ospf_area_id: "0.0.0.0"
    config_actions:
      deploy: true
    state: merged

- name: Merge an IOS-XE loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback100
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeLoopback
              admin_state: true
              ip: "10.200.100.1"
              description: "XE loopback100"
              vrf: blue
    config_actions:
      deploy: true
    state: merged

- name: Replace an IOS-XE loopback (full desired state)
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback100
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeLoopback
              admin_state: true
              ip: "10.200.100.2"
              description: "XE loopback100 replaced"
    config_actions:
      deploy: true
    state: replaced

- name: Override all managed loopbacks (mixed NX-OS and IOS-XE desired state)
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.1.1
        interface_name: loopback100
        config_data:
          network_os:
            network_os_type: nx-os
            policy:
              policy_type: loopback
              admin_state: true
              ip: "10.100.100.1"
      - switch_ip: 192.168.2.1
        interface_name: loopback100
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeLoopback
              admin_state: true
              ip: "10.200.100.1"
    config_actions:
      deploy: true
    state: overridden

- name: Delete an IOS-XE loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback100
    config_actions:
      deploy: true
    state: deleted

# csrLoopback is supported on Nexus Dashboard releases before 4.3.1; on 4.3.1 and later the module fails before writing.
- name: Merge a CSR loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.2
        interface_name: loopback101
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: csrLoopback
              admin_state: true
              ip: "10.200.101.1"
    config_actions:
      deploy: true
    state: merged

- name: Manage only the admin state of an IOS-XE loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback102
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeLoopbackShutNoshut
              admin_state: false
    config_actions:
      deploy: true
    state: merged

- name: Merge an IOS-XE underlay loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback103
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeUnderlayLoopback
              admin_state: true
              ip: "10.200.103.1"
              secondary_ip: "10.200.103.2"
              description: "XE underlay loopback103"
    config_actions:
      deploy: true
    state: merged

- name: Merge an IOS-XE internal loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.1
        interface_name: loopback104
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeInternalLoopback
              admin_state: true
              ip: "10.200.104.1"
              ipv6: "2001:db8:104::1/128"
              vrf: blue
              enable_pim: true
              description: "XE internal loopback104"
    config_actions:
      deploy: true
    state: merged

- name: Merge a CSR1kv loopback
  cisco.nd.nd_interface_loopback:
    fabric_name: fabric-xe
    config:
      - switch_ip: 192.168.2.2
        interface_name: loopback105
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: csr1kvLoopback
              admin_state: true
              extra_config: "ip ospf network point-to-point"
    config_actions:
      deploy: true
    state: merged

- name: Gather all user-managed loopback interfaces in a fabric
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    state: gathered
  register: gathered_loopbacks

- name: Gather one loopback interface from a specific switch
  cisco.nd.nd_interface_loopback:
    fabric_name: my_fabric
    state: gathered
    config:
      - switch_ip: 192.168.1.1
        interface_name: Loopback10
  register: gathered_loopback10
"""

RETURN = r"""
changed:
  description: Whether the module changed, or in check mode would change, the interface configuration.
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
  - The existing configuration of the targeted interfaces before the module ran, structured the same as O(config).
  - For O(state=gathered), this is an empty list because gathered resources are returned under C(gathered).
  - For write states, an empty list means no matching existing interface configuration was found.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: loopback10
    interface_type: loopback
    config_data:
      mode: managed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: loopback
          admin_state: true
          ip: 10.1.1.1
          vrf: management
after:
  description:
  - The resulting interface configuration after reconciliation, structured the same as O(config).
  - In check mode, this is the configuration that would result if the module ran outside check mode.
  - For O(state=gathered), this is an empty list because no reconciliation is performed.
  returned: when the interface configuration is known or the module runs in check mode
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: loopback10
    interface_type: loopback
    config_data:
      mode: managed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: loopback
          admin_state: true
          ip: 10.1.1.2
          vrf: management
gathered:
  description:
  - User-managed loopback interfaces matching the supplied O(config) filters.
  - Returned in reusable Ansible configuration format.
  returned: when O(state=gathered)
  type: list
  elements: dict
diff:
  description: The per-interface difference between C(before) and C(after).
  returned: when O(state) is not V(gathered) and the interface configuration can be determined
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: loopback10
    config_data:
      network_os:
        policy:
          ip: 10.1.1.2
after_status:
  description: Whether the final controller intent is C(confirmed) or C(unknown).
  returned: after an attempted write
  type: str
action_results:
  description:
  - Outcomes by switch address and interface name for configuration operations and deployment.
  - Deployment outcome is separate from whether the controller accepted the configuration.
  returned: after an attempted write
  type: list
  elements: dict
may_have_changed:
  description: Whether a configuration or deployment request could have taken effect without confirmation.
  returned: after an attempted write
  type: bool
proposed:
  description: The configuration the module proposed to apply, before reconciliation with the controller.
  returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: loopback10
    interface_type: loopback
    config_data:
      mode: managed
      network_os:
        network_os_type: nx-os
        policy:
          policy_type: loopback
          ip: 10.1.1.2
logs:
  description: Internal diagnostic log messages collected during the run.
  returned: when O(output_level) is V(debug)
  type: list
  elements: str
  sample:
  - "Querying existing loopback interface configuration"
msg:
  description: A human-readable error message, present only when the module fails.
  returned: on failure
  type: str
  sample: "Configuration error: ..."

"""
# pylint: disable=wrong-import-position

import logging

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import LoopbackInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.module_failure import fail_from_exception
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import config_actions_spec, nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.loopback_interface import LoopbackInterfaceOrchestrator


def main():
    """
    # Summary

    Entry point for the `nd_interface_loopback` Ansible module. Initializes the `NDStateMachine` with
    `LoopbackInterfaceOrchestrator` and executes the requested state operation.

    ## Raises

    None (catches all exceptions and calls `module.fail_json`).
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(LoopbackInterfaceModel.get_argument_spec())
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
    module_log = logging.getLogger("nd.nd_interface_loopback")

    nd_state_machine = None
    verbosity = module._verbosity

    try:
        # Initialize StateMachine
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=LoopbackInterfaceOrchestrator,
            defer_interface_mutation_outcomes=True,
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

        nd_state_machine.finalize_mutation_outcomes()
        module.exit_json(**nd_state_machine.output.format_with_verbosity(verbosity, nd_state_machine.results))

    except Exception as e:  # pylint: disable=broad-except
        fail_from_exception(module, module_log, nd_state_machine, e)


if __name__ == "__main__":
    main()
