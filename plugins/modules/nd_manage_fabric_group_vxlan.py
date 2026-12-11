#!/usr/bin/python

# Copyright: (c) 2026, Matt Tarkington (@mtarking)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_manage_fabric_group_vxlan
version_added: "2.0.0"
short_description: Manage VXLAN Fabric Groups (MSD) on Cisco Nexus Dashboard
description:
- Manage VXLAN Fabric Groups (Multi-Site Domain) on Cisco Nexus Dashboard (ND).
- It supports creating, updating, replacing, deleting and gathering VXLAN fabric groups.
- Fabric groups aggregate multiple member fabrics for multi-site operations.
author:
- Matt Tarkington (@mtarking)
options:
  config:
    description:
    - The list of VXLAN fabric groups to configure.
    - Must be omitted or empty when O(state=gathered) to gather all VXLAN fabric groups.
    type: list
    elements: dict
    suboptions:
      fabric_name:
        description:
        - The name of the fabric group.
        - Only letters, numbers, underscores, and hyphens are allowed.
        - The O(config.fabric_name) must be defined when creating, updating or deleting a fabric group.
        type: str
        required: true
      management:
        description:
        - The VXLAN fabric group management configuration.
        - Properties control multi-site overlay/underlay, CloudSec, security groups, and VNI ranges.
        type: dict
        suboptions:
          # General
          l2_vni_range:
            description:
            - The Layer 2 VNI range (minimum 1, maximum 16777214).
            - Accepts comma-separated integers or ascending integer ranges.
            type: str
            default: "30000-49000"
          l3_vni_range:
            description:
            - The Layer 3 VNI range (minimum 1, maximum 16777214).
            - Accepts comma-separated integers or ascending integer ranges.
            type: str
            default: "50000-59000"
          downstream_vni:
            description:
            - Enable unique per-fabric virtual network identifier (VNI).
            type: bool
            default: false
          downstream_l2_vni_range:
            description:
            - Unique Range for L2VNI when downstream VNI is enabled (min 1, max 16777214).
            - Accepts comma-separated integers or ascending integer ranges.
            - Applies when O(config.management.downstream_vni=true).
            - Should not conflict with any VNI already used in member fabric.
            type: str
            default: "10030000-10049000"
          downstream_l3_vni_range:
            description:
            - Unique Range for L3VNI when downstream VNI is enabled (min 1, max 16777214).
            - Accepts comma-separated integers or ascending integer ranges.
            - Applies when O(config.management.downstream_vni=true).
            - Should not conflict with any VNI already used in member fabric.
            type: str
            default: "10050000-10059000"
          underlay_ipv6:
            description:
            - Enable IPv6 underlay. If not enabled, IPv4 underlay is used.
            type: bool
            default: false
          vrf_template:
            description:
            - Default overlay VRF template for leafs.
            - Must match the corresponding value in a fabric before that fabric can join the group.
            type: str
            default: Default_VRF_Universal
          network_template:
            description:
            - Default overlay network template for leafs.
            - Must match the corresponding value in a fabric before that fabric can join the group.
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
          private_vlan:
            description:
            - Enable PVLAN on switches except spines and super spines.
            type: bool
            default: false
          default_private_vlan_secondary_network_template:
            description:
            - Default PVLAN secondary network template.
            - Used when O(config.management.private_vlan=true).
            type: str
            default: Pvlan_Secondary_Network
          anycast_gateway_mac:
            description:
            - Shared anycast gateway MAC address for all VTEPs. Accepts dotted, colon-separated, hyphen-separated, or unseparated
              48-bit hexadecimal notation and normalizes to lowercase dotted notation.
            - Must match the corresponding value in a fabric before that fabric can join the group.
            type: str
            default: 2020.0000.00aa
          multisite_loopback_id:
            description:
            - Loopback ID for multi-site, typically Loopback100 (0-1023).
            type: int
            default: 100
          border_gateway_routing_tag:
            description:
            - Routing tag associated with IP address of loopback and DCI interfaces (0-4294967295).
            type: int
            default: 54321

          # DCI
          multisite_overlay_inter_connect_type:
            description:
            - Type of Multi-Site Overlay Interconnect.
            type: str
            default: manual
            choices: [ manual, routeServer, directPeering ]
          route_server_collection:
            description:
            - List of Multi-Site Route-Servers.
            - Used when O(config.management.multisite_overlay_inter_connect_type=routeServer).
            - Each entry requires a route server IP address and BGP ASN.
            type: list
            elements: dict
            suboptions:
              route_server_ip:
                description:
                - Route Server IP Address.
                - Required for each O(config.management.route_server_collection) entry.
                - Use an IPv4 address when O(config.management.underlay_ipv6=false), or an IPv6 address when
                  O(config.management.underlay_ipv6=true).
                type: str
                required: true
              route_server_asn:
                description:
                - Autonomous system number (1-4294967295 or dotted notation).
                - An optional leading C(+) on decimal ASNs is normalized to unsigned API notation.
                - Required for each O(config.management.route_server_collection) entry.
                type: str
                required: true
          route_server_redistribute_direct_route_map:
            description:
            - Redistribute direct on route servers for auto-created Multi-Site overlay IFC links.
            - Applies only when O(config.management.multisite_overlay_inter_connect_type=routeServer).
            - Changes affect newly auto-created overlay links, not existing links.
            type: bool
            default: false
          route_server_routing_tag:
            description:
            - Routing tag associated with Route Server IP for redistribute direct (0-4294967295).
            - Used when O(config.management.multisite_overlay_inter_connect_type=routeServer) and
              O(config.management.route_server_redistribute_direct_route_map=true).
            type: int
            default: 54321
          enable_ms_overlay_ifc_bgp_desc:
            description:
            - Generate BGP neighbor description for auto-created Multi-Site overlay IFC links.
            - Applies to newly auto-created links when O(config.management.multisite_overlay_inter_connect_type)
              is C(routeServer) or C(directPeering); changes do not affect existing links.
            type: bool
            default: true
          auto_multisite_underlay_inter_connect:
            description:
            - Auto-configures Multi-Site underlay Inter-Fabric links.
            type: bool
            default: false
          bgp_send_community:
            description:
            - Send community for auto-created Multi-Site Underlay Inter-Fabric links.
            - Used for newly auto-created links when O(config.management.auto_multisite_underlay_inter_connect=true).
            type: bool
            default: false
          bgp_log_neighbor_change:
            description:
            - Log neighbor change for auto-created Multi-Site Underlay Inter-Fabric links.
            - Used for newly auto-created links when O(config.management.auto_multisite_underlay_inter_connect=true).
            type: bool
            default: false
          bgp_bfd:
            description:
            - BFD for auto-created Multi-Site Underlay Inter-Fabric links.
            - Used for newly auto-created links when O(config.management.auto_multisite_underlay_inter_connect=true).
            type: bool
            default: false
          multisite_delay_restore:
            description:
            - Multi-Site underlay and overlay control plane convergence time in seconds (30-1000).
            type: int
            default: 300
          multisite_inter_connect_bgp_authentication:
            description:
            - Enables or disables the BGP authentication for inter-site links.
            type: bool
            default: false
          multisite_inter_connect_bgp_auth_key_type:
            description:
            - "BGP key encryption type: 3 - 3DES, 6 - Cisco type 6, 7 - Cisco type 7."
            - Used when O(config.management.multisite_inter_connect_bgp_authentication=true).
            type: str
            default: 3des
            choices: [ 3des, type6, type7 ]
          multisite_inter_connect_bgp_key:
            description:
            - Encrypted BGP authentication key based on type (1-164 characters).
            - On ND 4.3.1 and later, the key must not contain whitespace.
            - Used when O(config.management.multisite_inter_connect_bgp_authentication=true);
              its format depends on O(config.management.multisite_inter_connect_bgp_auth_key_type).
            type: str
          tenant_routed_multicast_v4_v6:
            description:
            - If enabled, MVPN VRI IDs are tracked in MSD fabric to ensure uniqueness within MSD.
            type: bool
            default: false

          # Resources
          multisite_loopback_ip_range:
            description:
            - Typically Loopback100 IP Address Range.
            - IPv4 range used when O(config.management.underlay_ipv6=false).
            - An explicit prefix length is required when a value is supplied, for example C(10.10.0.0/24).
            type: str
            default: "10.10.0.0/24"
          multisite_underlay_subnet_range:
            description:
            - Address range to assign P2P DCI Links.
            - IPv4 range used when O(config.management.underlay_ipv6=false).
            - An explicit prefix length is required when a value is supplied, for example C(10.10.1.0/24).
            type: str
            default: "10.10.1.0/24"
          multisite_underlay_subnet_target_mask:
            description:
            - Target Mask for Subnet Range (8-31).
            - Applies to O(config.management.multisite_underlay_subnet_range) when
              O(config.management.underlay_ipv6=false).
            type: int
            default: 30
          multisite_loopback_ipv6_range:
            description:
            - Typically Loopback100 IPv6 Address Range.
            - Applies when O(config.management.underlay_ipv6=true).
            - An explicit prefix length is required when a value is supplied, for example C(fd00::a10:0/120).
            type: str
            default: "fd00::a10:0/120"
          multisite_underlay_ipv6_subnet_range:
            description:
            - Address range to assign P2P DCI IPv6 Links.
            - Applies when O(config.management.underlay_ipv6=true).
            - An explicit prefix length is required when a value is supplied, for example C(fd00::a11:0/120).
            type: str
            default: "fd00::a11:0/120"
          multisite_underlay_ipv6_subnet_target_mask:
            description:
            - Target IPv6 Mask for Subnet Range (120-127).
            - Applies to O(config.management.multisite_underlay_ipv6_subnet_range) when
              O(config.management.underlay_ipv6=true).
            type: int
            default: 126

          # Security
          security_group_tag:
            description:
            - Security Group Tag enforcement. If set to C(strict), only security groups enabled child fabrics will be allowed.
            - Security groups require O(config.management.underlay_ipv6=false) and CLI Overlay Mode
              on member fabrics.
            type: str
            default: "off"
            choices: [ "off", loose, strict ]
          security_group_tag_prefix:
            description:
            - Prefix to be used when a new security group is created.
            - Used when O(config.management.security_group_tag) is not C(off).
            type: str
            default: SG_
          security_group_tag_mac_segmentation:
            description:
            - Enable MAC based segmentation for security groups.
            - Used when O(config.management.security_group_tag) is not C(off).
            type: bool
            default: false
          security_group_tag_id_range:
            description:
            - Security group tag (SGT) identifier range (min 16, max 65535).
            - Accepts comma-separated integers or ascending integer ranges.
            - Used when O(config.management.security_group_tag) is not C(off).
            type: str
            default: "10000-14000"
          security_group_tag_preprovision:
            description:
            - Generate security groups configuration for non-enforced VRFs.
            - Used when O(config.management.security_group_tag) is not C(off).
            type: bool
            default: false
          auto_configure_cloud_sec:
            description:
            - Auto Config CloudSec on Border Gateways.
            - Deployment requires at least two member fabrics with CloudSec-capable border gateways.
            type: bool
            default: false
          cloud_sec_key:
            description:
            - Cisco Type 7 Encrypted Octet String for CloudSec.
            - Used when O(config.management.auto_configure_cloud_sec=true).
            - Must be exactly 66 hexadecimal characters when O(config.management.cloud_sec_algorithm=AES_128_CMAC)
              or 130 when O(config.management.cloud_sec_algorithm=AES_256_CMAC).
            type: str
          cloud_sec_algorithm:
            description:
            - CloudSec Encryption Algorithm.
            - Used when O(config.management.auto_configure_cloud_sec=true).
            type: str
            default: AES_128_CMAC
            choices: [ AES_128_CMAC, AES_256_CMAC ]
          cloud_sec_enforcement:
            description:
            - CloudSec enforcement type. If set C(strict), data across site must be encrypted.
            - Used when O(config.management.auto_configure_cloud_sec=true).
            type: str
            default: strict
            choices: [ strict, loose ]
          cloud_sec_report_timer:
            description:
            - CloudSec Operational Status periodic report timer in minutes (5-60).
            - Used when O(config.management.auto_configure_cloud_sec=true).
            type: int
            default: 5

          # Configuration Backup
          scheduled_backup:
            description:
            - Enable backup at the specified time daily.
            type: bool
          scheduled_backup_time:
            description:
            - Time (UTC) in 24 hour format to take a daily backup if enabled (00:00 to 23:59).
            - Applies when O(config.management.scheduled_backup=true).
            type: str

  state:
    description:
    - The desired state of the fabric group resources on the Cisco Nexus Dashboard.
    - Use O(state=merged) to create new fabric groups and update existing ones as defined in the configuration.
      Resources on ND that are not specified in the configuration will be left unchanged.
    - Use O(state=replaced) to replace the fabric group configuration specified in the configuration.
      Any settings not explicitly provided will revert to their defaults.
    - Use O(state=overridden) to enforce the configuration as the single source of truth.
      Any fabric group existing on ND but not present in the configuration will be deleted. Use with extra caution.
    - Use O(state=deleted) to remove the fabric groups specified in the configuration from the Cisco Nexus Dashboard.
    - Use O(state=gathered) to retrieve all VXLAN fabric group configurations from
      Cisco Nexus Dashboard without making changes.
    - O(config) must be omitted or empty with O(state=gathered), because gathered
      filtering is not supported.
    - Gathered configurations are returned under the C(gathered) result key.
    type: str
    default: merged
    choices: [ merged, replaced, deleted, overridden, gathered ]
  config_actions:
    description:
    - Controls save and deploy behavior after fabric group configuration is updated.
    - Save writes pending configuration to the controller.
    - Deploy pushes the saved configuration to switches.
    - Omitting O(config_actions), or leaving both actions disabled, stages changes only; it does not save or deploy them.
    - Must not enable O(config_actions.save) or O(config_actions.deploy) when O(state=gathered).
    - Skipped automatically when O(state=deleted) or when no changes are made.
    type: dict
    suboptions:
      save:
        description:
        - Whether to save fabric group configuration after changes.
        type: bool
        default: false
      deploy:
        description:
        - Whether to deploy fabric group configuration to switches after saving.
        - Requires O(config_actions.save=true) when enabled.
        type: bool
        default: false
      type:
        description:
        - Scope of the deploy operation.
        - C(switch) deploys only to affected switches.
        - C(global) deploys to all switches in the fabric group.
        - Used when O(config_actions.deploy=true).
        type: str
        default: switch
        choices: [ switch, global ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.2.1 or higher.
- Only VXLAN fabric group type (C(vxlan)) is supported by this module.
- When using O(state=replaced) with only required fields, all optional management settings revert to their defaults.
- Fabric group member management (add/remove members) is not handled by this module. Use a dedicated member module.
"""

EXAMPLES = r"""
# Omitting config_actions stages changes without saving or deploying them.
- name: Create a VXLAN fabric group (MSD) using state merged
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: merged
    config:
      - fabric_name: my_fabric_group
        management:
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          anycast_gateway_mac: "2020.0000.00aa"
          multisite_overlay_inter_connect_type: manual
          multisite_loopback_ip_range: "10.10.0.0/24"
          multisite_underlay_subnet_range: "10.10.1.0/24"
          multisite_underlay_subnet_target_mask: 30
          multisite_delay_restore: 300
  register: result

- name: Update specific fields on an existing fabric group using state merged (partial update)
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: merged
    config:
      - fabric_name: my_fabric_group
        management:
          anycast_gateway_mac: "2020.0000.00bb"
          auto_multisite_underlay_inter_connect: true
          multisite_delay_restore: 600
  register: result

- name: Create a VXLAN fabric group with route servers
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: merged
    config:
      - fabric_name: my_fabric_group
        management:
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          anycast_gateway_mac: "2020.0000.00aa"
          multisite_overlay_inter_connect_type: routeServer
          route_server_collection:
            - route_server_ip: "10.1.1.1"
              route_server_asn: "65000"
            - route_server_ip: "10.1.1.2"
              route_server_asn: "65001"
          multisite_loopback_ip_range: "10.10.0.0/24"
          multisite_underlay_subnet_range: "10.10.1.0/24"
          multisite_underlay_subnet_target_mask: 30
          multisite_delay_restore: 300
  register: result

- name: Create a VXLAN fabric group with CloudSec enabled
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: merged
    config:
      - fabric_name: my_secure_group
        management:
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          anycast_gateway_mac: "2020.0000.00aa"
          auto_configure_cloud_sec: true
          cloud_sec_algorithm: AES_256_CMAC
          cloud_sec_enforcement: strict
          cloud_sec_report_timer: 10
  register: result

- name: Create or fully replace a VXLAN fabric group using state replaced
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: replaced
    config:
      - fabric_name: my_fabric_group
        management:
          l2_vni_range: "40000-59000"
          l3_vni_range: "60000-69000"
          anycast_gateway_mac: "2020.0000.00cc"
          multisite_overlay_inter_connect_type: directPeering
          multisite_loopback_ip_range: "10.20.0.0/24"
          multisite_underlay_subnet_range: "10.20.1.0/24"
          multisite_underlay_subnet_target_mask: 30
          multisite_delay_restore: 500
          downstream_vni: true
          downstream_l2_vni_range: "10030000-10049000"
          downstream_l3_vni_range: "10050000-10059000"
  register: result

- name: Replace fabric group with only required fields (all optional settings revert to defaults)
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: replaced
    config:
      - fabric_name: my_fabric_group
  register: result

- name: Enforce exact fabric group inventory using state overridden (deletes unlisted groups)
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: overridden
    config:
      - fabric_name: group_east
        management:
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          anycast_gateway_mac: "2020.0000.0010"
          multisite_loopback_ip_range: "10.10.0.0/24"
          multisite_underlay_subnet_range: "10.10.1.0/24"
      - fabric_name: group_west
        management:
          l2_vni_range: "30000-49000"
          l3_vni_range: "50000-59000"
          anycast_gateway_mac: "2020.0000.0020"
          multisite_loopback_ip_range: "10.20.0.0/24"
          multisite_underlay_subnet_range: "10.20.1.0/24"
  register: result

- name: Delete a specific fabric group using state deleted
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: deleted
    config:
      - fabric_name: my_fabric_group
  register: result

- name: Delete multiple fabric groups in a single task
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: deleted
    config:
      - fabric_name: group_east
      - fabric_name: group_west
      - fabric_name: group_old
  register: result

- name: Save and deploy fabric group configuration after changes
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: merged
    config:
      - fabric_name: my_fabric_group
        management:
          l2_vni_range: "30000-49000"
    config_actions:
      save: true
      deploy: true
      type: switch
  register: result

- name: Gather all VXLAN fabric groups
  cisco.nd.nd_manage_fabric_group_vxlan:
    state: gathered
  register: gathered_fabric_groups
"""

RETURN = r"""
msg:
    description: A human-readable error message, present only when the module fails.
    type: str
    returned: on failure
    sample: "Module execution failed: fabric group validation failed"
changed:
    description: Whether the module made any changes.
    type: bool
    returned: always
    sample: true
before:
    description:
    - VXLAN fabric group configuration before changes.
    - Queried from the controller and may contain read-only properties.
    type: list
    returned: always
    sample: [{"fabric_name": "my_fabric_group", "management": {"l2_vni_range": "30000-49000"}}]
after:
    description:
    - VXLAN fabric group configuration after changes.
    - Refreshed from the controller after write operations.
    type: list
    returned: always
    sample: [{"fabric_name": "my_fabric_group", "management": {"l2_vni_range": "40000-59000"}}]
gathered:
    description:
    - All VXLAN fabric group configurations gathered from Cisco Nexus Dashboard.
    - Returned in the module's supported Ansible configuration format.
    type: list
    elements: dict
    returned: when O(state=gathered)
    sample: [{"fabric_name": "my_fabric_group", "management": {"l2_vni_range": "30000-49000"}}]
diff:
    description: Configuration differences between before and after states.
    type: list
    returned: when O(state) is not V(gathered)
    sample: [{"fabric_name": "my_fabric_group", "management": {"l2_vni_range": "40000-59000"}}]
proposed:
    description: Proposed configuration sent to the module.
    type: list
    returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
    sample: [{"fabric_name": "my_fabric_group", "management": {"l2_vni_range": "40000-59000"}}]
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
    sample: ["/api/v1/manage/fabrics/my_fabric_group"]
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
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric_group.manage_fabric_group_vxlan import FabricGroupVxlanModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric_group_vxlan import ManageFabricGroupVxlanOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import parse_config_actions
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import FABRIC_CONFIG_ACTIONS
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import get_raw_module_args


def main():
    argument_spec = nd_argument_spec()
    argument_spec.update(FabricGroupVxlanModel.get_argument_spec(include_defaults=True))

    module = FabricAnsibleModule(
        argument_spec=argument_spec,
        sparse_config_spec=FabricGroupVxlanModel.get_argument_spec()["config"],
        supports_check_mode=True,
        required_if=[
            ("state", "merged", ["config"]),
            ("state", "replaced", ["config"]),
            ("state", "overridden", ["config"]),
            ("state", "deleted", ["config"]),
        ],
    )

    require_pydantic(module)

    # Parse and validate config_actions BEFORE any state mutation so invalid
    # input fails deterministically on every run, including idempotent no-drift
    # runs, and never mutates ND before failing.
    state = module.params.get("state", "merged")
    config_items = module.params.get("config") or []

    if state == "gathered" and config_items:
        module.fail_json(
            msg=("config is not supported when state is gathered because this " "module currently supports gather-all only; omit config or use an empty list.")
        )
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
            model_orchestrator=ManageFabricGroupVxlanOrchestrator,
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
