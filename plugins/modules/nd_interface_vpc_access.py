#!/usr/bin/python

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Ansible module for managing vPC accessVpcHost interfaces on Cisco Nexus Dashboard."""

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_interface_vpc_access
version_added: "2.0.0"
short_description: Manage vPC accessVpcHost interfaces on Cisco Nexus Dashboard
description:
- Manage vPC accessVpcHost interfaces on Cisco Nexus Dashboard.
- It supports creating, updating, and deleting accessVpcHost vPC configurations on switches within a fabric.
- Each config item represents one vPC interface that spans the two switches in a vPC pair.
- The user supplies one peer's management IP as O(config[].switch_ip); the module reads the vPC pair record to
  auto-resolve the second peer's serial and injects it as C(peerSwitchId) in the payload.
- Per-peer policy fields use the API-native C(peer1_*) / C(peer2_*) naming, where C(peer1) corresponds to the
  switch supplied in O(config[].switch_ip) and C(peer2) corresponds to the auto-resolved peer.
- The switch supplied in O(config[].switch_ip) must already be in a vPC pair (created via M(cisco.nd.nd_manage_vpc_pair))
  before this module can manage interfaces on it. To deploy with O(config_actions.deploy=true), the pair must also be deployed to
  the switches; a pair that exists only as Nexus Dashboard intent is rejected before any change is made. With
  O(config_actions.deploy=false) the interfaces can be staged on such a pair.
author:
- Allen Robel (@allenrobel)
options:
  fabric_name:
    description:
    - The name of the fabric containing the target vPC pair.
    type: str
    required: true
  config:
    description:
    - The list of vPC accessVpcHost interfaces to configure.
    - Each item specifies the primary switch, the vPC interface name, and its configuration.
    - Multiple vPC pairs can be configured in a single task.
    - The structure mirrors the ND Manage Interfaces API payload.
    - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
    - Not required for O(state=gathered).
    - For O(state=gathered), supported filter properties are O(config.switch_ip),
      O(config.interface_name), O(config.config_data.network_os.policy.admin_state),
      O(config.config_data.network_os.policy.access_vlan),
      O(config.config_data.network_os.policy.peer1_port_channel_id), and
      O(config.config_data.network_os.policy.peer2_port_channel_id).
    - Criteria within one list item use AND semantics, while multiple list items
      use OR semantics. Any other supplied property is rejected.
    type: list
    elements: dict
    required: false
    suboptions:
      switch_ip:
        description:
        - The management IP address of one peer in the vPC pair (typically the primary).
        - This is resolved to the switch serial number (switchId) internally; the peer's serial is auto-resolved
          via the vPC pair record.
        - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
        - Optional filter for O(state=gathered).
        type: str
        required: false
      interface_name:
        description:
        - The vPC interface name (e.g. C(vpc100)).
        - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
        - Optional filter for O(state=gathered).
        type: str
        required: false
      config_data:
        description:
        - The configuration data for the vPC interface, following the ND API structure.
        type: dict
        suboptions:
          network_os:
            description:
            - Network OS specific configuration.
            type: dict
            suboptions:
              policy:
                description:
                - The policy configuration for the accessVpcHost vPC interface.
                - Where a suboption names an ND default, that is the value Nexus Dashboard applies when the suboption is omitted on create;
                  existing values are left unchanged in O(state=merged).
                type: dict
                suboptions:
                  admin_state:
                    description:
                    - The administrative state of the vPC interface.
                    - The ND default is V(true).
                    type: bool
                  bandwidth:
                    description:
                    - Configured bandwidth value for the interface.
                    - Valid range is 1-100000000.
                    type: int
                  bpdu_filter:
                    description:
                    - BPDU filter setting for the vPC interface.
                    - The ND default is V(default).
                    type: str
                    choices: [ enable, disable, default ]
                  bpdu_guard:
                    description:
                    - BPDU guard setting for the vPC interface.
                    - The ND default is V(enable).
                    type: str
                    choices: [ enable, disable, default ]
                  cdp:
                    description:
                    - Whether Cisco Discovery Protocol is enabled on the vPC interface.
                    - The ND default is V(true).
                    type: bool
                  copy_description:
                    description:
                    - Whether to propagate the per-peer port-channel description to all member interfaces.
                    - The ND default is V(false).
                    type: bool
                  duplex_mode:
                    description:
                    - The duplex mode of the vPC interface.
                    - The ND default is V(auto).
                    type: str
                    choices: [ auto, full, half ]
                  inherit_bandwidth:
                    description:
                    - Bandwidth value inherited by sub-interfaces.
                    - Valid range is 1-100000000.
                    type: int
                  lacp_port_priority:
                    description:
                    - LACP port priority.
                    - Valid range is 1-65535.
                    - The ND default is V(32768).
                    type: int
                  lacp_rate:
                    description:
                    - LACP rate (PDU transmit interval).
                    - V(normal) = 30 seconds, V(fast) = 1 second.
                    - The ND default is V(normal).
                    type: str
                    choices: [ normal, fast ]
                  lacp_suspend:
                    description:
                    - If disabled, LACP puts the port in individual state instead of suspending when LACP BPDUs are
                      not received.
                    - The ND default is V(false).
                    type: bool
                  lacp_vpc_convergence:
                    description:
                    - Enable LACP convergence for vPC port-channels.
                    - The ND default is V(false).
                    type: bool
                  link_type:
                    description:
                    - Spanning-tree link type.
                    - The ND default is V(auto).
                    type: str
                    choices: [ auto, pointToPoint, shared ]
                  mirror_config:
                    description:
                    - Copy Peer-1 configuration to Peer-2.
                    - The ND default is V(false).
                    type: bool
                  mtu:
                    description:
                    - Interface MTU.
                    - The ND default is V(jumbo).
                    type: str
                    choices: [ default, jumbo ]
                  negotiate_auto:
                    description:
                    - Enable link auto-negotiation.
                    - The ND default is V(true).
                    type: bool
                  netflow:
                    description:
                    - Enable Netflow on the vPC interface.
                    - The ND default is V(false).
                    type: bool
                  netflow_monitor:
                    description:
                    - Layer 2 Netflow monitor name.
                    type: str
                  netflow_sampler:
                    description:
                    - Netflow sampler name (N7K only).
                    type: str
                  access_vlan:
                    description:
                    - Access VLAN for the vPC. Applied identically on both peers.
                    - ND collapses the OpenAPI per-peer C(peer1AccessVlan)/C(peer2AccessVlan) into a single
                      C(accessVlan) value on the wire; this module splits the single value back to both per-peer
                      keys when writing.
                    - Valid range is 1-4094.
                    type: int
                  peer1_member_ports:
                    description:
                    - Member interface names on Peer-1 (e.g. C(Ethernet1/1)).
                    - With O(state=merged), omitting this option preserves Peer-1 membership; setting V([]) explicitly removes every
                      Peer-1 member. With O(state=replaced) or O(state=overridden), omission resets Peer-1 membership to V([]).
                    - When O(config_actions.deploy=true), a membership clear is deployed and can detach live links.
                    type: list
                    elements: str
                  peer1_port_channel_configuration:
                    description:
                    - Additional CLI configuration commands for Peer-1's port-channel.
                    type: str
                  peer1_port_channel_description:
                    description:
                    - Description for Peer-1's port-channel.
                    - Maximum 254 characters.
                    type: str
                  peer1_port_channel_id:
                    description:
                    - Peer-1 vPC port-channel number.
                    - Valid range is 1-4096.
                    type: int
                  peer2_member_ports:
                    description:
                    - Member interface names on Peer-2 (e.g. C(Ethernet1/1)).
                    - With O(state=merged), omitting this option preserves Peer-2 membership; setting V([]) explicitly removes every
                      Peer-2 member. With O(state=replaced) or O(state=overridden), omission resets Peer-2 membership to V([]).
                    - When O(config_actions.deploy=true), a membership clear is deployed and can detach live links.
                    type: list
                    elements: str
                  peer2_port_channel_configuration:
                    description:
                    - Additional CLI configuration commands for Peer-2's port-channel.
                    type: str
                  peer2_port_channel_description:
                    description:
                    - Description for Peer-2's port-channel.
                    - Maximum 254 characters.
                    type: str
                  peer2_port_channel_id:
                    description:
                    - Peer-2 vPC port-channel number.
                    - Valid range is 1-4096.
                    type: int
                  pfc:
                    description:
                    - Enable priority flow control.
                    - The ND default is V(false).
                    type: bool
                  port_channel_mode:
                    description:
                    - Port-channel mode.
                    - The ND default is V(active).
                    type: str
                    choices: [ 'on', active, passive ]
                  port_type_edge_trunk:
                    description:
                    - Enable spanning-tree edge port (PortFast) behavior.
                    - The ND default is V(true).
                    type: bool
                  qos:
                    description:
                    - Enable QoS configuration for the vPC interface.
                    - The ND default is V(false).
                    type: bool
                  qos_policy:
                    description:
                    - Custom QoS policy name.
                    type: str
                  queuing_policy:
                    description:
                    - Custom queuing policy name.
                    type: str
                  speed:
                    description:
                    - Interface speed.
                    - The ND default is V(auto).
                    type: str
                    choices: [ auto, 10Mb, 100Mb, 1Gb, 2.5Gb, 5Gb, 10Gb, 25Gb, 40Gb, 50Gb, 100Gb, 200Gb, 400Gb, 800Gb ]
                  storm_control:
                    description:
                    - Enable traffic storm control on the vPC interface.
                    - The ND default is V(false).
                    type: bool
                  storm_control_action:
                    description:
                    - Storm control action on threshold violation.
                    - The ND default is V(default).
                    type: str
                    choices: [ shutdown, trap, default ]
                  storm_control_broadcast_level:
                    description:
                    - Broadcast storm control level in percentage (0.00-100.00).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_broadcast_level_pps).
                    type: float
                  storm_control_broadcast_level_pps:
                    description:
                    - Broadcast storm control level in packets per second (0-200000000).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_broadcast_level).
                    type: int
                  storm_control_multicast_level:
                    description:
                    - Multicast storm control level in percentage (0.00-100.00).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_multicast_level_pps).
                    type: float
                  storm_control_multicast_level_pps:
                    description:
                    - Multicast storm control level in packets per second (0-200000000).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_multicast_level).
                    type: int
                  storm_control_unicast_level:
                    description:
                    - Unicast storm control level in percentage (0.00-100.00).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_unicast_level_pps).
                    type: float
                  storm_control_unicast_level_pps:
                    description:
                    - Unicast storm control level in packets per second (0-200000000).
                    - Mutually exclusive with O(config[].config_data.network_os.policy.storm_control_unicast_level).
                    type: int
  config_actions:
    description:
    - Controls deploy behavior after interface mutations are complete.
    type: dict
    suboptions:
      deploy:
        description:
        - Whether to deploy vPC interface changes after mutations are complete.
        - When V(true), all queued vPC interface changes are deployed in a single bulk API call at the end of module
          execution via the C(interfaceActions/deploy) API. An explicitly named interface can also be deployed when this task
          makes no ND intent change, but only if its preview shows pending switch configuration (possibly staged by another task or operator).
        - When V(false), changes are staged but not deployed. Use a separate deploy module or task to deploy later.
        - When V(true) and the module fails after the controller accepts a subset of the requested changes, the module attempts
          to deploy that subset and names any unconfirmed targets in the failure message.
        - Replaying the same vPC interface config with V(true) previews unchanged intent and deploys it when pending switch
          configuration remains. For an accepted deletion whose controller intent is already absent, replay the exact identifiers
          with O(state=deleted); an O(state=overridden) omission alone cannot identify an already-absent target on a later run.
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
    - Use O(state=overridden) to enforce the configuration as the single source of truth.
      The resources on ND will be modified to exactly match the configuration.
      Any resource existing on ND but not present in the configuration will be deleted. Use with extra caution.
    - Use O(state=deleted) to remove the specified vPC interfaces via a per-interface C(DELETE) request to the
      interfaces endpoint. Member ethernet interfaces on both peers are reverted to their fabric default configuration.
    - Use O(state=gathered) to read all vPC accessVpcHost interfaces in the fabric without making changes.
      The result is returned under C(gathered) in a format that can be reused as O(config).
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard.
- This module manages NX-OS vPC accessVpcHost interfaces only (interface_type C(vpc), mode C(access),
  network_os_type C(nx-os), policy_type C(accessVpcHost)). These values are hardcoded by the module and are
  not user-configurable.
- The primary switch supplied in O(config[].switch_ip) must already be in a vPC pair (managed by
  M(cisco.nd.nd_manage_vpc_pair)). The peer serial is auto-resolved from the pair record.
- When O(config_actions.deploy=true), the vPC pair must also be deployed to the switches. A pair that exists only as Nexus Dashboard
  intent fails the task before any change is made, in check mode as well, including a task that only deploys interfaces staged earlier.
  With O(config_actions.deploy=false) nothing is sent to a switch, so the interfaces are staged without that requirement.
- C(peer1) refers to the switch supplied in O(config[].switch_ip); C(peer2) refers to the auto-resolved peer.
- A vPC interface is identified by the combination of O(config[].switch_ip) and O(config[].interface_name). Two different vPC
  pairs in the same fabric may reuse the same vPC id (for example C(vpc100) on two pairs); list each under its own pair's
  O(config[].switch_ip).
- For states C(merged), C(replaced), and C(overridden), listing the same O(config[].interface_name) under both peers of the same
  vPC pair is rejected; list each vPC interface once, under either peer. For state C(deleted) this guard does not run; duplicate
  entries simply resolve to the same vPC interface.
"""

EXAMPLES = r"""
- name: Create an accessVpcHost vPC with one member on each peer
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
        config_data:
          network_os:
            policy:
              admin_state: true
              access_vlan: 10
              peer1_port_channel_id: 100
              peer1_member_ports:
                - Ethernet1/1
              peer2_port_channel_id: 100
              peer2_member_ports:
                - Ethernet1/1
              port_channel_mode: active
              lacp_rate: fast
              peer1_port_channel_description: Server-A on peer1
              peer2_port_channel_description: Server-A on peer2
    config_actions:
      deploy: true
    state: merged
  register: result

- name: Update member ports on Peer-1 only
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
        config_data:
          network_os:
            policy:
              peer1_member_ports:
                - Ethernet1/1
                - Ethernet1/2
    config_actions:
      deploy: true
    state: merged

- name: Replace the configuration of a specific vPC interface
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
        config_data:
          network_os:
            policy:
              admin_state: true
              access_vlan: 20
              peer1_port_channel_id: 100
              peer1_member_ports:
                - Ethernet1/3
              peer2_port_channel_id: 100
              peer2_member_ports:
                - Ethernet1/3
              port_channel_mode: active
              peer1_port_channel_description: Reprovisioned Server-A on peer1
              peer2_port_channel_description: Reprovisioned Server-A on peer2
    config_actions:
      deploy: true
    state: replaced

# state=overridden is fabric-wide: every vPC interface in the fabric that is managed by this module and is NOT
# listed below is deleted. An empty config list deletes ALL such vPC interfaces in the fabric. Use with caution.
- name: Enforce vPC interfaces fabric-wide, deleting all others managed by this module
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
        config_data:
          network_os:
            policy:
              admin_state: true
              access_vlan: 10
              peer1_port_channel_id: 100
              peer1_member_ports:
                - Ethernet1/1
              peer2_port_channel_id: 100
              peer2_member_ports:
                - Ethernet1/1
              port_channel_mode: active
    config_actions:
      deploy: true
    state: overridden

- name: Delete a vPC interface
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
    config_actions:
      deploy: true
    state: deleted

- name: Stage vPC interface changes without deploying
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
        config_data:
          network_os:
            policy:
              admin_state: true
              access_vlan: 10
              peer1_port_channel_id: 100
              peer2_port_channel_id: 100
    config_actions:
      deploy: false
    state: merged

- name: Gather all vPC accessVpcHost interfaces in a fabric
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    state: gathered
  register: gathered_vpc_access

- name: Gather one vPC access interface by name from a specific switch
  cisco.nd.nd_interface_vpc_access:
    fabric_name: my_fabric
    state: gathered
    config:
      - switch_ip: 192.168.1.1
        interface_name: vpc100
  register: gathered_vpc100
"""

RETURN = r"""
changed:
  description: Whether the module changed, or in check mode would change, the fabric configuration.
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
  - The existing matching vPC configuration in the module's query scope before the module ran, structured like O(config).
  - The list can include matching vPCs on the selected pairs that were not explicitly listed in O(config); O(state=overridden) uses
    fabric-wide scope.
  - An empty list when no matching interface configuration existed.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: vpc100
    config_data:
      network_os:
        policy:
          admin_state: true
          access_vlan: 10
          peer1_port_channel_id: 100
          peer1_member_ports:
          - Ethernet1/1
          peer2_port_channel_id: 100
          peer2_member_ports:
          - Ethernet1/1
          port_channel_mode: active
after:
  description:
  - The matching vPC configuration in the same query scope after the module ran, structured like O(config).
  - Successfully deleted vPCs are absent. The list can include matching vPCs not explicitly listed in O(config).
  - In check mode, the configuration that would result had the module run outside of check mode.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: vpc100
    config_data:
      network_os:
        policy:
          admin_state: true
          access_vlan: 20
          peer1_port_channel_id: 100
          peer1_member_ports:
          - Ethernet1/1
          peer2_port_channel_id: 100
          peer2_member_ports:
          - Ethernet1/1
          port_channel_mode: active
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
    interface_name: vpc100
    config_data:
      network_os:
        policy:
          access_vlan: 20
gathered:
  description:
  - vPC accessVpcHost interfaces matching the supplied O(config) filters.
  - Returned in reusable Ansible configuration format.
  returned: when O(state=gathered)
  type: list
  elements: dict
logs:
  description:
  - Reserved for internal diagnostic log messages collected during the run.
  - Currently always an empty list for this module family; use the C(ND_LOGGING_CONFIG) file-based logging
    described in the collection docs instead.
  returned: when O(output_level) is V(debug)
  type: list
  elements: str
  sample: []
msg:
  description: A human-readable error message, present only when the module fails.
  returned: on failure
  type: str
  sample: "Configuration error: ..."
"""

# pylint: disable=wrong-import-position
import logging

from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_access_interface import AccessVpcHostInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.module_failure import fail_from_exception
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import config_actions_spec, nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vpc_access_interface import AccessVpcHostInterfaceOrchestrator


def main():
    """
    # Summary

    Entry point for the `nd_interface_vpc_access` Ansible module. Initializes the
    `NDStateMachine` with `AccessVpcHostInterfaceOrchestrator` and executes the requested state operation.

    ## Raises

    None (catches all exceptions and calls `module.fail_json`).
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(AccessVpcHostInterfaceModel.get_argument_spec())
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
    module_log = logging.getLogger("nd.nd_interface_vpc_access")

    nd_state_machine = None

    try:
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=AccessVpcHostInterfaceOrchestrator,
        )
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

        if not module.check_mode and module.params["state"] != "gathered":
            nd_state_machine.model_orchestrator.remove_pending()
            nd_state_machine.model_orchestrator.deploy_pending()

        module.exit_json(**nd_state_machine.output.format())

    except Exception as e:  # pylint: disable=broad-except
        fail_from_exception(module, module_log, nd_state_machine, e)


if __name__ == "__main__":
    main()
