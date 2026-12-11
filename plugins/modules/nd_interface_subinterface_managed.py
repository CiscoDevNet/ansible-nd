#!/usr/bin/python

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_interface_subinterface_managed
version_added: "2.0.0"
short_description: Manage L3 (managed) subinterfaces (subinterface, iosXeSubinterface, iosXeSubinterfaceShutNoshut) on Cisco Nexus Dashboard
description:
- Manage L3 subinterfaces (managed variant) on Cisco Nexus Dashboard.
- Supports NX-OS (C(subinterface)) and IOS-XE (C(iosXeSubinterface), C(iosXeSubinterfaceShutNoshut)) subinterfaces; select the
  platform with O(config[].config_data.network_os.network_os_type).
- A subinterface is created on a physical or Port-channel parent interface; the parent type is encoded in the
  O(config[].interface_name) value (e.g. C(Ethernet1/3.2), C(GigabitEthernet1/0/2.100) or C(Port-channel10.5)).
- This module manages the managed variant only.
  The unmanaged variant (C(policyType) C(monitorSubinterface)) is handled by C(nd_interface_subinterface_unmanaged).
- It supports gathering, creating, updating, and deleting subinterface configurations on switches within a fabric.
- Each config item targets a single subinterface identified by O(config[].interface_name).
- Configure multiple subinterfaces in one task by listing multiple config items.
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
    - The list of L3 subinterfaces to configure.
    - Each item specifies the target switch, the subinterface name, and the policy configuration.
    - Multiple subinterfaces and multiple switches can be configured in a single task by listing additional items.
    - The structure mirrors the ND Manage Interfaces API payload.
    - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
    - Omit for O(state=gathered). This module currently supports gather-all only; gathered filtering is not supported.
    type: list
    elements: dict
    required: false
    suboptions:
      switch_ip:
        description:
        - The management IP address of the switch on which to manage the subinterface.
        - This is resolved to the switch serial number (switchId) internally.
        type: str
        required: true
      interface_name:
        description:
        - The full subinterface name, including the dot-separated sub-id (e.g. C(Ethernet1/3.2), C(GigabitEthernet1/0/2.100),
          C(Port-channel10.5)).
        - The parent kind is inferred from the prefix. The parent must be a physical interface or a Port-channel, one of
          C(Ethernet), C(Port-channel), C(GigabitEthernet), C(TwoGigabitEthernet), C(FiveGigabitEthernet), C(TenGigabitEthernet),
          C(TwentyFiveGigE), C(FortyGigabitEthernet), C(FiftyGigE), C(HundredGigE), C(TwoHundredGigE), C(FourHundredGigE) or
          C(AppGigabitEthernet). Any other parent (e.g. C(Loopback0.1), C(Vlan10.2), C(Tunnel1.4)) is rejected before any request is sent
          to the controller.
        - The parent may be abbreviated and written in any case (e.g. C(eth1/3.2), C(gi1/0/2.100), C(te1/0/1.5), C(po10.5)); it is
          expanded to its canonical spelling. An abbreviation that matches more than one parent kind (e.g. C(t1/0/1.5), C(fo1/0/1.5))
          is rejected.
        - The sub-id must be a number.
        type: str
        required: true
      config_data:
        description:
        - The configuration data for this subinterface, following the ND API structure.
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
                  policy templates are applicable.
                - Use V(nx-os) for Nexus switches and V(ios-xe) for Catalyst IOS-XE switches.
                type: str
                default: nx-os
                choices: [ nx-os, ios-xe ]
              policy:
                description:
                - The policy configuration for the subinterface.
                - The policy fields present depend on O(config[].config_data.network_os.policy.policy_type).
                - Where a suboption names an ND default, that is the value Nexus Dashboard applies when the suboption is omitted on create;
                  existing values are left unchanged in O(state=merged).
                type: dict
                suboptions:
                  policy_type:
                    description:
                    - The subinterface policy template to apply. This is a discriminator that determines which of the remaining
                      C(policy) suboptions are applicable.
                    - Optional. When omitted it is derived from O(config[].config_data.network_os.network_os_type),
                      V(subinterface) for C(nx-os) and V(iosXeSubinterface) for C(ios-xe).
                    - V(iosXeSubinterfaceShutNoshut) is the IOS-XE admin-state-only template; it accepts only
                      O(config[].config_data.network_os.policy.admin_state).
                    type: str
                    choices: [ subinterface, iosXeSubinterface, iosXeSubinterfaceShutNoshut ]
                  admin_state:
                    description:
                    - The administrative state of the subinterface.
                    - The ND default is V(true).
                    - Applies to all policy_type values.
                    type: bool
                  description:
                    description:
                    - Subinterface description.
                    - Maximum 254 characters for C(subinterface), 1-200 characters for C(iosXeSubinterface).
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: str
                  extra_config:
                    description:
                    - Additional CLI configuration commands to apply to the subinterface.
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: str
                  mtu:
                    description:
                    - Subinterface MTU.
                    - Valid range is 576-9216.
                    - The ND default is V(9216).
                    - Applies when policy_type is C(subinterface).
                    type: int
                  vlan_id:
                    description:
                    - 802.1Q VLAN tag for the subinterface.
                    - Valid range is 2-4094 for C(subinterface) and 1-4094 for C(iosXeSubinterface).
                    - Required by the controller when creating an C(iosXeSubinterface).
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: int
                  vrf_interface:
                    description:
                    - VRF the subinterface is bound to.
                    - On NX-OS use V(default) for the default VRF. On IOS-XE omit this option for the global routing table; the value is
                      rendered as C(vrf forwarding) on the Catalyst and must name a VRF that exists there.
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: str
                  ip:
                    description:
                    - IPv4 address of the subinterface.
                    - Required by the controller when creating an C(iosXeSubinterface).
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    - For C(iosXeSubinterface), must be a bare IPv4 address without a prefix length.
                    type: str
                  prefix:
                    description:
                    - IPv4 netmask length used with O(config[].config_data.network_os.policy.ip).
                    - Valid range is 8-31.
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: int
                  ipv6:
                    description:
                    - IPv6 address of the subinterface.
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    - For C(iosXeSubinterface), must be a bare IPv6 address without a prefix length.
                    type: str
                  ipv6_prefix:
                    description:
                    - IPv6 netmask length used with O(config[].config_data.network_os.policy.ipv6).
                    - Valid range is 1-127 for C(subinterface) and 64-127 for C(iosXeSubinterface).
                    - Applies when policy_type is C(subinterface) or C(iosXeSubinterface).
                    type: int
                  routing_tag:
                    description:
                    - Routing tag associated with the subinterface IP address.
                    - Applies when policy_type is C(subinterface).
                    type: str
                  ip_redirects:
                    description:
                    - Disable both IPv4/IPv6 redirects on the subinterface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(subinterface).
                    type: bool
                  pim_sparse:
                    description:
                    - Enable PIM sparse-mode on the subinterface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(subinterface).
                    type: bool
                  pim_dr_priority:
                    description:
                    - Priority for PIM DR election on the subinterface.
                    - Valid range is 1-4294967295.
                    - The ND default is V(1).
                    - Applies when policy_type is C(subinterface).
                    type: int
                  netflow:
                    description:
                    - Whether netflow is enabled on the subinterface.
                    - The ND default is V(false).
                    - Applies when policy_type is C(subinterface).
                    type: bool
                  netflow_monitor:
                    description:
                    - Layer 3 Netflow monitor name.
                    - Required when O(config[].config_data.network_os.policy.netflow=true).
                    - Applies when policy_type is C(subinterface).
                    type: str
                  netflow_sampler:
                    description:
                    - Netflow sampler name (applicable to N7K only).
                    - Applies when policy_type is C(subinterface).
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
    - Use O(state=overridden) to enforce the configuration as the single source of truth.
      The resources on ND will be modified to exactly match the configuration.
      Any managed subinterface managed by this module that exists on ND but is not present in the configuration will be deleted.
      Use with extra caution.
    - Use O(state=deleted) to remove the specified subinterfaces via the C(interfaceActions/remove) API followed by a deploy.
    - Use O(state=gathered) to read all managed NX-OS subinterfaces across the fabric without making changes.
      O(config) must be omitted or empty when O(state=gathered).
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard.
- This module supports both NX-OS and IOS-XE managed L3 subinterfaces (interface_type C(subInterface), mode C(managed)), selected via
  O(config[].config_data.network_os.network_os_type).
- This module manages the C(subinterface) (NX-OS) and C(iosXeSubinterface) / C(iosXeSubinterfaceShutNoshut) (IOS-XE) policy
  templates. Subinterfaces carrying any other policy type (e.g. C(ipfmSubinterface), the ND-internal C(iosXeInternalSubinterface), or
  C(userDefined)) are never read or modified by this module.
- The unmanaged variant (C(policyType) C(monitorSubinterface)) is handled by C(nd_interface_subinterface_unmanaged).
- The parent interface must be in routed (L3) mode before a subinterface can be created on it.
  ND rejects subinterface POST against L2 access/trunk parents with the message
  "Sub-interface can be created only on routed physical or port-channel interfaces (discovered mode is not routed)".
  In practice this blocks subinterfaces on typical vPC port-channels and peer-link port-channels, which are L2.
  Change the parent's policy to a routed type (e.g. routedHost / iosXeRoutedHost for a physical parent, l3PortChannel for
  Port-channel) before using this module; the module does not auto-normalize the parent.
"""

EXAMPLES = r"""
- name: Create a managed L3 subinterface on an Ethernet parent
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.2
        config_data:
          network_os:
            policy:
              admin_state: true
              description: "Tenant subinterface vlan 2"
              vlan_id: 2
              vrf_interface: VRF1
              ip: 192.168.50.50
              prefix: 24
              ipv6: "2001:192:168:50::50"
              ipv6_prefix: 64
              routing_tag: "12345"
              mtu: 9216
              ip_redirects: true
              pim_sparse: true
              pim_dr_priority: 1
              netflow: false
    config_actions:
      deploy: true
    state: merged

- name: Create multiple subinterfaces on different parents in one task
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.10
        config_data:
          network_os:
            policy:
              admin_state: true
              vlan_id: 10
              ip: 10.10.10.1
              prefix: 24
      - switch_ip: 192.168.1.1
        interface_name: Port-channel10.20
        config_data:
          network_os:
            policy:
              admin_state: true
              vlan_id: 20
              ip: 10.10.20.1
              prefix: 24
    config_actions:
      deploy: true
    state: merged

- name: Create IOS-XE subinterfaces on a Catalyst routed parent (a full iosXeSubinterface and an admin-state-only iosXeSubinterfaceShutNoshut)
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: CAMPUS1
    config:
      - switch_ip: 192.168.12.181
        interface_name: GigabitEthernet1/0/2.100
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              admin_state: true
              description: Catalyst campus subinterface 100
              vlan_id: 100
              ip: 10.99.100.1
              prefix: 24
              ipv6: 2001:db8:100::1
              ipv6_prefix: 64
      - switch_ip: 192.168.12.181
        interface_name: GigabitEthernet1/0/2.101
        config_data:
          network_os:
            network_os_type: ios-xe
            policy:
              policy_type: iosXeSubinterfaceShutNoshut
              admin_state: false
    config_actions:
      deploy: true
    state: merged

- name: Replace the configuration of a specific subinterface
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.2
        config_data:
          network_os:
            policy:
              admin_state: true
              vlan_id: 2
              ip: 10.20.30.40
              prefix: 24
              description: Reprovisioned subinterface Ethernet1/3.2
    config_actions:
      deploy: true
    state: replaced

# state=overridden is fabric-wide: every managed subinterface in the fabric that is managed by this module and is
# NOT listed below is deleted. An empty config list deletes ALL such subinterfaces in the fabric. Use with caution.
- name: Enforce subinterfaces fabric-wide, deleting all others managed by this module
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.2
        config_data:
          network_os:
            policy:
              admin_state: true
              vlan_id: 2
              ip: 10.10.10.1
              prefix: 24
              description: Subinterface to keep; all other managed subinterfaces deleted
    config_actions:
      deploy: true
    state: overridden

- name: Delete a subinterface
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.2
    config_actions:
      deploy: true
    state: deleted

- name: Delete IOS-XE subinterfaces from a Catalyst leaf
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: CAMPUS1
    config:
      - switch_ip: 192.168.12.181
        interface_name: GigabitEthernet1/0/2.100
      - switch_ip: 192.168.12.181
        interface_name: GigabitEthernet1/0/2.101
    config_actions:
      deploy: true
    state: deleted

- name: Stage changes without deploying
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    config:
      - switch_ip: 192.168.1.1
        interface_name: Ethernet1/3.2
        config_data:
          network_os:
            policy:
              admin_state: true
              vlan_id: 2
              ip: 192.168.50.50
              prefix: 24
    config_actions:
      deploy: false
    state: merged

- name: Gather all managed subinterfaces in the fabric
  cisco.nd.nd_interface_subinterface_managed:
    fabric_name: my_fabric
    state: gathered
  register: gathered_managed_subinterfaces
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
  - The existing configuration of the targeted interfaces before the module ran, structured the same as the O(config) parameter.
  - An empty list when no matching interface configuration existed.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/3.2
    config_data:
      network_os:
        policy:
          admin_state: true
          vlan_id: 2
          vrf_interface: VRF1
          ip: 192.168.50.50
          prefix: 24
after:
  description:
  - The configuration of the targeted interfaces after the module ran, structured the same as the O(config) parameter.
  - In check mode, the configuration that would result had the module run outside of check mode.
  returned: always
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/3.2
    config_data:
      network_os:
        policy:
          admin_state: true
          vlan_id: 2
          vrf_interface: VRF1
          ip: 192.168.50.60
          prefix: 24
diff:
  description: The per-interface difference between C(before) and C(after).
  returned: when O(state) is not V(gathered)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/3.2
    config_data:
      network_os:
        policy:
          ip: 192.168.50.60
proposed:
  description: The configuration the module proposed to apply, before reconciliation with the controller.
  returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.1
    interface_name: Ethernet1/3.2
    config_data:
      network_os:
        policy:
          ip: 192.168.50.60
gathered:
  description:
  - Managed subinterfaces discovered from Nexus Dashboard.
  - Returned in reusable Ansible configuration format.
  returned: when O(state) is V(gathered)
  type: list
  elements: dict
  sample:
  - switch_ip: 192.168.1.3
    interface_name: Ethernet1/8.101
    config_data:
      network_os:
        policy:
          admin_state: true
          vlan_id: 101
          vrf_interface: default
          ip: 192.0.2.1
          prefix: 30
          mtu: 9216
logs:
  description: Internal diagnostic log messages collected during the run.
  returned: when O(output_level) is V(debug)
  type: list
  elements: str
  sample:
  - "Querying existing subinterface configuration"
msg:
  description: A human-readable error message, present only when the module fails.
  returned: on failure
  type: str
  sample: "Configuration error: ..."
"""

import logging

from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.subinterface_managed_interface import SubinterfaceManagedInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.module_failure import fail_from_exception
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import config_actions_spec, nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.subinterface_managed_interface import SubinterfaceManagedInterfaceOrchestrator


def main():
    """
    # Summary

    Entry point for the `nd_interface_subinterface_managed` Ansible module. Initializes the `NDStateMachine` with
    `SubinterfaceManagedInterfaceOrchestrator` and executes the requested state operation.

    ## Raises

    None (catches all exceptions and calls `module.fail_json`).
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(SubinterfaceManagedInterfaceModel.get_argument_spec())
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
    module_log = logging.getLogger("nd.nd_interface_subinterface_managed")
    config_items = module.params.get("config") or []
    module_log.debug(
        "config items=%d switches=%d",
        len(config_items),
        len({item.get("switch_ip") for item in config_items}),
    )

    if module.params["state"] == "gathered" and config_items:
        module.fail_json(
            msg=("config is not supported when state is gathered because this module " "currently supports gather-all only; omit config or use an empty list.")
        )

    nd_state_machine = None

    try:
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=SubinterfaceManagedInterfaceOrchestrator,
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
