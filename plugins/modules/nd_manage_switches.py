#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

__copyright__ = "Copyright (c) 2026 Cisco and/or its affiliates."
__author__ = "Akshayanat C S"

DOCUMENTATION = """
---
module: nd_manage_switches
short_description: Manage switches in Cisco Nexus Dashboard (ND).
version_added: "1.0.0"
author: Akshayanat C S (@achengam)
description:
- Add, delete, and override switches in Cisco Nexus Dashboard.
- Supports normal discovery, POAP (bootstrap/preprovision), and RMA operations.
- Uses Pydantic model validation for switch configurations.
- Provides state-based operations with intelligent diff calculation.
- Check mode observes complete POAP candidate scope to forecast interrupted import recovery without polling or changes.
- Failures after an accepted switch mutation preserve the earlier change evidence; a mixed request is not automatically rolled back.
options:
    fabric:
        description:
        - Name of the target fabric for switch operations.
        type: str
        required: yes
    state:
        description:
        - The state of ND and switch(es) after module completion.
        - C(merged), C(replaced), and C(overridden) are supported for POAP and pre-provision operations.
        - C(merged) is the only state supported for RMA.
        - C(replaced) reconciles only the switches listed in C(config). Field differences
          trigger delete and re-add, but fabric switches not listed in C(config) are left
          untouched.
        - C(gathered) reads the current fabric inventory and returns it in the
          C(gathered) key in config format. No changes are made.
        type: str
        default: merged
        choices:
        - merged
        - replaced
        - overridden
        - deleted
        - gathered
    config_actions:
        description:
        - Controls save and deploy behavior after inventory is updated.
        type: dict
        suboptions:
            save:
                description:
                - Save/Recalculate the configuration of the fabric after inventory is updated.
                type: bool
                default: true
            deploy:
                description:
                - Deploy the pending configuration after inventory is updated.
                - When set to C(true), C(save) must also be C(true).
                type: bool
                default: true
            type:
                description:
                - Scope of the deploy operation.
                - C(switch) deploys only the switches affected in this run.
                - C(global) deploys all pending changes for the entire fabric.
                type: str
                default: switch
                choices:
                - switch
                - global
    bootstrap_wait:
        description:
        - Controls the wait for requested physical switches to appear in the POAP list.
        - The complete bootstrap and serial-swap batch is awaited before onboarding writes.
        - Pre-provision-only entries and check mode do not wait for physical switches.
        type: dict
        default: {}
        suboptions:
            timeout:
                description:
                - Maximum wait in seconds for all requested physical serial numbers.
                - Set to C(0) for a single lookup without polling.
                type: int
                default: 300
            interval:
                description:
                - Seconds between bootstrap-list queries. Must be greater than zero.
                type: int
                default: 5
    config:
        description:
        - List of switch configurations. Optional for state C(deleted).
        type: list
        elements: dict
        suboptions:
            seed_ip:
                description:
                - Seed IP address or DNS name of the switch to manage.
                type: str
                required: true
            auth_proto:
                description:
                - SNMP authentication protocol to use.
                - For POAP, pre-provision, serial-swap, and RMA operations,
                  this must be C(MD5).
                type: str
                default: MD5
                choices: ['MD5', 'SHA', 'MD5_DES', 'MD5_AES', 'SHA_DES', 'SHA_AES', 'SHA_AES_256', 'SHA_224',
                          'SHA_224_AES', 'SHA_224_AES_256', 'SHA_256', 'SHA_256_AES', 'SHA_256_AES_256',
                          'SHA_384', 'SHA_384_AES', 'SHA_384_AES_256', 'SHA_512', 'SHA_512_AES', 'SHA_512_AES_256']
            username:
                description:
                - Login username for the switch.
                - For POAP, pre-provision, serial-swap, and RMA operations,
                  this must be C(admin).
                type: str
            password:
                description:
                - Login password for the switch.
                type: str
            use_credential_for_write:
                description:
                - Request that ND use the discovery credential supplied by the selected
                  onboarding request for LAN access and configuration deployment.
                - Supported for normal discovery, POAP, pre-provision, and RMA operations.
                - Normal discovery and normal re-add requests use the top-level
                  C(username) and C(password). Direct POAP, pre-provision, and RMA
                  requests send their nested C(discovery_username) and
                  C(discovery_password) when that pair is provided. When it is
                  omitted, no separate nested discovery pair is sent.
                - A reachable POAP or pre-provision mismatch can require a normal
                  re-add. If its explicit nested discovery credential differs from
                  the top-level pair, the module fails before discovery or removal
                  because the normal re-add endpoint cannot honor the nested pair.
                - After normal add, POAP, and RMA processing, the module stores the
                  top-level credential through the switch-credential endpoint before
                  optional configuration save and deployment.
                - Serial-swap operations do not support this option. An explicit C(true)
                  value is rejected for a swap.
                type: bool
                default: false
            role:
                description:
                - Role to assign to the switch in the fabric.
                - When omitted, the controller applies its default role and role drift is not enforced.
                - Supported values depend on the target fabric type. See C(notes).
                type: str
                choices:
                - leaf
                - spine
                - border
                - border_spine
                - border_gateway
                - border_gateway_spine
                - super_spine
                - border_super_spine
                - border_gateway_super_spine
                - access
                - aggregation
                - edge_router
                - core_router
                - tor
            preserve_config:
                description:
                - Set to C(false) for greenfield deployment, C(true) for brownfield.
                - When omitted, defaults to C(true) for AI VXLAN iBGP, External,
                  and Inter-Fabric Connectivity fabrics. It defaults to C(false)
                  for Campus VXLAN, Data Center VXLAN iBGP/eBGP, AI VXLAN eBGP,
                  and AI Routed fabrics.
                - For normal imports and normal re-adds, C(false) makes ND remove
                  existing switch configuration except management configuration
                  immediately after import. POAP, pre-provision, serial-swap, and
                  RMA request payloads do not include this control.
                - Supported explicit values depend on the target fabric type. See
                  C(notes).
                type: bool
            platform_type:
                description:
                - Platform type of the switch.
                - When omitted for add operations, the module uses C(nx-os).
                - For a switch already in inventory, an explicit value must
                  match the platform reported by ND.
                - Supported values depend on the target fabric type. See C(notes).
                type: str
                choices:
                - nx-os
                - ios-xe
                - ios-xr
                - other
            poap:
                description:
                - Bootstrap POAP config for the switch.
                - C(serial_number) and C(hostname) are mandatory.
                - Model, version, and config data are sourced from the bootstrap API at runtime.
                - C(software_image) can be provided to select the software image used during POAP import.
                - The authored hostname and switch role take precedence over device-reported values.
                - If the role is omitted, the bootstrap API role is used when available.
                - To perform a B(swap) operation, provide both C(poap) and C(preprovision)
                  under the same switch config, including each block's required fields.
                - POAP and DHCP must be enabled in fabric before using.
                type: dict
                suboptions:
                    serial_number:
                        description:
                        - Serial number of the physical switch to Bootstrap.
                        - Required for bootstrap and swap operations.
                        type: str
                        required: true
                    hostname:
                        description:
                        - Hostname for the switch during bootstrap.
                        - Takes precedence over the hostname reported by the bootstrap API.
                        type: str
                        required: true
                    discovery_username:
                        description:
                        - Username for device discovery during POAP.
                        type: str
                    discovery_password:
                        description:
                        - Password for device discovery during POAP.
                        type: str
                    software_image:
                        description:
                        - Software image filename to use during POAP import.
                        - The image must already exist in ND and be compatible with the target switch.
                        - Selecting a different image can install it and reload the switch.
                          Selecting an older image can downgrade the switch software.
                        - When omitted, no C(softwareImage) override is sent.
                        - An omitted, unavailable, or invalid image might leave the imported switch
                          at the loader after reload. Recovery requires console access
                          to manually boot an existing image from bootflash.
                        type: str
            preprovision:
                description:
                - Pre-provision config for the switch.
                - All five fields are mandatory since the controller has no physical switch
                  to pull values from.
                - To perform a B(swap) operation, provide both C(poap) and C(preprovision)
                  under the same switch config. The pre-provision serial identifies the
                  existing placeholder; the POAP serial and hostname identify the physical switch.
                - All required fields must be supplied for both blocks when performing a swap.
                - POAP and DHCP must be enabled in fabric before using.
                type: dict
                suboptions:
                    serial_number:
                        description:
                        - Serial number of the switch to Pre-provision.
                        type: str
                        required: true
                    discovery_username:
                        description:
                        - Username for device discovery during pre-provision.
                        type: str
                    discovery_password:
                        description:
                        - Password for device discovery during pre-provision.
                        type: str
                    model:
                        description:
                        - Model of the switch to Pre-provision (e.g., N9K-C93180YC-EX).
                        type: str
                        required: true
                    version:
                        description:
                        - Software version of the switch to Pre-provision (e.g., 10.3(1)).
                        type: str
                        required: true
                    hostname:
                        description:
                        - Hostname for the switch during pre-provision.
                        type: str
                        required: true
                    config_data:
                        description:
                        - Basic configuration data for the switch during Pre-provision.
                        - C(models) and C(gateway) are mandatory.
                        - C(models) is a list of module models in the switch.
                        - C(gateway) is the gateway IP with mask for the switch.
                        type: dict
                        required: true
                        suboptions:
                            models:
                                description:
                                - List of module models in the switch (e.g., [N9K-X9364v, N9K-vSUP]).
                                type: list
                                elements: str
                                required: true
                            gateway:
                                description:
                                - Gateway IP with subnet mask (e.g., 192.168.0.1/24).
                                type: str
                                required: true
                            breakout:
                                description:
                                - NX-OS interface breakout commands to apply during bootstrap.
                                - Multiple commands are separated by newlines.
                                type: str
            rma:
                description:
                - RMA an existing switch with a new one.
                - The switch being replaced is identified by C(seed_ip).
                - The existing switch must be configured, deployed in maintenance mode,
                  and then shutdown (unreachable state) before initiating RMA.
                type: list
                elements: dict
                suboptions:
                    new_serial_number:
                        description:
                        - Serial number of the replacement switch in the POAP/bootstrap loop.
                        type: str
                        required: true
                    discovery_username:
                        description:
                        - Username for device discovery during RMA bootstrap.
                        type: str
                    discovery_password:
                        description:
                        - Password for device discovery during RMA bootstrap.
                        type: str

extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- POAP operations require POAP and DHCP to be enabled in fabric settings.
- RMA operations require the old switch to be in a replaceable state.
- Idempotence for B(Bootstrap) - A bootstrap entry is considered idempotent when
  the C(seed_ip) already exists in the fabric inventory B(and) the C(serial_number)
  in the POAP config matches the serial number recorded for that IP in inventory.
  Both conditions must be true; a matching IP with a different serial is not
  treated as idempotent and will attempt the bootstrap again.
- Idempotence for B(Pre-provision) - A pre-provision entry is considered idempotent
  when its IP, placeholder serial, authored role, model, version, and hostname
  match the fabric inventory.
- Idempotence for B(Swap) - An already manageable physical serial at the requested
  management IP and role is preserved without repeating the swap or bootstrap.
  A physical switch that is offline is also preserved unless ND reports its serial
  in the active bootstrap list. An interrupted import can then resume without
  repeating the serial replacement.
- Authored role changes on already imported POAP switches are applied in place;
  they do not restart bootstrap or remove the switch from inventory.
- Gateway, module-list, and breakout settings are supplied when the placeholder
  is created. They are not reconciled on an existing matching placeholder, which
  remains idempotent even when it is absent from the active bootstrap list.
  Explicitly remove and recreate the placeholder to apply changes to those settings.
- Idempotence for B(normal discovery) - A switch is considered idempotent when
  its C(seed_ip) already exists in the fabric inventory with no configuration
  drift. If C(role) is omitted, role drift is ignored and the controller
  default applies on add.
- The module validates switch platform, provided C(role), and C(preserve_config)
  against the resolved fabric type for configurations that require discovery or
  write operations. Existing idempotent switches are not rejected only because
  onboarding-only options were omitted.
- Existing SONiC and APIC inventory entries are available through O(state=gathered)
  but are read-only. The module rejects role changes, replacement, targeted
  deletion, and override cleanup for those entries before issuing a removal.
- Supported fabric families are Data Center VXLAN iBGP/eBGP, AI VXLAN
  iBGP/eBGP, AI Routed, Campus VXLAN, and External and Inter-Fabric
  Connectivity.
- Data Center VXLAN iBGP/eBGP supports NX-OS switches.
- AI VXLAN iBGP/eBGP and AI Routed support NX-OS switches.
- Campus VXLAN supports NX-OS and IOS-XE switches.
- External and Inter-Fabric Connectivity supports NX-OS, IOS-XE, IOS-XR, and
  other platform switches.
- C(preserve_config) must be C(false) for Campus VXLAN, Data Center VXLAN
  eBGP, AI VXLAN eBGP, and AI Routed fabrics.
- C(preserve_config) must be C(true) for External and Inter-Fabric Connectivity
  fabrics.
- C(preserve_config) can be C(true) or C(false) for Data Center VXLAN iBGP and
  AI VXLAN iBGP fabrics.
- When C(preserve_config) is omitted, the module derives C(false) for Campus,
  Data Center VXLAN iBGP/eBGP, AI VXLAN eBGP, and AI Routed fabrics. It derives
  C(true) for AI VXLAN iBGP and External and Inter-Fabric Connectivity fabrics.
- Data Center VXLAN iBGP greenfield onboarding with C(preserve_config=false)
  supports C(leaf), C(spine), C(border), C(border_spine), C(border_gateway),
  C(border_gateway_spine), C(super_spine), C(border_super_spine),
  C(border_gateway_super_spine), and C(tor). Brownfield onboarding with
  C(preserve_config=true) rejects all three Super Spine roles. Brownfield ToR
  onboarding is supported only as an incremental import into an existing
  Data Center VXLAN iBGP fabric.
- AI VXLAN eBGP and AI VXLAN iBGP greenfield onboarding with
  C(preserve_config=false) support C(leaf), C(spine), C(border),
  C(border_gateway), C(border_gateway_spine), C(super_spine),
  C(border_super_spine), C(border_gateway_super_spine), and C(tor) roles.
- AI VXLAN iBGP brownfield onboarding with C(preserve_config=true) supports
  C(leaf), C(spine), C(border), C(border_spine), C(border_gateway), and
  C(border_gateway_spine). It rejects C(tor) and all three Super Spine roles.
- AI Routed supports C(leaf), C(spine), C(border), C(super_spine), and
  C(border_super_spine) roles.
- Campus VXLAN supports C(leaf), C(spine), and C(border) roles for IOS-XE switches
  on ND 4.2.1 and 4.3.1. ND 4.3.1 also supports C(border_spine) for IOS-XE.
- Catalyst 9000 switches added through in-band PnP cannot use C(border_spine).
  The module cannot determine a switch's prior onboarding method from its
  switch configuration; use C(leaf) or C(border) for in-band PnP switches.
- Campus VXLAN supports C(border_gateway), C(border_gateway_spine), and
  C(border_gateway_super_spine) roles for NX-OS switches.
- Validation failures include the exact supported platform, provided C(role),
  and C(preserve_config) values for the target fabric type.
"""

EXAMPLES = """
- name: Add a switch to fabric
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.201
        username: admin
        password: "{{ switch_password }}"
        role: leaf
        preserve_config: false
        use_credential_for_write: true
    state: merged

- name: Add multiple switches
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.201
        username: admin
        password: "{{ switch_password }}"
        role: leaf
        preserve_config: false
      - seed_ip: 192.168.10.202
        username: admin
        password: "{{ switch_password }}"
        role: spine
        preserve_config: false
    state: merged

- name: Preprovision a switch via POAP
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.1
        username: admin
        password: "{{ switch_password }}"
        role: spine
        use_credential_for_write: true
        preprovision:
          serial_number: SAL1234ABCD
          model: N9K-C93180YC-EX
          version: "10.3(1)"
          hostname: leaf-preprov
          discovery_username: root
          discovery_password: "{{ discovery_password }}"
          config_data:
            models:
              - N9K-C93180YC-EX
            gateway: 192.168.10.1/24
    state: merged

# Upload a compatible image to ND before running this task.
# Selecting a different image can install it and reload the switch; an older image can downgrade the switch software.
# An omitted, unavailable, or invalid image might leave the switch at the loader after reload.
# Have console access to manually boot an existing bootflash image if recovery is needed.
- name: Bootstrap a switch via POAP
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.1
        username: admin
        password: "{{ switch_password }}"
        role: leaf
        poap:
          serial_number: SAL5678EFGH
          hostname: leaf-bootstrap
          discovery_username: root
          discovery_password: "{{ discovery_password }}"
          software_image: nxos64-cs.10.6.4.M.bin
    state: merged

- name: Swap serial number on a pre-provisioned switch (POAP swap)
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.1
        username: admin
        password: "{{ switch_password }}"
        poap:
          serial_number: SAL5678EFGH
        preprovision:
          serial_number: SAL1234ABCD
    state: merged

- name: RMA - Replace a switch
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.1
        username: admin
        password: "{{ switch_password }}"
        rma:
          - new_serial_number: SAL9999ZZZZ
            discovery_username: root
            discovery_password: "{{ discovery_password }}"
    state: merged

- name: Remove switches from fabric
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    config:
      - seed_ip: 192.168.10.201
      - seed_ip: 192.168.10.202
    state: deleted

- name: Gather all switches from fabric
  cisco.nd.nd_manage_switches:
    fabric: my-fabric
    state: gathered
  register: result
"""

RETURN = r"""
changed:
  description: Whether the module changed switch inventory, credentials, role, save, or deploy state.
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
    - Switch inventory present in the fabric before the operation.
    - Structured in the same user-facing form as O(config) where possible.
  returned: always
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
      platform_type: nx-os
after:
  description:
    - Switch inventory present in the fabric after the operation.
    - In check mode, the inventory that would result had the module run outside check mode.
  returned: always
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
      platform_type: nx-os
diff:
  description: Switch inventory changes calculated by the module.
  returned: when O(state) is not V(gathered)
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
      _action: added
proposed:
  description: Switch configuration proposed by the module before reconciliation with the controller.
  returned: when O(output_level) is V(info) or V(debug)
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
      platform_type: nx-os
gathered:
  description: Switch inventory returned by the controller in user-facing config format.
  returned: when O(state) is V(gathered)
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
      platform_type: nx-os
msg:
  description: Human-readable status or failure message.
  returned: on failure and on selected no-op paths
  type: str
  sample: "No switches to merge - fabric already matches desired config"
api_paths:
  description: REST API paths called by the module.
  returned: with verbosity C(-vv) or C(output_level=debug)
  type: list
  elements: str
  sample:
    - /api/v1/manage/fabrics/fab1/switches
api_verbs:
  description: REST API verbs called by the module.
  returned: with verbosity C(-vv) or C(output_level=debug)
  type: list
  elements: str
  sample:
    - POST
api_payload:
  description: REST request payloads sent to ND, with passwords redacted.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - switches:
        - switchRole: leaf
      preserveConfig: false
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
  description: Per-REST-call diff data recorded by the result infrastructure, with passwords redacted.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - seed_ip: 192.0.2.10
      role: leaf
api_metadata:
  description: Per-REST-call metadata recorded by the result infrastructure.
  returned: with verbosity C(-vvv) or C(output_level=debug)
  type: list
  elements: dict
  sample:
    - action: discover
      state: merged
accepted_operations:
  description:
  - Nonsecret summaries of registered successful changes preserved when a later switch operation or bootstrap candidate wait fails.
  - Contains at most 100 entries. This records accepted operations, not verified final controller state or rollback.
  returned: on failure after one or more registered switch mutations were accepted
  type: list
  elements: dict
  sample:
    - action: update_role
      sequence_number: 1
      changed: true
accepted_operations_truncated:
  description: Whether additional accepted-operation summaries exceed the 100-entry diagnostic bound.
  returned: with C(accepted_operations)
  type: bool
  sample: false
bootstrap_wait_failure:
  description:
  - Fabric, timeout and missing physical serials from an expired candidate wait.
  - A failed candidate observation reports C(reason=observation_failed) and C(requested_serials), without claiming that those serials are absent.
  returned: on bootstrap candidate wait timeout or observation failure
  type: dict
  sample:
    fabric_name: FAB1
    timeout: 0
    missing_serials:
      - REAL1
"""

import logging

from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule as AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    require_pydantic,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.log import Log
from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import mask_log_fields
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.parser import (
    parse_config_actions,
)
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import (
    SWITCH_CONFIG_ACTIONS,
)
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.raw_args import (
    get_raw_module_args,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.config_models import (
    SwitchConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources import (
    BootstrapWaitError,
    NDSwitchResourceModule,
    build_switch_failure_result,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_v2 import (
    NDModule,
    NDModuleError,
    nd_argument_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results


def _fail_bootstrap_wait(module, results, error):
    """Retain accepted results at the real Ansible termination boundary."""
    final = build_switch_failure_result(results)
    final.update(
        bootstrap_wait_failure=error.to_dict(),
    )
    module.fail_json(msg=str(error), **final)


def main():
    """Main entry point for the nd_manage_switches module."""

    # Build argument spec
    argument_spec = nd_argument_spec()
    argument_spec.update(SwitchConfigModel.get_argument_spec())

    # Create Ansible module
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=[
            ("state", "merged", ["config"]),
            ("state", "replaced", ["config"]),
        ],
    )

    require_pydantic(module)

    try:
        config_actions = parse_config_actions(
            params=module.params,
            raw_args=get_raw_module_args(),
            policy=SWITCH_CONFIG_ACTIONS,
            state=module.params.get("state"),
        )
    except ValueError as error:
        module.fail_json(msg=str(error))

    bootstrap_wait = module.params.get("bootstrap_wait") or {}
    bootstrap_timeout = bootstrap_wait.get("timeout", 300)
    bootstrap_interval = bootstrap_wait.get("interval", 5)
    if not isinstance(bootstrap_timeout, int) or bootstrap_timeout < 0:
        module.fail_json(msg="'bootstrap_wait.timeout' must be greater than or equal to zero")
    if not isinstance(bootstrap_interval, int) or bootstrap_interval <= 0:
        module.fail_json(msg="'bootstrap_wait.interval' must be greater than zero")

    # Initialize logging
    try:
        log_config = Log()
        log_config.commit()
        # Create logger instance for this module
        log = logging.getLogger("nd.nd_manage_switches")
    except ValueError as error:
        module.fail_json(msg=str(error))

    # Get parameters
    output_level = module.params.get("output_level")

    # Initialize Results - this collects all operation results
    results = Results()
    results.check_mode = module.check_mode
    results.action = "manage_switches"

    try:
        # Initialize NDModule (uses RestSend infrastructure internally)
        nd = NDModule(module)

        # Create NDSwitchResourceModule
        sw_module = NDSwitchResourceModule(nd=nd, results=results, logger=log, config_actions=config_actions)

        # Manage state for merged, overridden, deleted
        sw_module.manage_state()

        # Exit with results
        log.info("State management completed successfully. Changed: %s", results.changed)
        sw_module.exit_json()

    except BootstrapWaitError as error:
        log.error("Bootstrap candidate wait failed: %s", mask_log_fields(str(error), module.params, error.to_dict()))
        _fail_bootstrap_wait(module, results, error)

    except NDModuleError as error:
        # NDModule-specific errors (API failures, authentication issues, etc.)
        log.error("NDModule error: %s", mask_log_fields(error.msg, module.params, error.response_payload))

        # Try to get response from RestSend if available
        try:
            results.response_current = nd.rest_send.response_current
            results.result_current = nd.rest_send.result_current
        except (AttributeError, ValueError):
            # Fallback if RestSend wasn't initialized or no response available
            results.response_current = {
                "RETURN_CODE": error.status if error.status else -1,
                "MESSAGE": error.msg,
                "DATA": error.response_payload if error.response_payload else {},
            }
            results.result_current = {
                "success": False,
                "found": False,
            }

        results.diff_current = {}
        results.register_api_call()
        results.build_final_result()

        # Add error details if debug output is requested
        if output_level == "debug":
            results.final_result["error_details"] = error.to_dict()

        log.error("Module failed: %s", mask_log_fields(results.final_result, module.params))
        module.fail_json(msg=error.msg, **results.final_result)

    except Exception as error:
        # Unexpected errors
        log.error("Unexpected error during module execution: %s", mask_log_fields(str(error), module.params))
        log.error("Error type: %s", error.__class__.__name__)

        # Build failed result
        results.response_current = {
            "RETURN_CODE": -1,
            "MESSAGE": f"Unexpected error: {str(error)}",
            "DATA": {},
        }
        results.result_current = {
            "success": False,
            "found": False,
        }
        results.diff_current = {}
        results.register_api_call()
        results.build_final_result()

        if output_level == "debug":
            import traceback

            results.final_result["traceback"] = traceback.format_exc()

        module.fail_json(msg=str(error), **results.final_result)


if __name__ == "__main__":
    main()
