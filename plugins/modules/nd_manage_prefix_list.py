# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = r"""
---
module: nd_manage_prefix_list
version_added: "2.0.0"
short_description: Manage IPv4 and IPv6 prefix lists on Cisco Nexus Dashboard fabrics
description:
- Manage IPv4 and IPv6 routing-policy prefix lists on a Cisco Nexus Dashboard (ND) fabric.
- Both address families are handled by this single module; set O(config.ip_version)
  to C(ipv4) or C(ipv6) for each prefix list.
- Prefix lists are created and deleted in bulk via dedicated API endpoints.
- Prefix lists with the same name but different O(config.ip_version) values are treated
  as distinct resources.
author:
- Gaspard Micol (@gmicol)
options:
  fabric_name:
    description:
    - The name of the fabric that owns the prefix lists.
    type: str
    required: true
  cluster_name:
    description:
    - The name of the Nexus Dashboard cluster where the prefix-list operation is executed.
    - Use this option for multi-cluster deployments where the target fabric is managed by a specific cluster.
    type: str
  config:
    description:
    - The list of prefix lists to configure.
    - Required for O(state=merged), O(state=replaced), O(state=overridden), and O(state=deleted).
    - Optional for O(state=gathered), where it may be omitted to gather all prefix lists.
    type: list
    elements: dict
    required: false
    suboptions:
      ip_version:
        description:
        - The IP address family of the prefix list.
        - Use C(ipv4) for IPv4 prefix lists and C(ipv6) for IPv6 prefix lists.
        - No default is applied because the address family is part of the resource identity.
        - A prefix list named C(PL-1) with C(ip_version=ipv4) and another with
          C(ip_version=ipv6) are treated as independent resources.
        - Optional filter for O(state=gathered).
        type: str
        required: false
        choices: [ ipv4, ipv6 ]
        aliases: [ ipVersion ]
      name:
        description:
        - The name of the prefix list.
        - Allowed characters are C([a-zA-Z0-9~_-]).
        - Maximum length is 115 characters (63 for the default tenant).
        - When O(config.tenant_name) is set, the combined C(tenant_name~name)
          value must not exceed 115 characters.
        - Optional filter for O(state=gathered).
        - For O(state=gathered), a bare name can match resources with that name across tenants.
          Set O(config.tenant_name), or use C(tenant~name), to select a tenant-specific resource.
        type: str
        required: false
      description:
        description:
        - A human-readable description of the prefix list.
        - Maximum length is 90 characters.
        type: str
      tenant_name:
        description:
        - The tenant that owns this prefix list.
        - For O(state=merged), O(state=replaced), O(state=overridden), and
          O(state=deleted), omitting this option uses the default tenant.
        - For O(state=gathered), omitting this option matches resources in any tenant.
        - For O(state=gathered), numeric tenant names are converted to strings before comparing O(config.tenant_name) and its alias.
        - Prefix lists with the same O(config.ip_version) and O(config.name) but different
          O(config.tenant_name) values are treated as independent resources.
        - Allowed characters are C([A-Za-z0-9_-]).
        - Optional filter for O(state=gathered).
        - Use with O(config.name) to restrict gathered results to a specific tenant.
        type: str
        aliases: [ tenantName ]
      entries:
        description:
        - The list of prefix list entries.
        - Each entry defines a permit/deny action for a specific IP prefix.
        - This list is authoritative whenever a prefix list is created or updated.
          Existing entries that are not present in this list are removed, including
          with O(state=merged). Restate every entry that should remain configured.
        - Required for O(state=merged), O(state=replaced), and O(state=overridden).
        - Optional for O(state=deleted), where identifier-only items
          (O(config.ip_version) + O(config.name)) are accepted.
        type: list
        elements: dict
        required: false
        suboptions:
          sequence_number:
            description:
            - The sequence number of this entry (1-4294967294).
            - Entries are evaluated in ascending sequence order.
            - Values must be unique within each prefix list.
            type: int
            required: true
            aliases: [ sequenceNumber ]
          action:
            description:
            - The action to take when the prefix matches.
            - It defaults to C(permit) when unset during creation.
            type: str
            choices: [ permit, deny ]
          prefix:
            description:
            - The IP prefix in CIDR notation.
            - Host bits are normalized to the containing network for idempotency.
              For example, C(10.1.1.5/24) is treated as C(10.1.1.0/24) and a
              bare host address is treated as a host route.
            - Must be an IPv4 CIDR (e.g. C(10.0.0.0/8)) when
              O(config.ip_version=ipv4).
            - Must be an IPv6 CIDR (e.g. C(2001:db8::/32)) when
              O(config.ip_version=ipv6).
            type: str
            required: true
          exact_length:
            description:
            - Exact prefix-length to match.
            - Range 1-32 for IPv4, 1-128 for IPv6.
            - Cannot be combined with O(config.entries.min_prefix_length) or
              O(config.entries.max_prefix_length) in the same entry.
            type: int
            aliases: [ exactLength ]
          min_prefix_length:
            description:
            - Minimum prefix-length to match (inclusive).
            - Range 1-32 for IPv4, 1-128 for IPv6.
            - Must be less than or equal to O(config.entries.max_prefix_length) when both are set.
            type: int
            aliases: [ minLength ]
          max_prefix_length:
            description:
            - Maximum prefix-length to match (inclusive).
            - Range 1-32 for IPv4, 1-128 for IPv6.
            - Must be greater than or equal to O(config.entries.min_prefix_length) when both are set.
            type: int
            aliases: [ maxLength ]
          mask:
            description:
            - Optional explicit match mask.
            - For IPv4, use dotted-decimal format (e.g. C(255.255.255.0)).
            - For IPv6, use IPv6 address format (e.g. C(ffff:ffff::)).
            - This value is sent to the API as a separate explicit match mask and is not deduced from O(config.entries.prefix).
            - Must be a valid IPv4 address when O(config.ip_version=ipv4).
            - Must be a valid IPv6 address when O(config.ip_version=ipv6).
            type: str
  state:
    description:
    - The desired state of the prefix list resources on Cisco Nexus Dashboard.
    - Use O(state=merged) to create new prefix lists and update existing ones
      as defined in the configuration.
      Prefix lists on ND that are not specified in the configuration are left unchanged.
      For prefix lists that are specified, O(config.entries) replaces the full
      entry list; entries omitted from O(config.entries) are removed.
    - Use O(state=replaced) to replace the prefix lists specified in the configuration.
    - Use O(state=overridden) to enforce the configuration as the single source of truth.
      All prefix lists (both IPv4 and IPv6) on ND not present in the configuration
      will be deleted. Use with caution.
    - Use O(state=deleted) to remove the prefix lists specified in the configuration.
    - Use O(state=gathered) to read prefix list configurations from Nexus Dashboard without making changes.
      Omit O(config) to gather all prefix lists, or provide O(config) to return matching prefix lists.
      The result is returned under C(gathered) in a format that can be reused as O(config).
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
- cisco.nd.verification
notes:
- This module is only supported on Nexus Dashboard having version 4.2.1 or higher.
- IPv4 and IPv6 prefix lists are created and deleted in bulk via separate API endpoints.
  A single task may contain a mix of IPv4 and IPv6 entries.
- Prefix and mask values are normalized locally for stable idempotency when Nexus Dashboard returns
  equivalent IPv6 values in compressed notation.
- Prefix normalization uses network semantics, so host bits in O(config.entries.prefix) are masked
  to the containing network before comparison and payload generation.
"""

EXAMPLES = r"""
- name: Create IPv4 and IPv6 prefix lists
  cisco.nd.nd_manage_prefix_list:
    fabric_name: my-fabric
    config:
      - ip_version: ipv4
        name: PL-IPV4-BORDERS
        description: Border router IPv4 prefixes
        entries:
          - sequence_number: 10
            action: permit
            prefix: 10.0.0.0/8
          - sequence_number: 20
            action: permit
            prefix: 172.16.0.0/12
            min_prefix_length: 24
            max_prefix_length: 32
          - sequence_number: 30
            action: deny
            prefix: 0.0.0.0/0
      - ip_version: ipv6
        name: PL-IPV6-DATACENTER
        description: Datacenter IPv6 prefixes
        entries:
          - sequence_number: 10
            action: permit
            prefix: 2001:db8::/32
            exact_length: 48
          - sequence_number: 20
            action: deny
            prefix: ::/0
    state: merged

- name: Update an IPv4 prefix list
  cisco.nd.nd_manage_prefix_list:
    fabric_name: my-fabric
    config:
      - ip_version: ipv4
        name: PL-IPV4-BORDERS
        entries:
          - sequence_number: 10
            action: permit
            prefix: 192.168.0.0/16
            min_prefix_length: 24
    state: replaced

- name: Delete specific prefix lists
  cisco.nd.nd_manage_prefix_list:
    fabric_name: my-fabric
    config:
      - ip_version: ipv4
        name: PL-IPV4-BORDERS
      - ip_version: ipv6
        name: PL-IPV6-DATACENTER
    state: deleted

- name: Override -- enforce exact set of prefix lists (delete all others)
  cisco.nd.nd_manage_prefix_list:
    fabric_name: my-fabric
    config:
      - ip_version: ipv4
        name: PL-IPV4-FINAL
        entries:
          - sequence_number: 10
            action: permit
            prefix: 10.0.0.0/8
    state: overridden

- name: Gather an IPv4 prefix list for a specific tenant
  cisco.nd.nd_manage_prefix_list:
    fabric_name: my-fabric
    config:
      - ip_version: ipv4
        name: PL-IPV4-BORDERS
        tenant_name: tenant-a
    state: gathered
"""

RETURN = r"""
after_status:
  description: Origin of the final snapshot when verification runs.
  returned: when verification runs
  type: str
  sample: observed
verification_failed:
  description: Whether the final controller readback failed.
  returned: on readback failure
  type: bool
  sample: true
verification_error:
  description: Diagnostic from the failed controller readback.
  returned: on readback failure
  type: str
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
  - The existing prefix-list configuration before the module ran, structured the same as the O(config) parameter.
  - An empty list when no matching prefix-list configuration existed.
  returned: always
  type: list
  elements: dict
  sample:
  - ip_version: ipv4
    name: PL-IPV4-BORDERS
    description: Border router IPv4 prefixes
    entries:
    - sequence_number: 10
      action: permit
      prefix: 10.0.0.0/8
after:
  description:
  - The prefix-list configuration after the module ran, structured the same as the O(config) parameter.
  - In check mode, the configuration that would result had the module run outside of check mode.
  returned: always
  type: list
  elements: dict
  sample:
  - ip_version: ipv4
    name: PL-IPV4-BORDERS
    description: Updated border router IPv4 prefixes
    entries:
    - sequence_number: 10
      action: permit
      prefix: 10.0.0.0/8
    - sequence_number: 20
      action: deny
      prefix: 0.0.0.0/0
diff:
  description: The per-prefix-list difference between C(before) and C(after).
  returned: when O(state) is not V(gathered)
  type: list
  elements: dict
  sample:
  - ip_version: ipv4
    name: PL-IPV4-BORDERS
    description: Updated border router IPv4 prefixes
    entries:
    - sequence_number: 20
      action: deny
      prefix: 0.0.0.0/0
proposed:
  description: The configuration the module proposed to apply, before reconciliation with the controller.
  returned: when O(state) is not V(gathered) and O(output_level) is V(info) or V(debug)
  type: list
  elements: dict
  sample:
  - ip_version: ipv6
    tenant_name: tenant-a
    name: PL-IPV6-DATACENTER
    entries:
    - sequence_number: 10
      action: permit
      prefix: 2001:db8::/32
gathered:
  description:
  - Prefix lists matching the supplied O(config) filters.
  - Returned in reusable Ansible configuration format.
  returned: when O(state=gathered)
  type: list
  elements: dict
logs:
  description: Internal diagnostic log messages collected during the run.
  returned: when O(output_level) is V(debug)
  type: list
  elements: str
  sample:
  - "Querying existing prefix-list configuration"
msg:
  description: A human-readable error message, present only when the module fails.
  returned: on failure
  type: str
  sample: "Module execution failed: prefix-list validation failed"
"""

import logging

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import validate_gathered_module_aliases
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_prefix_list.manage_prefix_list import PrefixListModel
from ansible_collections.cisco.nd.plugins.module_utils.module_failure import fail_from_exception
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import verify_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_prefix_list import ManagePrefixListOrchestrator


def main():
    """
    # Summary

    Entry point for the `nd_manage_prefix_list` Ansible module.

    Builds the argument spec from `PrefixListModel.get_argument_spec()` (which contributes the
    top-level `fabric_name` option plus the `config` list of prefix lists) and hands control to
    `NDStateMachine`, passing the `ManagePrefixListOrchestrator` *class*. The state machine builds
    `RestSend` from the validated module params, so the orchestrator reads `fabric_name` from
    `rest_send.params` rather than a constructor argument.

    ## Raises

    None (catches all exceptions and calls `module.fail_json`).
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(PrefixListModel.get_argument_spec())
    argument_spec.update(verify_spec())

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
    validate_gathered_module_aliases(module, PrefixListModel.gathered_filter_aliases)
    require_pydantic(module)
    setup_logging(module)
    module_log = logging.getLogger("nd.nd_manage_prefix_list")

    nd_state_machine = None
    try:
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=ManagePrefixListOrchestrator,
        )

        module_log.debug("manage_state begin state=%s check_mode=%s", module.params.get("state"), module.check_mode)
        nd_state_machine.manage_state()
        module_log.debug("manage_state end")

        if (module.params.get("verify") or {}).get("enabled"):
            nd_state_machine.finalize_result()
        module.exit_json(**nd_state_machine.output.format())

    except Exception as e:  # pylint: disable=broad-except
        fail_from_exception(module, module_log, nd_state_machine, e)


if __name__ == "__main__":
    main()
