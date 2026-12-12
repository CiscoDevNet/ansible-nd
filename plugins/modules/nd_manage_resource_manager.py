# Copyright: (c) 2026, Jeet Ram (@jeeram) <jeeram@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

DOCUMENTATION = """
---
module: nd_manage_resource_manager
short_description: Manage resources in Cisco Nexus Dashboard (ND).
version_added: "2.0.0"
author: Jeet Ram (@jeeram) <jeeram@cisco.com>
description:
  - Create, delete, and gather resources in Cisco Nexus Dashboard using smart endpoints and pydantic models.
  - Supports all resource pool types (ID, IP, SUBNET) and scope types (fabric, device, device_interface, device_pair, link).
  - Provides idempotent merged and deleted states.
options:
  fabric_name:
    description:
      - Name of the target fabric for resource manager operations.
    type: str
    required: true
  state:
    description:
      - The required state of the configuration after module completion.
      - C(merged) creates resources that do not exist and updates those whose value has changed.
        Resources not present in C(config) are left untouched.
      - C(deleted) removes resources that are listed in C(config) from the fabric.
      - C(gathered) reads the current fabric resources and returns them in C(gathered) key
        in config format. No changes are made.
    type: str
    required: false
    choices:
      - merged
      - deleted
      - gathered
    default: merged
  config:
    description:
      - A list of dictionaries containing resource configurations.
      - "For C(state=merged): Required fields per item are C(entity_name), C(pool_type), C(pool_name), and C(scope_type).
        C(resource) is required when C(is_pre_allocated) is omitted or C(true). Additional required field C(switches)
        when C(scope_type) is not C(fabric). Optional fields C(is_pre_allocated), C(vrf_name)."
      - "For C(state=deleted): Required fields per item are C(entity_name), C(pool_type), C(pool_name), C(scope_type).
        Additional required field C(switches) when C(scope_type) is not C(fabric). Optional fields C(is_pre_allocated), C(vrf_name)."
      - "For C(state=gathered): C(config) may be omitted entirely to retrieve all resources, or provided with optional filter fields.
        Each config item can include any combination of C(entity_name), C(pool_name), C(switches), C(resource), C(scope_type), C(pool_type).
        Filter fields act as match criteria; only those provided are used to select resources. Each provided item must contain at least one
        supported filter property with a non-null value. Null-valued properties are ignored because Ansible represents omitted suboptions as
        null after argument validation. Active unsupported properties cause the module to fail before resources are queried. An explicit empty
        list has the same gather-all behavior as omitting C(config)."
    type: list
    elements: dict
    suboptions:
      entity_name:
        description:
          - A unique name which identifies the entity to which the resource is allocated.
          - The format depends on scope_type.
          - "fabric / device: free-form string, e.g. 'l3_vni_fabric'."
          - "device_pair: two tildes required, e.g. 'SER1~SER2~label'."
          - "device_interface: use one tilde for an ordinary interface, e.g. 'SER~Ethernet1/13'."
          - "For a shared vPC VTEP loopback, use two chassis serials and the loopback name, e.g. 'SER1~SER2~loopback1'.
            Use C(pool_type=IP), the matching loopback IP pool, and a single switch selector for the first chassis."
          - "link: three tildes required, e.g. 'SER1~Eth1/3~SER2~Eth1/3'."
          - Required for C(state=merged) and C(state=deleted).
          - Optional filter for C(state=gathered).
        type: str
        required: false
      pool_type:
        description:
          - Type of resource pool.
          - Required for C(state=merged) and C(state=deleted).
          - Optional filter for C(state=gathered).
        type: str
        choices:
          - ID
          - IP
          - SUBNET
        required: false
      pool_name:
        description:
          - Name of the resource pool from which the resource is allocated.
          - Required for C(state=merged) and C(state=deleted).
          - Optional filter for C(state=gathered).
        type: str
        required: false
      scope_type:
        description:
          - Scope of resource allocation.
          - Required for C(state=merged) and C(state=deleted).
          - Optional filter for C(state=gathered).
        type: str
        choices:
          - fabric
          - device
          - device_interface
          - device_pair
          - link
        required: false
      resource:
        description:
          - Value of the resource being allocated.
          - The value will be an integer if C(pool_type=ID).
          - The value will be an IPv4 or IPv6 address if C(pool_type=IP).
          - The value will be an IPv4 or IPv6 address with a net mask if C(pool_type=SUBNET).
          - Required for C(state=merged) when C(is_pre_allocated) is omitted or C(true).
          - Omit when C(is_pre_allocated=false) to let ND auto-allocate the resource value.
          - Optional filter for C(state=gathered).
        type: str
        required: false
      switches:
        description:
          - Switch management IP addresses or switch IDs/serial numbers of the switch to which the
            allocated resource is assigned.
          - Required for C(state=merged) and C(state=deleted) when C(scope_type) is not C(fabric).
          - Optional filter for C(state=gathered).
        type: list
        elements: str
        required: false
      is_pre_allocated:
        description:
          - Whether the resource value is explicitly pre-allocated.
          - When omitted, the module preserves legacy behavior and sends C(true).
          - When set to C(false), ND auto-allocates the resource value and C(resource) may be omitted.
          - Optional for C(state=merged) and C(state=deleted).
          - Not supported as a filter for C(state=gathered).
        type: bool
        required: false
      vrf_name:
        description:
          - Virtual Routing and Forwarding (VRF) name for the resource.
          - Applicable when the resource is scoped to a device or link using a specific VRF context.
          - Optional for C(state=merged) and C(state=deleted).
          - Not supported as a filter for C(state=gathered).
        type: str
        required: false
extends_documentation_fragment:
  - cisco.nd.modules
notes:
  - Requires Nexus Dashboard 3.x or higher with the ND Manage API (v1).
  - Idempotence checking compares the existing resource value to the desired value.
  - The peer order does not matter when matching an existing shared vPC VTEP reservation for C(state=merged) or C(state=deleted).
    The module keeps the owner already recorded by Nexus Dashboard.
  - For a new shared vPC VTEP reservation, provide an explicit IP address. Changing the value or preallocation flag of an existing shared reservation is unsupported.
  - For C(state=gathered), partial filter entries are supported (e.g., just C(entity_name) or just C(switches)) to retrieve specific subsets of resources.
  - Data Center and AI Data Center VXLAN fabrics use the link subnet as the pool name for numbered link endpoint IP reservations.
  - On AI Data Center VXLAN fabrics, the named pools supported by this module are the routing and VTEP loopback pools, the anycast RP pool, and C(SUBNET).
"""

EXAMPLES = """
# Entity name format
# ==================
#
# The format of the entity name depends on the scope_type of the resource being allocated.

# Scope Type                Entity Name
# =====================================
# Fabric                    Eg: My_Network_30000
# Device                    Eg: loopback0
# Device Pair               Eg: 9H1Q6YOL08G~9B4ZC3JGND5~vPC1
# Device Interface          Eg: 9H1Q6YOL08G~Ethernet1/13
# Link                      Eg: 9H1Q6YOL08G~Ethernet1/3~9B4ZC3JGND5~Ethernet1/3

# where 9H1Q6YOL08G and 9B4ZC3JGND5 are switch serial numbers

# This module supports the following states:

# Merged:
#   Resources defined in the playbook will be merged into the target fabric.
#     - If the resource does not exist it will be added.
#     - If the resource exists but properties managed by the playbook are different
#       they will be updated if possible.
#     - Resources that are not specified in the playbook will be untouched.
#
# Deleted:
#   Resources defined in the playbook will be deleted.
#
# Gathered:
#   Returns the current ND state for the resources listed in the playbook.

# CREATING RESOURCES
# ==================
- name: Create Resources
  cisco.nd.nd_manage_resource_manager:
    state: merged                               # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - entity_name: "l3_vni_fabric"            # A unique name to identify the resource
        pool_type: "ID"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "L3_VNI"                     # Based on the 'poolType', select appropriate name
        scope_type: "fabric"                    # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        resource: "101"                         # The value of the resource being created

      - entity_name: "9H1Q6YOL08G~9B4ZC3JGND5"  # A unique name to identify the resource
        pool_type: "ID"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "VPC_ID"                     # Based on the 'poolType', select appropriate name
        scope_type: "device_pair"               # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is to be attached
          - 192.168.10.150
          - 192.168.10.151
        resource: "500"                         # The value of the resource being created

      - entity_name: "mmudigon-2"               # A unique name to identify the resource
        pool_type: "IP"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "LOOPBACK0_IP_POOL"          # Based on the 'poolType', select appropriate name
        scope_type: "fabric"                    # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        resource: "110.1.1.1"                   # The value of the resource being created

      - entity_name: "9H1Q6YOL08G~Ethernet1/10" # A unique name to identify the resource
        pool_type: "IP"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "LOOPBACK1_IP_POOL"          # Based on the 'poolType', select appropriate name
        scope_type: "device_interface"          # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is to be attached
          - 192.168.10.150
        resource: "fe:80::04"                   # The value of the resource being created

      - entity_name: "9H1Q6YOL08G~Ethernet1/3~9B4ZC3JGND5~Ethernet1/3"  # A unique name to identify the resource
        pool_type: "SUBNET"                     # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "SUBNET"                     # Based on the 'poolType', select appropriate name
        scope_type: "link"                      # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is to be attached
          - 192.168.10.150
        resource: "fe:80:05::05/64"

- name: Reserve a shared vPC VTEP IP address
  cisco.nd.nd_manage_resource_manager:
    state: merged
    fabric_name: test_fabric
    config:
      - entity_name: "9H1Q6YOL08G~9B4ZC3JGND5~loopback1"
        pool_type: IP
        pool_name: LOOPBACK1_IP_POOL
        scope_type: device_interface
        switches:
          - "9H1Q6YOL08G"
        resource: "192.0.2.10"
        is_pre_allocated: true

# DELETING RESOURCES
# ==================

- name: Delete Resources
  cisco.nd.nd_manage_resource_manager:
    state: deleted                              # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - entity_name: "l3_vni_fabric"            # A unique name to identify the resource
        pool_type: "ID"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "L3_VNI"                     # Based on the 'poolType', select appropriate name
        scope_type: "fabric"                    # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']

      - entity_name: "9H1Q6YOL08G~9B4ZC3JGND5"  # A unique name to identify the resource
        pool_type: "ID"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "VPC_ID"                     # Based on the 'poolType', select appropriate name
        scope_type: "device_pair"               # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150
          - 192.168.10.151

      - entity_name: "mmudigon-2"               # A unique name to identify the resource
        pool_type: "IP"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "LOOPBACK0_IP_POOL"          # Based on the 'poolType', select appropriate name
        scope_type: "fabric"                    # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']

      - entity_name: "9H1Q6YOL08G~Ethernet1/10" # A unique name to identify the resource
        pool_type: "IP"                         # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "LOOPBACK1_IP_POOL"          # Based on the 'poolType', select appropriate name
        scope_type: "device_interface"          # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150

      - entity_name: "9H1Q6YOL08G~Ethernet1/3~9B4ZC3JGND5~Ethernet1/3" # A unique name to identify the resource
        pool_type: "SUBNET"                     # choose from ['ID', 'IP', 'SUBNET']
        pool_name: "SUBNET"                     # Based on the 'poolType', select appropriate name
        scope_type: "link"                      # choose from ['fabric', 'device', 'device_interface', 'device_pair', 'link']
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150

# GATHERING RESOURCES
# ===================

- name: Gather all Resources - no filters
  cisco.nd.nd_manage_resource_manager:
    state: gathered                            # choose form [merged, deleted, gathered]
    fabric_name: test_fabric

- name: Gather Resources - filter by entity name
  cisco.nd.nd_manage_resource_manager:
    state: gathered                             # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - entity_name: "l3_vni_fabric"            # A unique name to identify the resource
      - entity_name: "loopback_dev"             # A unique name to identify the resource
      - entity_name: "9H1Q6YOL08G~9B4ZC3JGND5"  # A unique name to identify the resource
      - entity_name: "9H1Q6YOL08G~Ethernet1/10" # A unique name to identify the resource
      - entity_name: "9H1Q6YOL08G~Ethernet1/3~9B4ZC3JGND5~Ethernet1/3" # A unique name to identify the resource

- name: Gather Resources - filter by switch
  cisco.nd.nd_manage_resource_manager:
    state: gathered                             # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150

- name: Gather Resources - filter by fabric and pool name
  cisco.nd.nd_manage_resource_manager:
    state: gathered                             # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - pool_name: "L3_VNI"                     # Based on the 'poolType', select appropriate name
      - pool_name: "VPC_ID"                     # Based on the 'poolType', select appropriate name
      - pool_name: "SUBNET"                     # Based on the 'poolType', select appropriate name

- name: Gather Resources - filter by switch and pool name
  cisco.nd.nd_manage_resource_manager:
    state: gathered                             # choose form [merged, deleted, gathered]
    fabric_name: "{{ ansible_it_fabric }}"
    config:
      - pool_name: "L3_VNI"                     # Based on the 'poolType', select appropriate name
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150
      - pool_name: "LOOPBACK_ID"                # Based on the 'poolType', select appropriate name
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150
      - pool_name: "VPC_ID"                     # Based on the 'poolType', select appropriate name
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.151

- name: Gather Resources - mixed query
  cisco.nd.nd_manage_resource_manager:
    state: gathered                             # choose form [merged, deleted, gathered]
    fabric_name: test_fabric
    config:
      - entity_name: "l2_vni_fabric"            # A unique name to identify the resource
      - switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150
      - pool_name: "LOOPBACK_ID"                # Based on the 'poolType', select appropriate name
      - pool_name: "VPC_ID"                     # Based on the 'poolType', select appropriate name
        switches:                               # provide the switch information to which the given resource is attached
          - 192.168.10.150
"""

RETURN = """
changed:
  description:
  - Whether any changes were made.
  - Returned for all states; for C(state=gathered) this module returns C(false).
  returned: always
  type: bool
diff:
  description: Tracking of merged, deleted, gathered, and debug resource buckets.
  returned: when state is not gathered
  type: list
  elements: dict
  sample: [{"merged": [], "deleted": [], "gathered": [], "debugs": []}]
proposed:
  description: Proposed resource operations before execution.
  returned: when state is not gathered and C(output_level) is C(info) or C(debug)
  type: list
  elements: dict
api_paths:
  description: API request paths included when Ansible verbosity is C(-vv) or higher.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: str
api_verbs:
  description: API request methods included when Ansible verbosity is C(-vv) or higher.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: str
api_response:
  description: API responses received during module execution.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: dict
api_result:
  description: Parsed API operation results.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: dict
api_diff:
  description: Per-API-call diff data.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: dict
api_metadata:
  description: Per-API-call metadata.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: dict
api_payload:
  description: API request payloads.
  returned: when verbosity is C(-vvv) or higher
  type: list
  elements: raw
before:
  description:
  - State snapshot before module execution.
  - Entries are translated to the module C(state=merged) config shape.
  returned: when state is not gathered
  type: list
  elements: dict
after:
  description:
  - State snapshot after module execution.
  - Entries are translated to the module C(state=merged) config shape.
  returned: when state is not gathered
  type: list
  elements: dict
gathered:
  description:
  - The current fabric resources returned.
  - Each entry mirrors the resource data from the ND API.
  returned: when state is gathered
  type: list
  elements: dict
"""

import logging
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.nd_v2 import (
    NDModule,
    nd_argument_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.resource_manager_config_model import (
    ResourceManagerConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDModuleError
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.plugins.module_utils.manage_resource_manager.nd_manage_resource_manager_resources import NDResourceManagerModule


def _module_verbosity(module):
    """Return Ansible CLI verbosity for consistent output filtering."""
    return module._verbosity if hasattr(module, "_verbosity") else 0


def _format_module_result(module, output_level, results=None, **kwargs):
    """Build generic module output and gate API details behind verbosity."""
    output = NDOutput(output_level=output_level or "normal")
    return output.format_with_verbosity(_module_verbosity(module), results, **kwargs)


def _record_failed_result(results, message, return_code=-1, data=None):
    """Populate Results with a failed API-call shaped entry."""
    results.response_current = {
        "RETURN_CODE": return_code,
        "MESSAGE": message,
        "DATA": data or {},
    }
    results.result_current = {
        "success": False,
        "found": False,
    }
    results.diff_current = {}
    results.register_api_call()
    results.build_final_result()


def _record_nd_module_error_result(results, nd, error, log):
    """Populate Results from RestSend when possible, otherwise use NDModuleError details."""
    if nd is not None:
        try:
            results.response_current = nd.rest_send.response_current
            results.result_current = nd.rest_send.result_current
            log.debug(
                "main: RestSend response captured — RETURN_CODE=%s",
                getattr(nd.rest_send.response_current, "RETURN_CODE", "N/A"),
            )
            results.diff_current = {}
            results.register_api_call()
            results.build_final_result()
            return
        except (AttributeError, ValueError) as rest_exc:
            log.debug(
                "main: RestSend not available (%s: %s), building fallback response — RETURN_CODE=%s",
                type(rest_exc).__name__,
                rest_exc,
                error.status if error.status else -1,
            )

    _record_failed_result(
        results,
        error.msg,
        return_code=error.status if error.status else -1,
        data=error.response_payload if error.response_payload else {},
    )


def main():
    """Main entry point for the nd_manage_resource_manager module."""

    # Build argument spec
    argument_spec = nd_argument_spec()
    argument_spec.update(ResourceManagerConfigModel.get_argument_spec())

    # Create Ansible module
    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
        required_if=[
            ("state", "merged", ["config"]),
            ("state", "deleted", ["config"]),
        ],
    )

    require_pydantic(module)

    # Initialize logging. ND_LOGGING_CONFIG remains the supported config override.
    setup_logging(module)
    log = logging.getLogger("nd.nd_manage_resource_manager")

    log.debug(
        "main: logging initialised (logger='%s', effective_level=%s)",
        log.name,
        logging.getLevelName(log.getEffectiveLevel()),
    )

    output_level = module.params.get("output_level")
    state = module.params.get("state")
    config_count = len(module.params.get("config") or [])

    # Initialize Results - this collects all operation results
    results = Results()
    results.check_mode = module.check_mode
    results.action = "manage_resource_manager"
    nd = None

    # Enforce the top-level selector contract with a standard failed result payload.
    fabric_name = module.params.get("fabric_name")
    if not fabric_name:
        error_msg = "The 'fabric_name' parameter is required."
        log.error("main: parameter validation failed — %s", error_msg)
        _record_failed_result(results, error_msg)
        final = _format_module_result(module, output_level, results, failed=True)
        module.fail_json(msg=error_msg, **final)

    log.debug(
        "main: resolved module params — fabric_name='%s', state='%s', output_level='%s', config_count=%s, check_mode=%s",
        fabric_name,
        state,
        output_level,
        config_count,
        module.check_mode,
    )

    try:
        # Initialize NDModule (uses RestSend infrastructure internally)
        nd = NDModule(module)
        log.debug(
            "main: NDModule initialised — host='%s', username='%s'",
            module.params.get("host"),
            module.params.get("username"),
        )

        # Create NDResourceManagerModule — switch IP→ID resolution and config translation
        # happen automatically inside __init__ via _get_all_switches / _resolve_switch_ids_in_config
        rm_module = NDResourceManagerModule(nd=nd, results=results, log=log)

        log.debug(
            "main: NDResourceManagerModule created — fabric='%s', state='%s', config_count=%s",
            fabric_name,
            state,
            len(rm_module.config or []),
        )

        # Manage state for merged, deleted
        log.debug("main: dispatching manage_state() for state='%s'", state)
        rm_module.manage_state()

        # Exit with results
        log.info(
            "main: manage_state() completed successfully — state='%s', fabric='%s', changed=%s",
            state,
            fabric_name,
            results.changed,
        )
        rm_module.exit_module()

    except NDModuleError as error:
        # NDModule-specific errors (API failures, authentication issues, etc.)
        log.error(
            "main: NDModuleError caught — error_type=NDModuleError, status=%s, msg='%s', fabric='%s', state='%s'",
            getattr(error, "status", None),
            error.msg,
            fabric_name,
            state,
        )

        _record_nd_module_error_result(results, nd, error, log)

        failure_output = {
            "failed": True,
        }

        # Add error details if debug output is requested
        if output_level == "debug":
            log.debug(
                "main: output_level='debug' — attaching error_details to failure output (error_type=NDModuleError, msg='%s')",
                error.msg,
            )
            failure_output["error_details"] = error.to_dict()
        else:
            log.debug(
                "main: output_level='%s' — skipping error_details attachment",
                output_level,
            )

        final = _format_module_result(module, output_level, results, **failure_output)

        log.error(
            "main: module failing with NDModuleError — msg='%s', final_result_keys=%s",
            error.msg,
            list(final.keys()),
        )
        module.fail_json(msg=error.msg, **final)

    except ValueError as error:
        # Validation errors raised by NDResourceManagerModule (e.g. invalid config,
        # mandatory field missing, pool/scope mismatch, API field mismatch).
        log.error(
            "main: ValueError caught — msg='%s', fabric='%s', state='%s'",
            str(error),
            fabric_name,
            state,
        )
        _record_failed_result(results, str(error))
        final = _format_module_result(module, output_level, results, failed=True)
        module.fail_json(msg=str(error), **final)

    except Exception as error:
        # Unexpected errors
        log.error(
            "main: unexpected exception caught — error_type='%s', msg='%s', fabric='%s', state='%s'",
            type(error).__name__,
            str(error),
            fabric_name,
            state,
        )

        _record_failed_result(results, f"Unexpected error: {str(error)}")
        log.debug(
            "main: built fallback failed result — RETURN_CODE=-1, error_type='%s'",
            type(error).__name__,
        )

        failure_output = {
            "failed": True,
        }

        if output_level == "debug":
            tb_str = traceback.format_exc()
            failure_output["traceback"] = tb_str
            log.debug(
                "main: output_level='debug' — attaching traceback (%s lines) to failure output",
                len(tb_str.splitlines()),
            )
        else:
            log.debug(
                "main: output_level='%s' — skipping traceback attachment",
                output_level,
            )

        final = _format_module_result(module, output_level, results, **failure_output)

        log.error(
            "main: module failing with unexpected error — error_type='%s', msg='%s'",
            type(error).__name__,
            str(error),
        )
        module.fail_json(msg=str(error), **final)


if __name__ == "__main__":
    main()
