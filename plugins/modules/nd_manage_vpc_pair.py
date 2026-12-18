# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Sivakami Sivaraman sivakasi@cisco.com
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

__copyright__ = "Copyright (c) 2026 Cisco and/or its affiliates."
__author__ = "Sivakami S"

DOCUMENTATION = """
---
module: nd_manage_vpc_pair
short_description: Manage vPC pairs in Nexus devices.
description:
- Create, update, delete, override, and gather vPC pairs on Nexus devices.
- Uses NDStateMachine framework with a vPC orchestrator.
- Integrates RestSend for battle-tested HTTP handling with retry logic.
- Handles VPC API quirks via custom orchestrator action handlers.
author:
- Sivakami Sivaraman (@sivakasi)
options:
    state:
        choices:
        - merged
        - replaced
        - deleted
        - overridden
        - gathered
        default: merged
        description:
        - The state of the vPC pair configuration after module completion.
        - gathered is the query/read-only mode for this module.
        type: str
    fabric_name:
        description:
        - Name of the fabric.
        required: true
        type: str
    config_actions:
        description:
        - Configuration save/deploy controls for write operations.
        type: dict
        suboptions:
            save:
                description:
                - Save configuration after state reconciliation.
                type: bool
                default: true
            deploy:
                description:
                - Deploy configuration after save.
                - Deployment is opt-in. Set O(config_actions.deploy=true) explicitly to push changes to switches.
                type: bool
                default: false
            type:
                description:
                - Deploy scope for configuration actions.
                - C(switch) deploys only the out-of-sync peer switches of the vPC pair(s) changed by this task, using the per-switch deploy action.
                - Peers of vPC pairs removed by this task (via O(state=overridden) omissions, an empty O(config), or O(state=deleted))
                  are also deployed so the removal takes effect.
                - C(global) deploys the entire fabric.
                - Configuration is saved at the fabric level before deploying for all scopes.
                type: str
                choices: [switch, global]
    force:
        description:
        - Force deletion without pre-deletion validation checks.
        - 'WARNING: Bypasses safety checks for networks, VRFs, and vPC interfaces.'
        - Use only when validation API timeouts or you are certain deletion is safe.
        - Only applies to deleted state.
        type: bool
        default: false
    verify:
        description:
        - Verification controls for post-write refresh behavior.
        type: dict
        suboptions:
            enabled:
                description:
                - Enable post-write verification refresh query.
                type: bool
                default: true
            retries:
                description:
                - Number of verification retry attempts.
                type: int
                default: 5
            timeout:
                description:
                - Per-query timeout in seconds.
                type: int
                default: 10
    config:
        description:
        - List of vPC pair configuration dictionaries.
        type: list
        elements: dict
        suboptions:
            peer1_switch_id:
                description:
                - Peer1 switch serial number or management IP address for the vPC pair.
                required: true
                type: str
                aliases:
                - switch_id
            peer2_switch_id:
                description:
                - Peer2 switch serial number or management IP address for the vPC pair.
                required: true
                type: str
                aliases:
                - peer_switch_id
            use_virtual_peer_link:
                description:
                - Enable virtual peer link for the vPC pair.
                - When set to C(true), the module checks fabric peering support for both switches
                  before comparing with the current state, including in check mode.
                - If the support check reports that fabric peering is not supported, the module
                  issues a warning and continues; the task does not fail.
                - In that case, after a create or update, the module also warns that this option
                  was ignored when the stored pair does not use a virtual peer link. In check mode,
                  it warns that this option would be ignored. This additional warning is skipped
                  when O(verify.enabled=false).
                - Set this to C(false) to use a physical peer link.
                type: bool
                default: false
            vpc_pair_details:
                description:
                - Optional vPC pair template details (default/custom template fields).
                - This option is not supported on iBGP/eBGP VXLAN fabrics (C(vxlanIbgp) and
                  C(vxlanEbgp)) and is rejected during validation for those fabric types. On
                  iBGP/eBGP VXLAN fabrics, supply only the peer switch IDs with
                  O(config.use_virtual_peer_link=false); Nexus Dashboard discovers the directly
                  connected physical peer-link interfaces automatically.
                - Supported on fabric types that accept explicit physical peer-link details, such
                  as LANClassic, External Connectivity (C(externalConnectivity)), and ISN fabrics.
                type: dict
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
    - This module uses NDStateMachine framework for state management
    - RestSend provides protocol-based HTTP abstraction with automatic retry logic
    - Results are aggregated using the Results class for consistent output format
    - Check mode is fully supported via both framework and RestSend
    - No separate dry_run parameter is supported; use native Ansible check_mode
    - "Validation error: C(config_actions.save=false) with C(config_actions.deploy=true) is not allowed"
    - With a nonempty O(config), C(merged) and C(replaced) read pair configuration only for the requested pairs.
      The complete intended-pair list is still checked for conflicting peer assignments.
    - C(overridden) reads all intended pairs, including pairs omitted from O(config) that may need removal.
      An empty O(config) retains the existing full-scope behavior for save and deploy operations.
    - A required pair read fails if its peer-link mode cannot be determined. For a nonempty C(merged) request,
      an unavailable detail endpoint also requires explicit custom-detail data, or explicit absence, in the list response
      so existing custom settings are not silently lost. Errors identify the fabric and affected peers.
    - O(verify.enabled) controls the final refresh after requested save and deploy operations.
      The refresh uses the same pair scope as the initial query.
      Configuration save and deployment retain their O(config_actions) scope.
"""

EXAMPLES = """
# Create a new vPC pair
- name: Create vPC pair
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"
        use_virtual_peer_link: true

# Delete a vPC pair
- name: Delete vPC pair
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: deleted
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"

# Create a new vPC pair using management IPs
- name: Create vPC pair with switch management IPs
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config:
      - peer1_switch_id: "10.10.10.11"
        peer2_switch_id: "10.10.10.12"
        use_virtual_peer_link: true

# Gather existing vPC pairs
- name: Gather all vPC pairs
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: gathered

# Create and deploy
- name: Create vPC pair and deploy
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config_actions:
      save: true
      deploy: true
      type: switch
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"

# Deploy only the changed vPC pair's peer switches (switch scope)
- name: Reconcile a vPC pair and deploy only its peer switches
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config_actions:
      save: true
      deploy: true
      type: switch
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"

# Create and save only (no deploy)
- name: Create vPC pair and save only
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config_actions:
      save: true
      deploy: false
      type: global
    verify:
      enabled: true
      retries: 5
      timeout: 10
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"

# Create a vPC pair on an iBGP/eBGP VXLAN fabric (physical peer-link).
# vpc_pair_details is not supported on vxlanIbgp/vxlanEbgp fabrics: omit it and
# set use_virtual_peer_link: false so Nexus Dashboard discovers the directly
# connected peer interfaces automatically.
- name: Create vPC pair on an iBGP/eBGP VXLAN fabric
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myVxlanFabric
    state: merged
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"
        use_virtual_peer_link: false

# Create a vPC pair on an External Connectivity fabric with explicit
# vpc_pair_details. Explicit physical peer-link details are accepted on
# LANClassic, External Connectivity, and ISN fabrics.
- name: Create vPC pair on an External Connectivity fabric with vpc_pair_details
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myExternalFabric
    state: merged
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"
        use_virtual_peer_link: false
        vpc_pair_details:
          type: default
          domain_id: 110
          keep_alive_vrf: management
          switch_keep_alive_local_ip: "192.0.2.11"
          peer_switch_keep_alive_local_ip: "192.0.2.12"

# Native Ansible check_mode behavior
- name: Check mode vPC pair creation
  cisco.nd.nd_manage_vpc_pair:
    fabric_name: myFabric
    state: merged
    config:
      - peer1_switch_id: "FDO23040Q85"
        peer2_switch_id: "FDO23040Q86"
  check_mode: true
"""

RETURN = """
changed:
    description: Whether the module made any changes
    type: bool
    returned: always
    sample: true
before:
    description:
    - vPC pair state before changes.
    - May contain controller read-only properties because it is queried from controller state.
    - With nonempty C(merged) or C(replaced) configuration, includes only requested pairs that already exist.
      C(overridden) includes the full intended-pair set.
    type: list
    returned: always
    sample: [{"switchId": "FDO123", "peerSwitchId": "FDO456", "useVirtualPeerLink": false}]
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
after:
    description:
    - vPC pair state after changes.
    - By default this is refreshed from controller after write operations and may include read-only properties.
    - If the final readback fails, the task fails with C(verification_failed) and retains its operation-derived C(changed) value.
    - Uses the same pair scope as C(before), including newly created requested pairs when present.
    type: list
    returned: always
    sample: [{"switchId": "FDO123", "peerSwitchId": "FDO456", "useVirtualPeerLink": true}]
gathered:
    description:
    - Current vPC pairs (gathered state only).
    - Includes all intended pairs unless O(config) selects specific pairs.
    type: dict
    returned: when state is gathered
    contains:
        vpc_pairs:
            description: List of configured VPC pairs
            type: list
        pending_delete_vpc_pairs:
            description: VPC pairs in transitional delete state
            type: list
    sample:
        vpc_pairs: [{"switchId": "FDO123", "peerSwitchId": "FDO456"}]
        pending_delete_vpc_pairs: []
response:
    description: List of all API responses
    type: list
    returned: always
    sample: [{"RETURN_CODE": 200, "METHOD": "PUT", "MESSAGE": "Success"}]
result:
    description: List of all operation results
    type: list
    returned: always
    sample: [{"success": true, "changed": true}]
diff:
    description: List of all changes made, organized by operation
    type: list
    returned: always
    contains:
        operation:
            description: Type of operation (POST/PUT/DELETE)
            type: str
        vpc_pair_key:
            description: Identifier for the VPC pair (switchId-peerSwitchId)
            type: str
        path:
            description: API endpoint path used
            type: str
        payload:
            description: Request payload sent to API
            type: dict
    sample: [{"operation": "PUT", "vpc_pair_key": "FDO123-FDO456", "path": "/api/v1/...", "payload": {}}]
created:
    description: List of created object identifiers
    type: list
    returned: always
    sample: [["FDO123", "FDO456"]]
deleted:
    description: List of deleted object identifiers
    type: list
    returned: always
    sample: [["FDO123", "FDO456"]]
updated:
    description: List of updated object identifiers and changed properties
    type: list
    returned: always
    sample: [{"identifier": ["FDO123", "FDO456"], "changed_properties": ["useVirtualPeerLink"]}]
metadata:
    description: Operation metadata with sequence and identifiers
    type: dict
    returned: when operations are performed
    contains:
        vpc_pair_key:
            description: VPC pair identifier
            type: str
        operation:
            description: Operation type (create/update/delete)
            type: str
        sequence_number:
            description: Operation sequence in batch
            type: int
    sample: {"vpc_pair_key": "FDO123-FDO456", "operation": "create", "sequence_number": 1}
warnings:
    description: List of warning messages from validation or operations
    type: list
    returned: when warnings occur
    sample: ["VPC pair has 2 vPC interfaces - deletion may require manual cleanup"]
failed:
    description: Whether any operation failed
    type: bool
    returned: when operations fail
    sample: false
ip_to_sn_mapping:
    description: Mapping of switch IP addresses to serial numbers
    type: dict
    returned: when available from fabric inventory
    sample: {"10.1.1.1": "FDO123", "10.1.1.2": "FDO456"}
deployment:
    description: Save/deploy action results (when config_actions is enabled)
    type: dict
    returned: when config_actions.save=true or config_actions.deploy=true
    contains:
        deployment_needed:
            description: Whether deployment was needed based on changes
            type: bool
        changed:
            description: Whether deployment made changes
            type: bool
        response:
            description: List of action API responses (save and/or deploy)
            type: list
    sample: {"deployment_needed": true, "changed": true, "response": [...]}
deployment_needed:
    description: Flag indicating if deployment was needed
    type: bool
    returned: when config_actions.save=true or config_actions.deploy=true
    sample: true
pending_create_pairs_not_in_delete:
    description: VPC pairs in pending create state not included in delete wants (deleted state only)
    type: list
    returned: when state is deleted and pending create pairs exist
    sample: [{"switchId": "FDO789", "peerSwitchId": "FDO012"}]
pending_delete_pairs_not_in_delete:
    description: VPC pairs in pending delete state not included in delete wants (deleted state only)
    type: list
    returned: when state is deleted and pending delete pairs exist
    sample: []
"""

import json
from typing import Any

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.log import setup_logging
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ValidationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd import nd_argument_spec

# Service layer imports
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.resources import (
    VpcPairResourceService,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.exceptions import (
    VpcPairResourceError,
)

# Static imports so Ansible's AnsiballZ packager includes these files in the
# module zip. Keep them optional when framework files are intentionally absent.
try:
    import ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection as _nd_config_collection
    import ansible_collections.cisco.nd.plugins.module_utils.utils as _nd_utils
except Exception:  # pragma: no cover - compatibility for stripped framework trees
    _nd_config_collection = None
    _nd_utils = None

# Keep explicit references so static analysis doesn't treat optional imports as unused.
_PACKAGER_IMPORTS = (_nd_config_collection, _nd_utils)

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vpc_pair.vpc_pair_model import (
    VpcPairPlaybookConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.deploy import (
    _needs_deployment,
    custom_vpc_deploy,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.runner import (
    run_vpc_module,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.common import (
    get_config_actions,
    get_verify_settings,
)

# ===== Module Entry Point =====


def _get_raw_module_args() -> dict[str, Any]:
    """
    Best-effort extraction of raw user-provided module args before defaults.
    """
    try:
        from ansible.module_utils import basic as ansible_basic

        raw_payload = getattr(ansible_basic, "_ANSIBLE_ARGS", None)
        if raw_payload is None:
            return {}
        if isinstance(raw_payload, (bytes, bytearray)):
            decoded = raw_payload.decode("utf-8")
        elif isinstance(raw_payload, str):
            decoded = raw_payload
        else:
            return {}

        parsed = json.loads(decoded)
        module_args = parsed.get("ANSIBLE_MODULE_ARGS")
        return module_args if isinstance(module_args, dict) else {}
    except Exception:
        return {}


def main() -> None:
    """
    Module entry point combining framework + RestSend.

    Builds argument spec from Pydantic models, validates state-level rules,
    normalizes config keys, creates VpcPairResourceService with handler
    callbacks, and delegates execution.

    Architecture:
    - Thin module entrypoint delegates to VpcPairResourceService
    - VpcPairResourceService handles NDStateMachine orchestration
    - Custom actions use RestSend (NDModuleV2) for HTTP with retry logic

    Raises:
        VpcPairResourceError: Converted to module.fail_json with structured details
    """
    argument_spec = nd_argument_spec()
    argument_spec.update(VpcPairPlaybookConfigModel.get_argument_spec())

    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    setup_logging(module)

    try:
        module_config = VpcPairPlaybookConfigModel.model_validate(module.params, by_alias=True, by_name=True)
    except ValidationError as e:
        # e.errors() may contain raw Exception objects inside ctx (for example
        # ValueError), which are not safely serializable by module.fail_json.
        validation_errors = []
        detail_msg = str(e)
        try:
            validation_errors = json.loads(e.json())
            if validation_errors and isinstance(validation_errors[0], dict):
                detail_msg = validation_errors[0].get("msg", detail_msg)
        except Exception:
            validation_errors = [{"msg": str(e)}]

        module.fail_json(
            msg="Invalid nd_manage_vpc_pair playbook configuration: {0}".format(detail_msg),
            validation_errors=validation_errors,
        )

    # State-specific parameter validations
    state = module_config.state
    config_actions = get_config_actions(module)
    verify_settings = get_verify_settings(module)
    raw_module_args = _get_raw_module_args()
    raw_config_actions = raw_module_args.get("config_actions")
    explicit_config_actions = isinstance(raw_config_actions, dict)

    if state == "gathered":
        explicit_write_requested = False

        if explicit_config_actions:
            normalized_actions = module.params.get("config_actions") or {}
            if ("save" in raw_config_actions and bool(normalized_actions.get("save", False))) or (
                "deploy" in raw_config_actions and bool(normalized_actions.get("deploy", False))
            ):
                explicit_write_requested = True

        if explicit_write_requested:
            module.fail_json(
                msg=(
                    "Deploy parameter cannot be used with 'gathered' state. "
                    "config_actions.save/config_actions.deploy are not allowed for gathered. "
                    "Write action parameters cannot be used with 'gathered' state."
                )
            )

        # Gathered is strictly read-only by default.
        config_actions = {
            "save": False,
            "deploy": False,
            "type": config_actions.get("type", "switch"),
        }

    # Runtime normalization for downstream service/orchestrator code.
    module.params["config_actions"] = config_actions
    module.params["verify"] = verify_settings

    if config_actions.get("deploy", False) and not config_actions.get("save", False):
        module.fail_json(msg="Invalid config_actions: config_actions.deploy=true requires config_actions.save=true")

    # Validate force parameter usage:
    # - state=deleted only
    force = module_config.force
    force_applicable = state == "deleted"
    if force and not force_applicable:
        module.warn("Parameter 'force' only applies to state 'deleted'. " f"Ignoring force for state '{state}'.")
    # Downstream deletion handlers read module.params directly. Normalize the
    # runtime value so states that ignore force cannot bypass delete safeguards.
    module.params["force"] = bool(force and force_applicable)

    # Normalize config keys for runtime/state-machine model handling.
    normalized_config = [item.to_runtime_config() for item in (module_config.config or [])]

    module.params["config"] = normalized_config

    # Gather must remain strictly read-only. Preserve user-provided config as a
    # query filter, but clear the framework desired config to avoid unintended
    # reconciliation before run_vpc_module() handles gathered output.
    if state == "gathered":
        module.params["_gather_filter_config"] = list(normalized_config)
        module.params["config"] = []
    else:
        module.params["_gather_filter_config"] = []

    # VpcPairResourceService bridges NDStateMachine lifecycle hooks to RestSend actions.
    fabric_name = module.params.get("fabric_name")
    try:
        service = VpcPairResourceService(
            module=module,
            run_state_handler=run_vpc_module,
            deploy_handler=custom_vpc_deploy,
            needs_deployment_handler=_needs_deployment,
        )
        result = service.execute(fabric_name=fabric_name)

        module.exit_json(**result)

    except VpcPairResourceError as e:
        module.fail_json(msg=e.msg, **e.details)
    except Exception as e:
        module.fail_json(msg=str(e))


if __name__ == "__main__":
    main()
